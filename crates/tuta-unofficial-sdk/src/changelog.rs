//! What changed in one of the account's groups (the contact group, a
//! calendar) since a caller last looked: the group's log of entity event
//! batches, which the official client reads after it was offline
//! (`EventBusClient.loadMissedEntityEvents`).

use crate::{
    diag,
    error::api_code,
    ids::{is_id_part, Id},
    Error, Result,
};
use serde::{de::DeserializeOwned, Serialize, Serializer};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tutasdk::{
    entities::{
        generated::{
            sys::{EntityEventBatch, GroupInfo, UserAlarmInfo},
            tutanota::{CalendarEvent, CalendarEventUidIndex, Contact},
        },
        Entity,
    },
    ApiCallError, GeneratedId, ListLoadDirection, LoggedInSdk,
};

/// The server drops batches after 45 days; the official client stops
/// trusting the log a day earlier.
const LOG_LIFETIME: Duration = Duration::from_secs(44 * 24 * 60 * 60);
/// Batches read with one request, and requests made for one reply.
const BATCHES_PER_REQUEST: usize = 500;
const MAX_REQUESTS: usize = 10;
/// After this many changed instances a reply says that there is more.
const MAX_CHANGED: usize = 100;
/// More changed instances than this in the last batch read: listing anew is
/// cheaper than reading them one by one.
const TOO_MANY_CHANGED: usize = 1000;
/// `EntityUpdate.operation` of a delete.
const DELETE: i64 = 2;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| now.as_millis() as u64)
}

/// A place in one group's log, for the caller to hand back: the newest batch
/// it knows and when the log was read up to there. Batches that old are
/// gone, and only the time can tell a quiet group from a lost log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPosition {
    batch: String,
    read_ms: u64,
}

impl LogPosition {
    /// Parse what an earlier reply gave as its `event_id`; anything else is
    /// [`Error::InvalidId`].
    pub fn parse(value: &str) -> Result<Self> {
        value
            .split_once('/')
            .filter(|(batch, _)| is_id_part(batch))
            .and_then(|(batch, read_ms)| {
                Some(LogPosition {
                    batch: batch.to_string(),
                    read_ms: read_ms.parse().ok()?,
                })
            })
            .filter(|position| position.to_string() == value)
            .ok_or(Error::InvalidId)
    }

    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.read_ms) >= LOG_LIFETIME.as_millis() as u64
    }

    /// The end of `group`'s log.
    pub(crate) async fn newest(sdk: &LoggedInSdk, group: &GeneratedId) -> Result<Self> {
        let read_ms = now_ms();
        let last = GeneratedId::max_id();
        let newest = batches(sdk, group, &last, 1, ListLoadDirection::DESC).await?;
        let batch = newest
            .first()
            .and_then(batch_id)
            .unwrap_or_else(|| GeneratedId::min_id().to_string());
        Ok(LogPosition { batch, read_ms })
    }
}

impl fmt::Display for LogPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.batch, self.read_ms)
    }
}

impl Serialize for LogPosition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

fn batch_id(batch: &EntityEventBatch) -> Option<String> {
    batch._id.as_ref().map(|id| id.element_id.to_string())
}

async fn batches(
    sdk: &LoggedInSdk,
    group: &GeneratedId,
    start: &GeneratedId,
    count: usize,
    direction: ListLoadDirection,
) -> Result<Vec<EntityEventBatch>> {
    sdk.mail_facade()
        .get_crypto_entity_client()
        .load_range::<EntityEventBatch, _>(group, start, count, direction)
        .await
        .map_err(|error| read_error("event batches", error))
}

/// The code of a failed read that has no "not found" of its own.
pub(crate) fn read_error(stage: &str, error: ApiCallError) -> Error {
    diag::failed(stage, &error);
    api_code(error, Error::RequestFailed, Error::RequestFailed)
}

/// The changes a reply reports; the rows are the operation's own.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Changes<Row> {
    /// The log cannot say what changed: list again.
    pub refresh: bool,
    /// There is more in the log: ask again from the reply's `event_id`.
    pub more: bool,
    /// Ids that are gone.
    pub deleted: Vec<Id>,
    /// New and changed rows, as a listing has them.
    pub updated: Vec<Row>,
}

impl<Row> Changes<Row> {
    pub(crate) fn refresh() -> Self {
        Changes {
            refresh: true,
            more: false,
            deleted: Vec::new(),
            updated: Vec::new(),
        }
    }
}

/// What the log says about the instances of one type.
pub(crate) struct Changed {
    pub(crate) position: LogPosition,
    /// None: the log cannot tell.
    pub(crate) ids: Option<ChangedIds>,
}

pub(crate) struct ChangedIds {
    pub(crate) more: bool,
    pub(crate) deleted: Vec<Id>,
    pub(crate) updated: Vec<Id>,
}

/// What became of the instances of type `T` in `lists` after `since`: each
/// once, with its last operation.
pub(crate) async fn changed<T: Entity>(
    sdk: &LoggedInSdk,
    group: &GeneratedId,
    lists: &[&GeneratedId],
    since: &LogPosition,
) -> Result<Changed> {
    let read_ms = now_ms();
    if since.is_expired(read_ms) {
        return Ok(Changed {
            position: LogPosition::newest(sdk, group).await?,
            ids: None,
        });
    }
    let type_ref = T::type_ref();
    let wanted_type = String::from(type_ref.type_id);
    let wanted_app = type_ref.app.to_string();
    let mut position = since.clone();
    let mut order: Vec<Id> = Vec::new();
    let mut last: HashMap<String, bool> = HashMap::new();
    let mut more = true;
    'requests: for _ in 0..MAX_REQUESTS {
        let start = GeneratedId(position.batch.clone());
        let found = batches(
            sdk,
            group,
            &start,
            BATCHES_PER_REQUEST,
            ListLoadDirection::ASC,
        )
        .await?;
        let is_end = found.len() < BATCHES_PER_REQUEST;
        for batch in &found {
            for update in &batch.events {
                if update.application != wanted_app
                    || update.typeId.to_string() != wanted_type
                    || !lists
                        .iter()
                        .any(|list| list.as_str() == update.instanceListId)
                {
                    continue;
                }
                let Ok(id) = Id::parse(&format!("{}/{}", update.instanceListId, update.instanceId))
                else {
                    continue;
                };
                if last
                    .insert(id.to_string(), update.operation == DELETE)
                    .is_none()
                {
                    order.push(id);
                }
            }
            if let Some(id) = batch_id(batch) {
                position.batch = id;
            }
            if order.len() >= MAX_CHANGED {
                break 'requests;
            }
        }
        if is_end {
            more = false;
            break;
        }
    }
    if order.len() > TOO_MANY_CHANGED {
        return Ok(Changed {
            position: LogPosition::newest(sdk, group).await?,
            ids: None,
        });
    }
    // The time stands for the whole log only once all of it was read.
    if !more {
        position.read_ms = read_ms;
    }
    let (deleted, updated) = order.into_iter().partition(|id| last[&id.to_string()]);
    Ok(Changed {
        position,
        ids: Some(ChangedIds {
            more,
            deleted,
            updated,
        }),
    })
}

/// A list element type of the address book or a calendar.
pub(crate) trait Listed: Entity + DeserializeOwned {
    /// Whether its element ids are custom ones: any base64url text, of which
    /// the empty one sorts first.
    const HAS_CUSTOM_IDS: bool;
    /// Whether some of its attributes could not be decrypted.
    fn is_incomplete(&self) -> bool;
}

impl Listed for Contact {
    const HAS_CUSTOM_IDS: bool = false;
    fn is_incomplete(&self) -> bool {
        !self._errors.is_empty()
    }
}

impl Listed for CalendarEvent {
    const HAS_CUSTOM_IDS: bool = true;
    fn is_incomplete(&self) -> bool {
        !self._errors.is_empty()
    }
}

impl Listed for UserAlarmInfo {
    const HAS_CUSTOM_IDS: bool = false;
    fn is_incomplete(&self) -> bool {
        !self._errors.is_empty()
    }
}

impl Listed for GroupInfo {
    const HAS_CUSTOM_IDS: bool = false;
    fn is_incomplete(&self) -> bool {
        !self._errors.is_empty()
    }
}

/// Not encrypted.
impl Listed for CalendarEventUidIndex {
    const HAS_CUSTOM_IDS: bool = true;
    fn is_incomplete(&self) -> bool {
        false
    }
}

/// An instance of a list, or why it cannot be read. Unlike with the SDK's
/// own range and batch reads, one instance that does not decrypt does not
/// cost the others.
pub(crate) struct Loaded<T> {
    pub(crate) id: Id,
    pub(crate) instance: Result<T>,
}

/// Which elements of a list to load.
enum Wanted<'a> {
    /// Up to `count` after `start`, in id order; `None` is from the first.
    Range {
        start: Option<&'a str>,
        count: usize,
    },
    /// These, in the server's order, without those it does not know.
    Ids(&'a [GeneratedId]),
}

/// Up to `count` instances after `start` (`None`: from the first).
pub(crate) async fn load_range<T: Listed>(
    sdk: &LoggedInSdk,
    list: &GeneratedId,
    start: Option<&str>,
    count: usize,
) -> Result<Vec<Loaded<T>>> {
    load(sdk, list, Wanted::Range { start, count }).await
}

/// The instances with these ids, whichever lists they are in; ids the server
/// does not know are left out.
pub(crate) async fn load_ids<T: Listed>(sdk: &LoggedInSdk, ids: &[Id]) -> Result<Vec<Loaded<T>>> {
    let mut lists: Vec<(&str, Vec<GeneratedId>)> = Vec::new();
    let mut seen = HashSet::new();
    for id in ids {
        if !seen.insert(id.to_string()) {
            continue;
        }
        let element = GeneratedId(id.element().to_string());
        match lists.iter_mut().find(|(list, _)| *list == id.list()) {
            Some((_, elements)) => elements.push(element),
            None => lists.push((id.list(), vec![element])),
        }
    }
    let mut loaded = Vec::with_capacity(ids.len());
    for (list, elements) in lists {
        let list = GeneratedId(list.to_string());
        loaded.extend(load(sdk, &list, Wanted::Ids(&elements)).await?);
    }
    Ok(loaded)
}

/// Loads, decrypts and maps as the SDK's `CryptoEntityClient` does, one
/// instance at a time.
async fn load<T: Listed>(
    sdk: &LoggedInSdk,
    list: &GeneratedId,
    wanted: Wanted<'_>,
) -> Result<Vec<Loaded<T>>> {
    let type_ref = T::type_ref();
    let entities = sdk.get_entity_client();
    let raw = match wanted {
        Wanted::Ids(ids) => entities.load_multiple(&type_ref, list, ids).await,
        Wanted::Range { start, count } => {
            let first = if T::HAS_CUSTOM_IDS {
                String::new()
            } else {
                GeneratedId::min_id().to_string()
            };
            let start = GeneratedId(start.map_or(first, str::to_string));
            entities
                .load_range(&type_ref, list, &start, count, ListLoadDirection::ASC)
                .await
        }
    }
    .map_err(|error| read_error("list", error))?;
    let id_attribute = entities
        .resolve_server_type_ref(&type_ref)
        .ok()
        .and_then(|model| model.get_attribute_id_by_attribute_name("_id").ok())
        .ok_or(Error::IncompleteResponse)?;
    let mail_facade = sdk.mail_facade();
    let crypto = mail_facade.get_crypto_entity_client();
    let mut loaded = Vec::with_capacity(raw.len());
    for instance in raw {
        let id = instance
            .get(&id_attribute)
            .ok_or(Error::IncompleteResponse)?;
        let id = if T::HAS_CUSTOM_IDS {
            let id = id.assert_tuple_id_custom();
            Id::parse(&format!("{}/{}", id.list_id, id.element_id))
        } else {
            let id = id.assert_tuple_id_generated();
            Id::parse(&format!("{}/{}", id.list_id, id.element_id))
        }
        .map_err(|_| Error::IncompleteResponse)?;
        let instance = match crypto.decrypt_parsed(&type_ref, instance, None).await {
            Ok(decrypted) => sdk
                .instance_mapper
                .parse_entity::<T>(decrypted)
                .map_err(|_| Error::ContentInvalid),
            // Its keys do not fit. An outage while a group key is fetched is
            // not the instance's fault.
            Err(error @ ApiCallError::InternalSdkError { .. }) => {
                diag::failed("instance decryption", &error);
                Err(Error::DecryptionFailed)
            }
            Err(error) => return Err(read_error("instance keys", error)),
        };
        loaded.push(Loaded { id, instance });
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_position_is_only_what_was_given() {
        let given = LogPosition::parse("Pbatch-----1/1766600000000").unwrap();
        assert_eq!(given.to_string(), "Pbatch-----1/1766600000000");
        for bad in [
            "", "a", "a/", "/1", "a/-1", "a/01", "a/+1", "a/1/2", "a b/1",
        ] {
            assert_eq!(LogPosition::parse(bad), Err(Error::InvalidId), "{bad}");
        }
        let day = 24 * 60 * 60 * 1000;
        assert!(!given.is_expired(given.read_ms + 40 * day));
        assert!(given.is_expired(given.read_ms + 45 * day));
        // A clock that went back is no reason to list again.
        assert!(!given.is_expired(0));
    }
}

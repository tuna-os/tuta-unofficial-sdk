//! The account's calendars, read-only: [`Session::calendars`] lists them,
//! [`Session::events`] reads one's events in a range of time as iCalendar,
//! and [`Session::event_changes`] says what changed since.
//!
//! Tuta keeps a calendar's events in two lists. Events of up to 15 days
//! without a repeat rule have ids made from their start time, so a range of
//! them can be read alone (official client `CalendarFacade` and
//! `CalendarUtils.geteventElementMinId`); every other event is in the list of
//! long events, which has to be read whole. The changed occurrences of a
//! series are events of their own; an index by uid names them.

use crate::{
    changelog::{changed, load_ids, load_range, Changes, Listed, Loaded, LogPosition},
    diag,
    error::api_code,
    ical::{self, is_all_day, millis, DAY_MS},
    ids::{is_id_part, Id},
    Error, Result, Session,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Serialize, Serializer};
use std::{
    collections::{HashMap, HashSet},
    fmt,
};
use tutasdk::{
    entities::generated::{
        sys::{Group, GroupInfo, GroupMembership, UserAlarmInfo},
        tutanota::{
            CalendarEvent, CalendarEventUidIndex, CalendarGroupRoot, GroupSettings,
            UserSettingsGroupRoot,
        },
    },
    ApiCallError, GeneratedId, IdTupleCustom, LoggedInSdk,
};

/// The longest range of time one request may ask for.
pub const MAX_EVENT_RANGE_MS: i64 = 400 * DAY_MS;
/// Largest iCalendar object given.
const MAX_ICAL_BYTES: usize = 1024 * 1024;
/// Events read with one request, about as many as one reply holds, and
/// requests for such pages made for one reply.
const PAGE_SIZE: usize = 100;
const MAX_LIST_REQUESTS: usize = 4;
/// `GroupType` of a calendar.
const CALENDAR_GROUP: i64 = 9;
/// `ShareCapability.Write`; a greater one includes it.
const CAPABILITY_WRITE: i64 = 1;
/// The official client's colour for a calendar without one.
const DEFAULT_COLOR: &str = "2196f3";
/// An event's id is its start time moved by at most this, and an event
/// longer than this is a long one (TS `DAYS_SHIFTED_MS`).
const ID_SHIFT_MS: i64 = 15 * DAY_MS;
/// A day of an all-day event starts at another time everywhere.
const ZONE_MARGIN_MS: i64 = DAY_MS;
/// Ids are ordered as text: only times of 13 digits are ordered by time too.
const FIRST_ORDERED_MS: i64 = 1_000_000_000_000;

/// Where a calendar's events come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CalendarKind {
    /// The user's own, or one shared with them.
    Personal,
    /// A copy of a calendar elsewhere, which the official client updates.
    Subscription,
}

/// One calendar of the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Calendar {
    /// The id of the calendar's group.
    pub id: CalendarId,
    /// Empty for a calendar nobody named: the official client shows its own
    /// word for the account's first calendar.
    pub name: String,
    /// Always empty: Tuta has none.
    pub description: String,
    /// `#rrggbb`
    pub color: String,
    pub kind: CalendarKind,
    /// The owner's address when the account owns it; `None` for a shared
    /// one, whose owner Tuta names by an id.
    pub owner: Option<String>,
    /// The account's address.
    pub address: String,
    /// Whether the account may change its events in Tuta's own apps.
    pub can_write: bool,
    /// Always false: Tuta's apps keep that per device.
    pub is_hidden: bool,
    /// Whether the account's keys open it.
    pub is_available: bool,
}

/// One event, or one changed occurrence of a series.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EventRow {
    pub id: Id,
    /// The iCalendar UID, which a series and its changed occurrences share;
    /// `None` when the event cannot be read.
    pub uid: Option<String>,
    /// For a changed occurrence, the original start it replaces.
    pub recurrence_ms: Option<i64>,
    /// One `VCALENDAR` with one `VEVENT`; `None` when the event cannot be
    /// read.
    pub ical: Option<String>,
    /// Always `None`: Tuta does not sign events.
    pub signature: Option<&'static str>,
    /// Always empty, for the same reason.
    pub signed_by: Vec<String>,
    /// Always empty, for the same reason.
    pub unsigned_fields: Vec<String>,
    /// Why (a part of) `ical` is missing.
    pub code: Option<Error>,
    /// Always `None`: an event has its calendar's colour.
    pub color: Option<String>,
    /// Always `None`: Tuta keeps no time of change.
    pub modified_ms: Option<i64>,
}

/// One part of a calendar's events.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CalendarEvents {
    pub events: Vec<EventRow>,
    /// Where the next part starts; `None` at the end.
    pub next_cursor: Option<EventCursor>,
    /// For [`Session::event_changes`]; on the first part only, taken before
    /// anything was read.
    pub event_id: Option<LogPosition>,
}

/// What changed in a calendar.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CalendarChanges {
    /// For the next call.
    pub event_id: LogPosition,
    pub changes: Changes<EventRow>,
}

fn read_failed(stage: &'static str) -> impl FnOnce(ApiCallError) -> Error {
    move |error| {
        diag::failed(stage, &error);
        // Keys that do not fit are the calendar's state, not the request's.
        match error {
            ApiCallError::InternalSdkError { .. } => Error::CalendarUnavailable,
            error => api_code(error, Error::RequestFailed, Error::CalendarNotFound),
        }
    }
}

fn color(settings: Option<&GroupSettings>) -> String {
    let color = settings
        .map(|settings| settings.color.trim_start_matches('#'))
        .filter(|color| color.len() == 6 && color.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or(DEFAULT_COLOR);
    format!("#{}", color.to_ascii_lowercase())
}

fn calendar_memberships(sdk: &LoggedInSdk) -> Vec<GroupMembership> {
    sdk.get_user()
        .memberships
        .iter()
        .filter(|membership| membership.groupType == Some(CALENDAR_GROUP))
        .cloned()
        .collect()
}

/// The user's names, colours and sources of calendars; none are stored
/// until the user sets the first.
async fn group_settings(sdk: &LoggedInSdk) -> Result<Vec<GroupSettings>> {
    let loaded: Result<UserSettingsGroupRoot, _> = sdk
        .mail_facade()
        .get_crypto_entity_client()
        .load(&sdk.get_user_group_id())
        .await;
    match loaded {
        Ok(settings) => Ok(settings.groupSettings),
        Err(error) => {
            diag::failed("calendar settings", &error);
            match api_code(error, Error::RequestFailed, Error::CalendarNotFound) {
                // Names and colours are not worth failing the list for.
                Error::CalendarNotFound | Error::RequestFailed => Ok(Vec::new()),
                error => Err(error),
            }
        }
    }
}

/// The lists of one calendar.
struct Lists {
    group: GeneratedId,
    short: GeneratedId,
    long: GeneratedId,
    index: Option<GeneratedId>,
    /// The list the user's own reminders are in.
    alarms: Option<GeneratedId>,
}

impl Lists {
    async fn of(sdk: &LoggedInSdk, calendar: &CalendarId) -> Result<Self> {
        // Only a group the account is a member of, as a calendar.
        let group = calendar_memberships(sdk)
            .into_iter()
            .map(|membership| membership.group)
            .find(|group| group.as_str() == calendar.as_str())
            .ok_or(Error::CalendarNotFound)?;
        let root: CalendarGroupRoot = sdk
            .mail_facade()
            .get_crypto_entity_client()
            .load(&group)
            .await
            .map_err(read_failed("calendar"))?;
        let user = sdk.get_user();
        Ok(Lists {
            group,
            short: root.shortEvents,
            long: root.longEvents,
            index: root.index.map(|index| index.list),
            alarms: user.alarmInfoList.as_ref().map(|list| list.alarms.clone()),
        })
    }
}

/// Which calendar: the id of its group.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CalendarId(String);

impl CalendarId {
    /// Parse a [`Calendar::id`]; anything else is [`Error::InvalidId`].
    pub fn parse(value: &str) -> Result<Self> {
        if is_id_part(value) {
            Ok(CalendarId(value.to_string()))
        } else {
            Err(Error::InvalidId)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CalendarId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for CalendarId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Where a listing of events goes on: a [`CalendarEvents::next_cursor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventCursor(Cursor);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Cursor {
    /// In the list of short events, after this id.
    Short(Option<String>),
    /// In the list of long events, after this id.
    Long(Option<String>),
}

impl EventCursor {
    /// Parse a cursor an earlier part gave; anything else is
    /// [`Error::InvalidPage`].
    pub fn parse(value: &str) -> Result<Self> {
        let (list, after) = value.split_once(':').ok_or(Error::InvalidPage)?;
        let after = Some(after.to_string()).filter(|after| !after.is_empty());
        if after.as_deref().is_some_and(|after| !is_id_part(after)) {
            return Err(Error::InvalidPage);
        }
        match list {
            "s" => Ok(EventCursor(Cursor::Short(after))),
            "l" => Ok(EventCursor(Cursor::Long(after))),
            _ => Err(Error::InvalidPage),
        }
    }
}

impl fmt::Display for EventCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (list, after) = match &self.0 {
            Cursor::Short(after) => ('s', after),
            Cursor::Long(after) => ('l', after),
        };
        write!(f, "{list}:{}", after.as_deref().unwrap_or(""))
    }
}

impl Serialize for EventCursor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// A range of time, `start..end` in epoch milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRange {
    start: i64,
    end: i64,
}

impl EventRange {
    /// From `start_ms` to `end_ms`; negative, empty, reversed or longer than
    /// [`MAX_EVENT_RANGE_MS`] is [`Error::InvalidRange`].
    pub fn new(start_ms: i64, end_ms: i64) -> Result<Self> {
        let is_range = start_ms >= 0
            && start_ms < end_ms
            && end_ms - start_ms <= MAX_EVENT_RANGE_MS
            // Within the years iCalendar can write.
            && end_ms < 253_402_300_800_000;
        if !is_range {
            return Err(Error::InvalidRange);
        }
        Ok(EventRange {
            start: start_ms,
            end: end_ms,
        })
    }

    /// Whether something of the event is in the range. An all-day event's
    /// times are midnight UTC, whatever zone the reader is in.
    fn holds(self, event: &CalendarEvent) -> bool {
        let margin = if is_all_day(event) { ZONE_MARGIN_MS } else { 0 };
        let start = millis(event.startTime).saturating_sub(margin);
        let end = millis(event.endTime).saturating_add(margin);
        start < self.end && (end > self.start || start >= self.start)
    }

    /// Whether an occurrence of the series may be in the range. Expanding
    /// the rule is the caller's work: a series that has ended by its count
    /// counts as one that may.
    fn may_hold_series(self, event: &CalendarEvent) -> bool {
        const UNTIL: i64 = 2;
        let Some(rule) = &event.repeatRule else {
            return self.holds(event);
        };
        let length = millis(event.endTime).saturating_sub(millis(event.startTime));
        let has_ended = rule.endType == UNTIL
            && rule.endValue.is_some_and(|end| {
                end.saturating_add(length.max(0))
                    .saturating_add(ZONE_MARGIN_MS)
                    < self.start
            });
        !has_ended && millis(event.startTime).saturating_sub(ZONE_MARGIN_MS) < self.end
    }

    /// The first and last id a short event of the range can have; `None`
    /// where ids are not in the order of time.
    fn ids(self) -> (Option<String>, Option<i64>) {
        let first = self.start - 2 * ID_SHIFT_MS - ZONE_MARGIN_MS;
        if first < FIRST_ORDERED_MS {
            return (None, None);
        }
        let last = self.end + ID_SHIFT_MS + ZONE_MARGIN_MS;
        (Some(URL_SAFE_NO_PAD.encode(first.to_string())), Some(last))
    }
}

/// The time an id was made from, if it was.
fn id_time(element: &str) -> Option<i64> {
    let text = URL_SAFE_NO_PAD.decode(element).ok()?;
    std::str::from_utf8(&text).ok()?.parse().ok()
}

fn id_of(tuple: &IdTupleCustom) -> Option<Id> {
    Id::parse(&format!("{}/{}", tuple.list_id, tuple.element_id)).ok()
}

/// Events read, with what is needed to write them: whether the series of an
/// altered occurrence is an all-day one, and the user's reminders.
struct Reader<'a> {
    sdk: &'a LoggedInSdk,
    lists: &'a Lists,
}

impl Reader<'_> {
    /// The index entries of the series among `events` and of the series
    /// their altered occurrences belong to, by hashed uid.
    async fn indexes(
        &self,
        events: &[Loaded<CalendarEvent>],
    ) -> Result<HashMap<String, CalendarEventUidIndex>> {
        let Some(list) = &self.lists.index else {
            return Ok(HashMap::new());
        };
        let ids: Vec<Id> = events
            .iter()
            .filter_map(|loaded| loaded.instance.as_ref().ok())
            .filter(|event| event.repeatRule.is_some() || event.recurrenceId.is_some())
            .filter_map(index_key)
            .filter_map(|key| Id::parse(&format!("{list}/{key}")).ok())
            .collect();
        Ok(load_ids::<CalendarEventUidIndex>(self.sdk, &ids)
            .await?
            .into_iter()
            .filter_map(|loaded| Some((loaded.id.element().to_string(), loaded.instance.ok()?)))
            .collect())
    }

    /// Which of the series in `indexes` are all-day ones. `known` holds
    /// events that are read already.
    async fn all_day_series(
        &self,
        indexes: &HashMap<String, CalendarEventUidIndex>,
        events: impl Iterator<Item = &Loaded<CalendarEvent>>,
        known: &[Loaded<CalendarEvent>],
    ) -> Result<HashSet<String>> {
        let altered: Vec<&CalendarEvent> = events
            .filter_map(|loaded| loaded.instance.as_ref().ok())
            .filter(|event| event.recurrenceId.is_some())
            .collect();
        let wanted: HashMap<String, String> = altered
            .iter()
            .filter_map(|event| index_key(event))
            .filter_map(|key| {
                let master = indexes.get(&key)?.progenitor.as_ref()?;
                Some((id_of(master)?.to_string(), key))
            })
            .collect();
        let orphans: Vec<String> = altered
            .iter()
            .filter(|event| is_all_day(event))
            .filter(|event| {
                event
                    .recurrenceId
                    .is_some_and(|start| millis(start) % DAY_MS == 0)
            })
            .filter_map(|event| index_key(event))
            .filter(|key| !indexes.get(key).is_some_and(|i| i.progenitor.is_some()))
            .collect();
        let missing: Vec<Id> = wanted
            .keys()
            .filter(|id| !known.iter().any(|loaded| loaded.id.to_string() == **id))
            .filter_map(|id| Id::parse(id).ok())
            .collect();
        let loaded = load_ids::<CalendarEvent>(self.sdk, &missing).await?;
        Ok(known
            .iter()
            .chain(&loaded)
            .filter(|loaded| loaded.instance.as_ref().is_ok_and(is_all_day))
            .filter_map(|loaded| wanted.get(&loaded.id.to_string()).cloned())
            // An occurrence of a series the account does not have: only its
            // own times can tell.
            .chain(orphans)
            .collect())
    }

    /// The user's own reminders for `events`, by the reminder's id: how long
    /// before. `None`: it cannot be read.
    async fn reminders(
        &self,
        events: &[Loaded<CalendarEvent>],
    ) -> Result<HashMap<String, Option<String>>> {
        let ids: Vec<Id> = events
            .iter()
            .filter_map(|loaded| loaded.instance.as_ref().ok())
            .flat_map(|event| self.own_alarms(event))
            .collect();
        Ok(load_ids::<UserAlarmInfo>(self.sdk, &ids)
            .await?
            .into_iter()
            .map(|loaded| {
                let trigger = loaded
                    .instance
                    .ok()
                    .filter(|alarm| !alarm.is_incomplete())
                    .map(|alarm| alarm.alarmInfo.trigger);
                (loaded.id.to_string(), trigger)
            })
            .collect())
    }

    /// An event names the reminders of everyone the calendar is shared with.
    fn own_alarms(&self, event: &CalendarEvent) -> Vec<Id> {
        event
            .alarmInfos
            .iter()
            .filter(|id| Some(&id.list_id) == self.lists.alarms.as_ref())
            .filter_map(|id| Id::parse(&format!("{}/{}", id.list_id, id.element_id)).ok())
            .collect()
    }

    /// The rows of `events`, in their order.
    async fn rows(
        &self,
        events: Vec<Loaded<CalendarEvent>>,
        all_day: &HashSet<String>,
    ) -> Result<Vec<EventRow>> {
        let reminders = self.reminders(&events).await?;
        Ok(events
            .into_iter()
            .map(|Loaded { id, instance }| {
                let event = match instance {
                    Ok(event) => event,
                    Err(code) => return row(id, None, None, None, Some(code)),
                };
                let mut code = event.is_incomplete().then_some(Error::DecryptionFailed);
                let mut triggers = Vec::new();
                for alarm in self.own_alarms(&event) {
                    match reminders.get(&alarm.to_string()) {
                        Some(Some(trigger)) => triggers.push(trigger.clone()),
                        Some(None) => code = Some(Error::DecryptionFailed),
                        // Removed meanwhile.
                        None => {}
                    }
                }
                let uid = event
                    .uid
                    .clone()
                    .filter(|uid| !uid.is_empty())
                    .unwrap_or_else(|| id.to_string());
                let series = index_key(&event);
                let in_all_day_series = series.is_some_and(|series| all_day.contains(&series));
                let recurrence = event.recurrenceId.map(millis);
                match ical::from_event(&event, &uid, in_all_day_series, &triggers) {
                    None => row(id, Some(uid), recurrence, None, Some(Error::ContentInvalid)),
                    Some((ical, _)) if ical.len() > MAX_ICAL_BYTES => {
                        row(id, Some(uid), recurrence, None, Some(Error::EventTooLarge))
                    }
                    Some((ical, fault)) => {
                        row(id, Some(uid), recurrence, Some(ical), code.or(fault))
                    }
                }
            })
            .collect())
    }

    /// The rows of one page of a list that belong in `range`: with a series
    /// come all its altered occurrences, wherever they were moved.
    async fn page(
        &self,
        range: EventRange,
        found: Vec<Loaded<CalendarEvent>>,
        seen: &mut HashSet<String>,
    ) -> Result<Vec<EventRow>> {
        let indexes = self.indexes(&found).await?;
        let altered_of = |event: &CalendarEvent| -> Vec<Id> {
            index_key(event)
                .filter(|_| event.repeatRule.is_some() && event.recurrenceId.is_none())
                .and_then(|key| indexes.get(&key))
                .map(|index| index.alteredInstances.iter().filter_map(id_of).collect())
                .unwrap_or_default()
        };
        let wanted: Vec<Id> = found
            .iter()
            .filter_map(|loaded| loaded.instance.as_ref().ok())
            .flat_map(altered_of)
            .collect();
        let altered = load_ids::<CalendarEvent>(self.sdk, &wanted).await?;
        let mut chosen = HashSet::new();
        for loaded in &found {
            let Ok(event) = &loaded.instance else {
                // When it is cannot be told: better shown than hidden.
                chosen.insert(loaded.id.to_string());
                continue;
            };
            let own: Vec<String> = altered_of(event).iter().map(Id::to_string).collect();
            let is_wanted = range.may_hold_series(event)
                || altered
                    .iter()
                    .filter(|loaded| own.contains(&loaded.id.to_string()))
                    .any(|loaded| loaded.instance.as_ref().map_or(true, |e| range.holds(e)));
            if is_wanted {
                chosen.insert(loaded.id.to_string());
                chosen.extend(own);
            }
        }
        let is_wanted = |loaded: &Loaded<CalendarEvent>| chosen.contains(&loaded.id.to_string());
        let all_day = self
            .all_day_series(&indexes, found.iter().chain(&altered), &found)
            .await?;
        let events = found
            .into_iter()
            .chain(altered)
            .filter(is_wanted)
            .filter(|loaded| seen.insert(loaded.id.to_string()))
            .collect();
        self.rows(events, &all_day).await
    }
}

/// The id of an event's entry in the index by uid.
fn index_key(event: &CalendarEvent) -> Option<String> {
    event
        .hashedUid
        .as_ref()
        .filter(|hash| !hash.is_empty())
        .map(|hash| URL_SAFE_NO_PAD.encode(hash))
}

fn row(
    id: Id,
    uid: Option<String>,
    recurrence_ms: Option<i64>,
    ical: Option<String>,
    code: Option<Error>,
) -> EventRow {
    EventRow {
        id,
        uid,
        recurrence_ms,
        ical,
        signature: None,
        signed_by: Vec::new(),
        unsigned_fields: Vec::new(),
        code,
        color: None,
        modified_ms: None,
    }
}

impl Session {
    /// The account's calendars, the shared ones included. The calendar of
    /// contacts' birthdays is not among them: Tuta's apps make it from the
    /// contacts.
    pub async fn calendars(&self) -> Result<Vec<Calendar>> {
        let memberships = calendar_memberships(&self.sdk);
        let settings = group_settings(&self.sdk).await?;
        let ids: Vec<Id> = memberships
            .iter()
            .map(|membership| Id::from_tuple(membership.groupInfo.clone()))
            .collect();
        let infos: HashMap<String, GroupInfo> = load_ids::<GroupInfo>(&self.sdk, &ids)
            .await?
            .into_iter()
            .filter_map(|loaded| Some((loaded.id.to_string(), loaded.instance.ok()?)))
            .collect();
        let user = self.sdk.get_user();
        let mail_facade = self.sdk.mail_facade();
        let entities = mail_facade.get_crypto_entity_client();
        let mut calendars = Vec::with_capacity(memberships.len());
        for (membership, id) in memberships.iter().zip(&ids) {
            let group: Group = entities
                .load(&membership.group)
                .await
                .map_err(read_failed("calendar group"))?;
            let is_own = group.user.is_some() && group.user == user._id;
            let info = infos
                .get(&id.to_string())
                .filter(|info| !info.is_incomplete());
            let own_settings = settings
                .iter()
                .find(|settings| settings.group == membership.group);
            let name = own_settings
                .and_then(|settings| settings.name.clone())
                .filter(|name| !name.is_empty())
                .or_else(|| info.map(|info| info.name.clone()))
                .unwrap_or_default();
            let is_subscription = own_settings
                .and_then(|settings| settings.sourceUrl.as_ref())
                .is_some_and(|url| !url.is_empty());
            calendars.push(Calendar {
                id: CalendarId(membership.group.to_string()),
                name,
                description: String::new(),
                color: color(own_settings),
                kind: if is_subscription {
                    CalendarKind::Subscription
                } else {
                    CalendarKind::Personal
                },
                owner: is_own.then(|| self.login().to_string()),
                address: self.login().to_string(),
                can_write: !is_subscription
                    && (is_own
                        || membership
                            .capability
                            .is_some_and(|capability| capability >= CAPABILITY_WRITE)),
                is_hidden: false,
                is_available: info.is_some(),
            });
        }
        Ok(calendars)
    }

    /// One part of the events of `calendar` that have something in `range`:
    /// after `cursor`, an earlier part's [`CalendarEvents::next_cursor`], or
    /// the first.
    ///
    /// A series is one row with its rule, and each of its changed
    /// occurrences another one with the same uid and a `RECURRENCE-ID`; all
    /// of them come with it, also those moved out of the range. A row may
    /// come again on a later part.
    pub async fn events(
        &self,
        calendar: &CalendarId,
        range: EventRange,
        cursor: Option<&EventCursor>,
    ) -> Result<CalendarEvents> {
        let lists = Lists::of(&self.sdk, calendar).await?;
        let event_id = match cursor {
            None => Some(LogPosition::newest(&self.sdk, &lists.group).await?),
            Some(_) => None,
        };
        let reader = Reader {
            sdk: &self.sdk,
            lists: &lists,
        };
        let (first_id, last_time) = range.ids();
        let mut next = Some(cursor.map_or(Cursor::Short(None), |cursor| cursor.0.clone()));
        let (mut events, mut seen) = (Vec::new(), HashSet::new());
        for _ in 0..MAX_LIST_REQUESTS {
            if events.len() >= PAGE_SIZE {
                break;
            }
            let Some(cursor) = next.take() else {
                break;
            };
            let (list, after) = match &cursor {
                Cursor::Short(after) => (&lists.short, after.as_ref().or(first_id.as_ref())),
                Cursor::Long(after) => (&lists.long, after.as_ref()),
            };
            let mut found =
                load_range::<CalendarEvent>(&self.sdk, list, after.map(String::as_str), PAGE_SIZE)
                    .await?;
            let last = found
                .last()
                .filter(|_| found.len() >= PAGE_SIZE)
                .map(|last| last.id.element().to_string());
            next = match cursor {
                Cursor::Long(_) => last.map(|last| Cursor::Long(Some(last))),
                Cursor::Short(_) => {
                    let is_late = |element: &str| {
                        last_time.is_some_and(|end| id_time(element).is_some_and(|id| id > end))
                    };
                    found.retain(|loaded| !is_late(loaded.id.element()));
                    Some(match last.filter(|last| !is_late(last)) {
                        Some(last) => Cursor::Short(Some(last)),
                        None => Cursor::Long(None),
                    })
                }
            };
            events.extend(reader.page(range, found, &mut seen).await?);
        }
        Ok(CalendarEvents {
            events,
            next_cursor: next.map(EventCursor),
            event_id,
        })
    }

    /// What changed in `calendar` after `since`, an earlier `event_id` of
    /// this calendar. All its events count, whenever they are.
    pub async fn event_changes(
        &self,
        calendar: &CalendarId,
        since: &LogPosition,
    ) -> Result<CalendarChanges> {
        let lists = Lists::of(&self.sdk, calendar).await?;
        let found =
            changed::<CalendarEvent>(&self.sdk, &lists.group, &[&lists.short, &lists.long], since)
                .await?;
        let Some(ids) = found.ids else {
            return Ok(CalendarChanges {
                event_id: found.position,
                changes: Changes::refresh(),
            });
        };
        let loaded = load_ids::<CalendarEvent>(&self.sdk, &ids.updated).await?;
        let mut deleted = ids.deleted;
        deleted.extend(
            ids.updated
                .into_iter()
                .filter(|id| !loaded.iter().any(|loaded| loaded.id == *id)),
        );
        let reader = Reader {
            sdk: &self.sdk,
            lists: &lists,
        };
        let indexes = reader.indexes(&loaded).await?;
        let all_day = reader
            .all_day_series(&indexes, loaded.iter(), &loaded)
            .await?;
        Ok(CalendarChanges {
            event_id: found.position,
            changes: Changes {
                refresh: false,
                more: ids.more,
                deleted,
                updated: reader.rows(loaded, &all_day).await?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testserver::{attribute, new_key, Account, CALENDAR, LONG_EVENTS, SHORT_EVENTS};
    use serde_json::{json, Value};

    const HOUR: i64 = 3_600_000;
    // 2026-03-23T09:00:00Z, a Monday.
    const START: i64 = 1_774_256_400_000;

    fn event(summary: &str, uid: &str, start: i64, hours: i64) -> Value {
        json!({"summary": summary, "uid": uid, "startTime": start,
            "endTime": start + hours * HOUR})
    }

    fn weekly(mut event: Value) -> Value {
        event["repeatRule"] = json!({"frequency": 1, "endType": 0, "interval": 1,
            "timeZone": "Europe/Zurich"});
        event
    }

    fn altered(mut event: Value, original: i64) -> Value {
        event["recurrenceId"] = json!(original);
        event
    }

    fn summaries(events: &[EventRow]) -> Vec<String> {
        events
            .iter()
            .map(|event| {
                let ical = event.ical.as_deref().unwrap_or("SUMMARY:-");
                let (_, rest) = ical.split_once("SUMMARY:").unwrap();
                rest.lines().next().unwrap().to_string()
            })
            .collect()
    }

    fn calendar() -> CalendarId {
        CalendarId::parse(CALENDAR).unwrap()
    }

    fn days(start: i64, days: i64) -> EventRange {
        EventRange::new(start, start + days * DAY_MS).unwrap()
    }

    async fn week(account: &Account, start: i64) -> Vec<EventRow> {
        let session = account.session().await;
        let part = session
            .events(&calendar(), days(start, 7), None)
            .await
            .unwrap();
        assert_eq!(part.next_cursor, None);
        part.events
    }

    #[tokio::test]
    async fn calendars_are_listed_with_what_the_user_set() {
        let account = Account::new();
        for (group, capability) in [("OsharedCal-1", json!(0)), ("OsharedCal-2", json!(1))] {
            account.add_calendar(group, &new_key(), "Team", capability, ["a", "b", "c"]);
        }
        account.settings(&json!([
            {"group": [CALENDAR], "color": "AABBCC", "name": "Mine"},
            {"group": ["OsharedCal-1"], "color": "url(x)", "sourceUrl": "https://cal.test/x"}]));
        // A calendar whose key does not open its name.
        account.add_calendar(
            "Olocked----3",
            &new_key(),
            "x",
            Value::Null,
            ["a", "b", "c"],
        );
        let id = "OgroupInfo-0/Olocked----3";
        let mut info = account.server.get("GroupInfo", id).unwrap();
        info[attribute("sys", "GroupInfo", "_ownerEncSessionKey")] = json!("AAAA");
        account.server.put("GroupInfo", id, info);

        let found = account.session().await.calendars().await.unwrap();
        assert_eq!(
            serde_json::to_value(&found[0]).unwrap(),
            json!({"id": CALENDAR, "name": "Mine", "description": "", "color": "#aabbcc",
                "kind": "personal", "owner": "ada@tuta.test", "address": "ada@tuta.test",
                "can_write": true, "is_hidden": false, "is_available": true})
        );
        assert_eq!(found[1].name, "Team");
        assert_eq!(found[1].kind, CalendarKind::Subscription);
        assert_eq!((found[1].owner.clone(), found[1].can_write), (None, false));
        assert_eq!(found[1].color, "#2196f3");
        assert!(found[2].can_write && found[2].owner.is_none());
        assert!(!found[3].is_available && found[3].name.is_empty());
    }

    #[tokio::test]
    async fn a_range_holds_its_events_and_whole_series() {
        let account = Account::new();
        let add = |list, at: i64, event| account.add_event(list, &at.to_string(), event);
        add(
            SHORT_EVENTS,
            START - 14 * DAY_MS,
            event("Moved id", "1", START, 1),
        );
        add(
            SHORT_EVENTS,
            START,
            event("Before", "2", START - 30 * DAY_MS, 1),
        );
        add(
            SHORT_EVENTS,
            START + 90 * DAY_MS,
            event("Later", "3", START + 90 * DAY_MS, 1),
        );
        add(
            LONG_EVENTS,
            START - 40 * DAY_MS,
            event("Trip", "4", START - 40 * DAY_MS, 24 * 60),
        );
        let master = add(
            LONG_EVENTS,
            START - 70 * DAY_MS,
            weekly(event("Series", "5", START - 70 * DAY_MS, 1)),
        );
        // An occurrence of this week moved far out of it.
        let moved = add(
            SHORT_EVENTS,
            START + 60 * DAY_MS,
            altered(event("Moved away", "5", START + 60 * DAY_MS, 1), START),
        );
        account.index_series("5", Some(&master), &[&moved]);
        let mut ended = weekly(event("Ended", "6", START - 70 * DAY_MS, 1));
        ended["repeatRule"]["endType"] = json!(2);
        ended["repeatRule"]["endValue"] = json!(START - 20 * DAY_MS);
        let ended = add(LONG_EVENTS, START - 71 * DAY_MS, ended);

        let events = week(&account, START - DAY_MS).await;
        assert_eq!(
            summaries(&events),
            ["Moved id", "Series", "Trip", "Moved away"]
        );
        assert_eq!(events[1].id.to_string(), master);
        assert_eq!(events[1].uid.as_deref(), Some("5"));
        assert_eq!(events[3].uid.as_deref(), Some("5"));
        assert_eq!(events[3].recurrence_ms, Some(START));
        let moved_ical = events[3].ical.as_ref().unwrap();
        assert!(moved_ical.contains("RECURRENCE-ID:20260323T090000Z"));
        // The other way round: only the moved occurrence is in the range of
        // a series that has ended, and brings the series along.
        let late = add(
            SHORT_EVENTS,
            START + 1,
            altered(event("Moved here", "6", START, 1), START - 28 * DAY_MS),
        );
        account.index_series("6", Some(&ended), &[&late]);
        let events = week(&account, START - DAY_MS).await;
        assert!(summaries(&events).contains(&"Ended".to_string()));
        let here = summaries(&events)
            .iter()
            .filter(|summary| *summary == "Moved here")
            .count();
        assert_eq!(here, 1);
    }

    #[tokio::test]
    async fn an_altered_occurrence_of_an_all_day_series_names_a_date() {
        let account = Account::new();
        let day = START - START % DAY_MS;
        let master = account.add_event(
            LONG_EVENTS,
            &(day - 7 * DAY_MS).to_string(),
            weekly(event("Day", "1", day - 7 * DAY_MS, 24)),
        );
        let one = account.add_event(
            SHORT_EVENTS,
            &day.to_string(),
            altered(event("Hour", "1", START, 1), day),
        );
        account.index_series("1", Some(&master), &[&one]);
        let events = week(&account, day).await;
        assert_eq!(summaries(&events), ["Hour", "Day"]);
        let ical = events[0].ical.as_ref().unwrap();
        assert!(
            ical.contains("RECURRENCE-ID;VALUE=DATE:20260323\r\n"),
            "{ical}"
        );
        // The series is not the account's, or not any more.
        account.index_series("1", None, &[&one]);
        account.server.remove("CalendarEvent", &master);
        let events = week(&account, day).await;
        assert!(events[0]
            .ical
            .as_ref()
            .unwrap()
            .contains("RECURRENCE-ID:20260323T000000Z"));
    }

    #[tokio::test]
    async fn long_listings_come_in_parts() {
        let account = Account::new();
        for number in 0..250 {
            let at = START + number * 60_000;
            let summary = format!("S{number}");
            account.add_event(
                SHORT_EVENTS,
                &at.to_string(),
                event(&summary, &summary, at, 1),
            );
        }
        for number in 0..120 {
            let summary = format!("L{number}");
            let at = START - number * DAY_MS;
            account.add_event(
                LONG_EVENTS,
                &at.to_string(),
                weekly(event(&summary, &summary, at, 1)),
            );
        }
        let session = account.session().await;
        let (mut cursor, mut names, mut parts) = (None::<EventCursor>, Vec::new(), 0);
        loop {
            let part = session
                .events(&calendar(), days(START, 1), cursor.as_ref())
                .await
                .unwrap();
            assert_eq!(part.event_id.is_some(), parts == 0);
            assert!(part.events.len() <= 2 * PAGE_SIZE);
            names.extend(summaries(&part.events));
            parts += 1;
            // As a caller hands it back.
            cursor = part
                .next_cursor
                .map(|next| EventCursor::parse(&next.to_string()).unwrap());
            if cursor.is_none() {
                break;
            }
        }
        assert!(parts > 1);
        assert_eq!(names.len(), 370);
        assert_eq!(names.iter().collect::<HashSet<_>>().len(), 370);
    }

    #[tokio::test]
    async fn reminders_are_the_users_own() {
        let account = Account::new();
        let own = account.add_alarm("Palarm-----1", "30M");
        let mut with = event("Tea", "1", START, 1);
        with["alarmInfos"] = json!([own, ["OotherList-0", "Palarm-----2"]]);
        account.add_event(SHORT_EVENTS, &START.to_string(), with);
        let events = week(&account, START).await;
        let ical = events[0].ical.as_ref().unwrap();
        assert_eq!(ical.matches("BEGIN:VALARM").count(), 1);
        assert!(ical.contains("TRIGGER:-PT30M"));
        assert_eq!(events[0].code, None);
    }

    #[tokio::test]
    async fn an_event_that_cannot_be_read_is_listed() {
        let account = Account::new();
        let id = account.add_event(SHORT_EVENTS, &START.to_string(), event("x", "1", START, 1));
        let mut broken = account.server.get("CalendarEvent", &id).unwrap();
        broken[attribute("tutanota", "CalendarEvent", "_ownerEncSessionKey")] = json!("AAAA");
        account.server.put("CalendarEvent", &id, broken);
        account.add_event(
            SHORT_EVENTS,
            &(START + 1).to_string(),
            event("Fine", "2", START, 1),
        );
        let events = week(&account, START).await;
        assert_eq!(events[0].code, Some(Error::DecryptionFailed));
        assert_eq!((&events[0].ical, &events[0].uid), (&None, &None));
        assert_eq!(summaries(&events), ["-", "Fine"]);
    }

    #[tokio::test]
    async fn changes_come_from_the_calendars_own_log() {
        let account = Account::new();
        account.add_batch(CALENDAR, "Pbatch-----1", &[]);
        let session = account.session().await;
        let listed = session.events(&calendar(), days(START, 1), None).await;
        let since = listed.unwrap().event_id.unwrap();
        let new = account.add_event(
            SHORT_EVENTS,
            &START.to_string(),
            event("New", "1", START, 1),
        );
        let gone = format!("{SHORT_EVENTS}/MTc");
        account.add_batch(
            CALENDAR,
            "Pbatch-----2",
            &[("CalendarEvent", &new, 0), ("CalendarEvent", &gone, 2)],
        );
        let found = session.event_changes(&calendar(), &since).await.unwrap();
        assert_eq!(summaries(&found.changes.updated), ["New"]);
        assert_eq!(found.changes.deleted, [Id::parse(&gone).unwrap()]);
        assert!(!found.changes.refresh && !found.changes.more);
        assert!(account.server.writes().is_empty(), "read-only");
    }

    #[tokio::test]
    async fn bad_requests_are_refused() {
        for (start, end) in [
            (START + 1, START),
            (START, START),
            (-1, START),
            (0, MAX_EVENT_RANGE_MS + 1),
            (i64::MAX - 1, i64::MAX),
        ] {
            assert_eq!(EventRange::new(start, end).err(), Some(Error::InvalidRange));
        }
        for cursor in ["", "x:", "s:a/b", "s"] {
            assert_eq!(EventCursor::parse(cursor).err(), Some(Error::InvalidPage));
        }
        assert_eq!(CalendarId::parse("a/b").err(), Some(Error::InvalidId));
        // The user's contact group is no calendar.
        let session = Account::new().session().await;
        for group in ["Oother-----1", crate::testserver::CONTACT_GROUP] {
            let group = CalendarId::parse(group).unwrap();
            let events = session.events(&group, days(START, 1), None).await;
            assert_eq!(events.err(), Some(Error::CalendarNotFound));
        }
    }
}

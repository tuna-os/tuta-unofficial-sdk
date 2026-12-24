//! An in-process Tuta server for tests: it speaks the REST shape the SDK
//! speaks, holds one made-up account, and never touches the network.
//!
//! Instances are written as `{attribute name: value}` and turned into the
//! wire form (attribute ids, ciphertext) with the SDK's own type models and
//! keys, so a test proves the SDK's decryption and not a shortcut past it.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, LazyLock, Mutex, MutexGuard,
    },
};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use crypto_primitives::{
    aes::{Aes256Key, InitializationVector},
    key::GenericAesKey,
    randomizer_facade::RandomizerFacade,
};
use serde_json::{json, Map, Value};
use tutasdk::{
    bindings::rest_client::{
        HttpMethod, RestClient, RestClientError, RestClientOptions, RestResponse,
    },
    crypto::sha256,
    type_model_provider::{TypeModelProvider, CLIENT_TYPE_MODEL},
};

use crate::{Client, SavedSession, Session};

const ORIGIN: &str = "https://tuta.test";
const NO_ID: &str = "------------";

pub(crate) const USER: &str = "OuserId----0";
const USER_GROUP: &str = "OuserGroup-0";
pub(crate) const CONTACT_GROUP: &str = "OcontactGr-0";
pub(crate) const CONTACTS: &str = "OcontactsL-0";
pub(crate) const CALENDAR: &str = "OcalendarG-0";
pub(crate) const SHORT_EVENTS: &str = "OshortEven-0";
pub(crate) const LONG_EVENTS: &str = "OlongEvent-0";
pub(crate) const EVENT_INDEX: &str = "OeventInde-0";
const ALARMS: &str = "OalarmList-0";
const GROUP_INFOS: &str = "OgroupInfo-0";

/// The SDK's type models as JSON: its Rust types for them are private.
static MODELS: LazyLock<Value> =
    LazyLock::new(|| serde_json::to_value(&CLIENT_TYPE_MODEL.apps).expect("type models serialize"));

fn random() -> RandomizerFacade {
    RandomizerFacade::from_core(rand_core::OsRng)
}

pub(crate) fn new_key() -> GenericAesKey {
    GenericAesKey::Aes256(Aes256Key::generate(&random()))
}

fn wrap(key: &GenericAesKey, wrapped: &GenericAesKey) -> Vec<u8> {
    key.encrypt_key(wrapped, InitializationVector::generate(&random()))
}

fn model(app: &str, wanted: impl Fn(&str, &Value) -> bool) -> &'static Value {
    MODELS[app]["types"]
        .as_object()
        .expect("an app of the type models")
        .iter()
        .find(|(id, model)| wanted(id, model))
        .map(|(_, model)| model)
        .expect("a type of the type models")
}

fn model_named(app: &str, name: &str) -> &'static Value {
    model(app, |_, model| {
        model["name"]
            .as_str()
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name))
    })
}

/// The attribute id of `name` in the type `app`/`type_name`.
pub(crate) fn attribute(app: &str, type_name: &str, name: &str) -> String {
    let model = model_named(app, type_name);
    ["values", "associations"]
        .iter()
        .filter_map(|kind| model[kind].as_object())
        .flatten()
        .find(|(_, attribute)| attribute["name"] == name)
        .map(|(id, _)| id.clone())
        .unwrap_or_else(|| panic!("{type_name} has no {name}"))
}

/// The type's number, as an entity update names it.
pub(crate) fn type_id(app: &str, type_name: &str) -> String {
    model_named(app, type_name)["id"].to_string()
}

/// An instance in wire form. Encrypted attributes are encrypted with `key`;
/// attributes not given get their default.
pub(crate) fn wire(
    app: &str,
    type_name: &str,
    key: Option<&GenericAesKey>,
    fields: &Value,
) -> Value {
    wire_of(app, model_named(app, type_name), key, fields)
}

fn wire_of(app: &str, model: &Value, key: Option<&GenericAesKey>, fields: &Value) -> Value {
    static AGGREGATES: AtomicU32 = AtomicU32::new(1);
    let mut unused = fields.as_object().cloned().unwrap_or_default();
    let mut out = Map::new();
    for (id, value) in model["values"].as_object().expect("values") {
        let name = value["name"].as_str().expect("a name");
        let given = unused.remove(name).filter(|given| !given.is_null());
        let wire = match given {
            Some(given) if value["encrypted"] == true && given != "" => {
                let key = key.unwrap_or_else(|| panic!("no key for {name}"));
                let plain = match given {
                    Value::String(text) if value["type"] == "Bytes" => {
                        STANDARD.decode(text).expect("base64")
                    }
                    given => plain_text(&given).into_bytes(),
                };
                let iv = InitializationVector::generate(&random());
                json!(STANDARD.encode(key.encrypt_data(&plain, iv).expect("encrypts")))
            }
            Some(Value::Array(id_tuple)) => json!(id_tuple),
            Some(given) => json!(plain_text(&given)),
            None if name == "_id" && model["type"] == "AGGREGATED_TYPE" => {
                let number = AGGREGATES.fetch_add(1, Ordering::Relaxed);
                json!(URL_SAFE_NO_PAD.encode(number.to_be_bytes()))
            }
            None if value["cardinality"] == "ZeroOrOne" => Value::Null,
            None if value["type"] == "GeneratedId" || value["type"] == "CustomId" => json!(NO_ID),
            None => json!(""),
        };
        out.insert(id.clone(), wire);
    }
    for (id, association) in model["associations"].as_object().expect("associations") {
        let name = association["name"].as_str().expect("a name");
        let given = match unused.remove(name) {
            None | Some(Value::Null) => Vec::new(),
            // One id tuple is an array too: a list of them is always nested.
            Some(Value::Array(items)) => items,
            Some(one) => vec![one],
        };
        let items = if association["type"] == "AGGREGATION" {
            let app = association["dependency"].as_str().unwrap_or(app);
            let wanted = association["refTypeId"].to_string();
            let nested = self::model(app, |id, _| id == wanted);
            given
                .iter()
                .map(|fields| wire_of(app, nested, key, fields))
                .collect()
        } else {
            given
        };
        out.insert(id.clone(), json!(items));
    }
    assert!(unused.is_empty(), "no such attribute: {unused:?}");
    Value::Object(out)
}

fn plain_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(true) => "1".into(),
        Value::Bool(false) => "0".into(),
        other => other.to_string(),
    }
}

/// One request the SDK made: method, `type/ids`, and the body sent.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) body: Option<Value>,
}

/// A list's instances by [`sort_key`], each with its element id.
type Entries = BTreeMap<Vec<u8>, (String, Value)>;

#[derive(Default)]
struct State {
    /// Instances by lower-case type name and list id (`""` for elements).
    lists: HashMap<(String, String), Entries>,
    seen: Vec<Seen>,
    /// Statuses to answer instead, by path prefix.
    refusals: Vec<(String, u32)>,
    created: u32,
}

pub(crate) struct Server {
    state: Mutex<State>,
    hash: String,
}

/// Ids sort by their bytes; both alphabets only occur in fixtures whose
/// text order is the byte order, except custom ids, which are base64url.
fn sort_key(type_name: &str, id: &str) -> Vec<u8> {
    let custom = ["calendarevent", "calendareventuidindex"].contains(&type_name);
    if custom {
        URL_SAFE_NO_PAD.decode(id).unwrap_or_default()
    } else {
        id.as_bytes().to_vec()
    }
}

impl Server {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("the test server's state")
    }

    /// Store an instance under `id` (`list/element`, or an element id).
    pub(crate) fn put(&self, type_name: &str, id: &str, instance: Value) {
        let type_name = type_name.to_lowercase();
        let (list, element) = id.rsplit_once('/').unwrap_or(("", id));
        self.state()
            .lists
            .entry((type_name.clone(), list.to_string()))
            .or_default()
            .insert(
                sort_key(&type_name, element),
                (element.to_string(), instance),
            );
    }

    pub(crate) fn remove(&self, type_name: &str, id: &str) {
        let type_name = type_name.to_lowercase();
        let (list, element) = id.rsplit_once('/').unwrap_or(("", id));
        if let Some(entries) = self
            .state()
            .lists
            .get_mut(&(type_name.clone(), list.to_string()))
        {
            entries.remove(&sort_key(&type_name, element));
        }
    }

    pub(crate) fn get(&self, type_name: &str, id: &str) -> Option<Value> {
        let type_name = type_name.to_lowercase();
        let (list, element) = id.rsplit_once('/').unwrap_or(("", id));
        self.state()
            .lists
            .get(&(type_name.clone(), list.to_string()))?
            .get(&sort_key(&type_name, element))
            .map(|(_, instance)| instance.clone())
    }

    /// Answer `status` to every request whose `type/ids` starts with `path`.
    pub(crate) fn refuse(&self, path: &str, status: u32) {
        self.state().refusals.push((path.to_lowercase(), status));
    }

    /// The writes the SDK made, in order.
    pub(crate) fn writes(&self) -> Vec<Seen> {
        self.state()
            .seen
            .iter()
            .filter(|seen| seen.method != "GET")
            .cloned()
            .collect()
    }

    pub(crate) fn requests(&self) -> usize {
        self.state().seen.len()
    }

    fn read(&self, type_name: &str, ids: &[&str], query: &HashMap<String, String>) -> Reply {
        let state = self.state();
        let list = ids.first().copied().unwrap_or_default();
        let entries = |list: &str| state.lists.get(&(type_name.to_string(), list.to_string()));
        if let Some(wanted) = query.get("ids") {
            let found: Vec<_> = wanted
                .split(',')
                .filter_map(|id| entries(list)?.get(&sort_key(type_name, id)))
                .map(|(_, instance)| instance)
                .collect();
            return Reply::json(&found);
        }
        if let Some(start) = query.get("start") {
            let start = sort_key(type_name, start);
            let count: usize = query["count"].parse().expect("a count");
            let all = entries(list).cloned().unwrap_or_default();
            let found: Vec<Value> = if query["reverse"] == "true" {
                all.into_iter()
                    .rev()
                    .filter(|(key, _)| *key < start)
                    .take(count)
                    .map(|(_, (_, instance))| instance)
                    .collect()
            } else {
                all.into_iter()
                    .filter(|(key, _)| *key > start)
                    .take(count)
                    .map(|(_, (_, instance))| instance)
                    .collect()
            };
            return Reply::json(&found);
        }
        let (list, element) = match ids {
            [element] => ("", *element),
            [list, element] => (*list, *element),
            _ => return Reply::status(400),
        };
        match entries(list).and_then(|found| found.get(&sort_key(type_name, element))) {
            Some((_, instance)) => Reply::json(instance),
            None => Reply::status(404),
        }
    }

    fn create(&self, app: &str, type_name: &str, list: &str, mut instance: Value) -> Reply {
        let id = {
            let mut state = self.state();
            state.created += 1;
            format!("Pcreated--{:02}", state.created)
        };
        instance[attribute(app, type_name, "_id")] = json!([list, id]);
        instance[attribute(app, type_name, "_permissions")] = json!(NO_ID);
        self.put(type_name, &format!("{list}/{id}"), instance);
        Reply::json(&wire(
            "base",
            "PersistenceResourcePostReturn",
            None,
            &json!({"generatedId": id, "permissionListId": NO_ID}),
        ))
    }

    /// Apply a `sys/PatchList` the way the server's three operations read.
    fn patch(&self, type_name: &str, id: &str, patches: &Value) -> Reply {
        let Some(mut instance) = self.get(type_name, id) else {
            return Reply::status(404);
        };
        for patch in patches[attribute("sys", "PatchList", "patches")]
            .as_array()
            .expect("patches")
        {
            let field = |name| patch[attribute("sys", "Patch", name)].clone();
            let path = field("attributePath");
            let path: Vec<&str> = path.as_str().expect("a path").split('/').collect();
            let is_association = instance[path[0]].is_array();
            let value = match field("value") {
                Value::String(text) if is_association && path.len() == 1 => {
                    serde_json::from_str(&text).expect("a JSON value")
                }
                other => other,
            };
            let aggregate_id = |item: &Value, wanted: &Value| {
                item.as_object()
                    .is_some_and(|fields| fields.values().any(|field| field == wanted))
            };
            let target = &mut instance[path[0]];
            match (field("patchOperation").as_str(), path.as_slice()) {
                (Some("2"), [_]) => *target = value,
                (Some("2"), [_, aggregate, attribute]) => {
                    let wanted = json!(aggregate);
                    let item = target
                        .as_array_mut()
                        .and_then(|items| items.iter_mut().find(|i| aggregate_id(i, &wanted)));
                    match item {
                        Some(item) => item[*attribute] = value,
                        None => return Reply::status(400),
                    }
                }
                (Some("0"), [_]) => target
                    .as_array_mut()
                    .expect("a list")
                    .extend(value.as_array().expect("items").clone()),
                (Some("1"), [_]) => target.as_array_mut().expect("a list").retain(|item| {
                    !value
                        .as_array()
                        .expect("ids")
                        .iter()
                        .any(|id| aggregate_id(item, id))
                }),
                _ => return Reply::status(400),
            }
        }
        self.put(type_name, id, instance);
        Reply::status(200)
    }
}

struct Reply(u32, Option<Vec<u8>>);

impl Reply {
    fn json(value: &impl serde::Serialize) -> Self {
        Reply(200, Some(serde_json::to_vec(value).expect("JSON")))
    }
    fn status(status: u32) -> Self {
        Reply(status, None)
    }
}

#[async_trait::async_trait]
impl RestClient for Server {
    async fn request_binary(
        &self,
        url: String,
        method: HttpMethod,
        options: RestClientOptions,
    ) -> Result<RestResponse, RestClientError> {
        let rest = url
            .strip_prefix(ORIGIN)
            .and_then(|path| path.strip_prefix("/rest/"))
            .unwrap_or_else(|| panic!("a request outside the test server: {url}"));
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let query: HashMap<String, String> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(key, value)| (key.to_string(), value.replace("%2C", ",")))
            .collect();
        let mut parts = path.split('/').filter(|part| !part.is_empty());
        let (app, type_name) = (
            parts.next().unwrap_or_default().to_string(),
            parts.next().unwrap_or_default().to_lowercase(),
        );
        let ids: Vec<&str> = parts.collect();
        let body: Option<Value> = options
            .body
            .as_deref()
            .map(|body| serde_json::from_slice(body).expect("a JSON body"));
        let mut seen_path = format!("{type_name}/{}", ids.join("/"));
        if let Some(wanted) = query.get("ids").filter(|_| method == HttpMethod::DELETE) {
            seen_path = format!("{seen_path}?ids={wanted}");
        }
        let refusal = {
            let mut state = self.state();
            state.seen.push(Seen {
                method: format!("{method:?}"),
                path: seen_path.clone(),
                body: body.clone(),
            });
            state
                .refusals
                .iter()
                .find(|(path, _)| seen_path.starts_with(path))
                .map(|(_, status)| *status)
        };
        let reply = match (refusal, method) {
            (Some(status), _) => Reply::status(status),
            (None, HttpMethod::GET) => self.read(&type_name, &ids, &query),
            (None, HttpMethod::POST) => {
                self.create(&app, &type_name, ids[0], body.expect("an instance"))
            }
            (None, HttpMethod::PATCH) => {
                self.patch(&type_name, &ids.join("/"), &body.expect("a patch list"))
            }
            (None, HttpMethod::DELETE) => {
                let wanted = query.get("ids").cloned().unwrap_or_default();
                for id in wanted.split(',') {
                    self.remove(&type_name, &format!("{}/{id}", ids[0]));
                }
                Reply::status(200)
            }
            (None, HttpMethod::PUT) => Reply::status(400),
        };
        Ok(RestResponse {
            status: reply.0,
            headers: HashMap::from([("app-types-hash".to_string(), self.hash.clone())]),
            body: reply.1,
        })
    }
}

/// The made-up account `ada@tuta.test` and its server.
pub(crate) struct Account {
    pub(crate) server: Arc<Server>,
    pub(crate) client: Client,
    pub(crate) saved: SavedSession,
    pub(crate) user_group_key: GenericAesKey,
    pub(crate) contact_key: GenericAesKey,
    pub(crate) calendar_key: GenericAesKey,
    memberships: Mutex<Vec<Value>>,
    user_group: Value,
}

impl Account {
    /// An account with an empty address book and one empty calendar.
    pub(crate) fn new() -> Self {
        let models = serde_json::to_vec(&CLIENT_TYPE_MODEL.apps).expect("type models");
        let server = Arc::new(Server {
            state: Mutex::default(),
            hash: STANDARD.encode(&sha256(&models)[..5]),
        });
        let (access_key, passphrase_key) = (new_key(), new_key());
        let user_group_key = new_key();
        let user_group = json!({"symEncGKey": STANDARD.encode(wrap(&passphrase_key, &user_group_key)),
            "groupType": 0, "group": USER_GROUP,
            "groupInfo": [["OgroupInfo-0", "OuserInfo--0"]], "groupMember": [["OmemberL--0", NO_ID]]});
        let account = Account {
            client: Client::with_transport(
                ORIGIN,
                server.clone(),
                TypeModelProvider::SERVER_TYPE_MODEL_JSON_FILE_NAME,
                models,
            ),
            saved: SavedSession::for_test(
                "ada@tuta.test",
                USER,
                &URL_SAFE_NO_PAD.encode([7u8; 25]),
                wrap(&access_key, &passphrase_key),
            ),
            server,
            user_group_key,
            contact_key: new_key(),
            calendar_key: new_key(),
            memberships: Mutex::default(),
            user_group,
        };
        let session_id = crate::client::session_id_from_token(account.saved.access_token())
            .expect("a token names its session");
        account.server.put(
            "Session",
            &format!("{}/{}", session_id.list_id, session_id.element_id),
            wire(
                "sys",
                "Session",
                Some(&new_key()),
                &json!({"_id": [session_id.list_id.as_str(), session_id.element_id.as_str()],
                    "accessKey": Value::Null, "user": USER}),
            ),
        );
        account.set_access_key(&session_id, &access_key);
        account.join(CONTACT_GROUP, 6, &account.contact_key.clone(), Value::Null);
        account.add_contact_list();
        account.add_calendar(
            CALENDAR,
            &account.calendar_key.clone(),
            "",
            Value::Null,
            [SHORT_EVENTS, LONG_EVENTS, EVENT_INDEX],
        );
        account.settings(&json!([]));
        account
    }

    /// The session's access key is marked encrypted but sent in the clear.
    fn set_access_key(&self, id: &tutasdk::IdTupleCustom, key: &GenericAesKey) {
        let id = format!("{}/{}", id.list_id, id.element_id);
        let mut session = self.server.get("Session", &id).expect("the session");
        session[attribute("sys", "Session", "accessKey")] = json!(STANDARD.encode(key.as_bytes()));
        self.server.put("Session", &id, session);
    }

    /// Make the user a member of `group`.
    pub(crate) fn join(&self, group: &str, kind: i64, key: &GenericAesKey, capability: Value) {
        self.memberships.lock().expect("memberships").push(json!({
            "symEncGKey": STANDARD.encode(wrap(&self.user_group_key, key)),
            "groupType": kind, "group": group, "capability": capability,
            "groupInfo": [[GROUP_INFOS, group]], "groupMember": [["OmemberL--0", NO_ID]],
        }));
        self.save_user();
    }

    pub(crate) fn save_user(&self) {
        let memberships = self.memberships.lock().expect("memberships").clone();
        self.server.put(
            "User",
            USER,
            wire(
                "sys",
                "User",
                None,
                &json!({"_id": USER, "userGroup": self.user_group, "memberships": memberships,
                    "alarmInfoList": {"alarms": [ALARMS]}, "successfulLogins": [NO_ID], "failedLogins": [NO_ID],
                    "secondFactorAuthentications": [NO_ID]}),
            ),
        );
    }

    fn add_contact_list(&self) {
        let root_id = model_named("tutanota", "ContactList")["rootId"].clone();
        self.server.put(
            "RootInstance",
            &format!("{USER_GROUP}/{}", root_id.as_str().expect("a root id")),
            wire(
                "sys",
                "RootInstance",
                None,
                &json!({"_id": [USER_GROUP, root_id], "reference": "OcontactRo-0"}),
            ),
        );
        let instance = self.owned(
            "ContactList",
            CONTACT_GROUP,
            &self.contact_key,
            json!({"_id": "OcontactRo-0", "contacts": [CONTACTS]}),
        );
        self.server.put("ContactList", "OcontactRo-0", instance);
    }

    /// Add a calendar the user is a member of; `capability` null is their own.
    pub(crate) fn add_calendar(
        &self,
        group: &str,
        key: &GenericAesKey,
        name: &str,
        capability: Value,
        [short, long, index]: [&str; 3],
    ) {
        self.join(group, 9, key, capability.clone());
        let info = self.owned_under(
            "sys",
            "GroupInfo",
            group,
            key,
            json!({"_id": [GROUP_INFOS, group], "name": name, "groupType": 9, "group": [group]}),
        );
        self.server
            .put("GroupInfo", &format!("{GROUP_INFOS}/{group}"), info);
        let owner = if capability.is_null() {
            USER
        } else {
            "OotherUser-0"
        };
        self.server.put(
            "Group",
            group,
            wire(
                "sys",
                "Group",
                None,
                &json!({"_id": group, "type": 9, "user": [owner],
                    "groupInfo": [[GROUP_INFOS, group]], "members": ["OmemberL--0"],
                    "invitations": [NO_ID], "formerGroupKeys": {"list": [NO_ID]}}),
            ),
        );
        let root = self.owned_under(
            "tutanota",
            "CalendarGroupRoot",
            group,
            key,
            json!({"_id": group, "shortEvents": [short], "longEvents": [long],
                "index": {"list": [index]}}),
        );
        self.server.put("CalendarGroupRoot", group, root);
    }

    /// The user's calendar settings: `[{group, color, name, sourceUrl}]`.
    pub(crate) fn settings(&self, groups: &Value) {
        let instance = self.owned_under(
            "tutanota",
            "UserSettingsGroupRoot",
            USER_GROUP,
            &self.user_group_key,
            json!({"_id": USER_GROUP, "groupSettings": groups}),
        );
        self.server
            .put("UserSettingsGroupRoot", USER_GROUP, instance);
    }

    pub(crate) fn owned(
        &self,
        name: &str,
        group: &str,
        key: &GenericAesKey,
        fields: Value,
    ) -> Value {
        self.owned_under("tutanota", name, group, key, fields)
    }

    /// An instance under a fresh session key, wrapped with its group's key.
    pub(crate) fn owned_under(
        &self,
        app: &str,
        name: &str,
        group: &str,
        group_key: &GenericAesKey,
        mut fields: Value,
    ) -> Value {
        let session_key = new_key();
        fields["_ownerGroup"] = json!(group);
        fields["_ownerEncSessionKey"] = json!(STANDARD.encode(wrap(group_key, &session_key)));
        fields["_ownerKeyVersion"] = json!(0);
        wire(app, name, Some(&session_key), &fields)
    }

    /// Store a contact in the user's address book.
    pub(crate) fn add_contact(&self, id: &str, mut fields: Value) {
        fields["_id"] = json!([CONTACTS, id]);
        let instance = self.owned("Contact", CONTACT_GROUP, &self.contact_key, fields);
        self.server
            .put("Contact", &format!("{CONTACTS}/{id}"), instance);
    }

    /// Store an event in the default calendar; the id is made from `id` as
    /// the server's custom ids are.
    pub(crate) fn add_event(&self, list: &str, id: &str, mut fields: Value) -> String {
        let element = URL_SAFE_NO_PAD.encode(id);
        fields["_id"] = json!([list, element]);
        if let Some(uid) = fields["uid"].as_str() {
            fields["hashedUid"] = json!(STANDARD.encode(sha256(uid.as_bytes())));
        }
        let instance = self.owned("CalendarEvent", CALENDAR, &self.calendar_key, fields);
        let id = format!("{list}/{element}");
        self.server.put("CalendarEvent", &id, instance);
        id
    }

    /// Store the index entry of a series: its first event and the altered
    /// occurrences, by the hashed uid.
    pub(crate) fn index_series(&self, uid: &str, master: Option<&str>, altered: &[&str]) {
        let tuple = |id: &str| -> Value {
            let (list, element) = id.split_once('/').expect("a compound id");
            json!([list, element])
        };
        let id = URL_SAFE_NO_PAD.encode(sha256(uid.as_bytes()));
        let altered: Vec<Value> = altered.iter().map(|id| tuple(id)).collect();
        let progenitor: Vec<Value> = master.into_iter().map(tuple).collect();
        self.server.put(
            "CalendarEventUidIndex",
            &format!("{EVENT_INDEX}/{id}"),
            wire(
                "tutanota",
                "CalendarEventUidIndex",
                None,
                &json!({"_id": [EVENT_INDEX, id], "progenitor": progenitor,
                    "alteredInstances": altered}),
            ),
        );
    }

    /// Store one of the user's reminders; returns the id an event names.
    pub(crate) fn add_alarm(&self, id: &str, trigger: &str) -> Value {
        let instance = self.owned_under(
            "sys",
            "UserAlarmInfo",
            USER_GROUP,
            &self.user_group_key,
            json!({"_id": [ALARMS, id], "alarmInfo": {"trigger": trigger, "alarmIdentifier": "a",
                "calendarRef": {"elementId": "x", "listId": SHORT_EVENTS}}}),
        );
        self.server
            .put("UserAlarmInfo", &format!("{ALARMS}/{id}"), instance);
        json!([ALARMS, id])
    }

    /// Append a batch of `(type, id, operation)` updates to a group's log;
    /// operations are 0 create, 1 update, 2 delete.
    pub(crate) fn add_batch(&self, group: &str, id: &str, updates: &[(&str, &str, i64)]) {
        let events: Vec<Value> = updates
            .iter()
            .map(|(type_name, instance, operation)| {
                let (list, element) = instance.split_once('/').expect("a compound id");
                json!({"application": "tutanota", "typeId": type_id("tutanota", type_name),
                    "instanceListId": list, "instanceId": element, "operation": operation})
            })
            .collect();
        self.server.put(
            "EntityEventBatch",
            &format!("{group}/{id}"),
            wire(
                "sys",
                "EntityEventBatch",
                None,
                &json!({"_id": [group, id], "events": events}),
            ),
        );
    }

    pub(crate) async fn session(&self) -> Session {
        self.client
            .resume(self.saved.clone())
            .await
            .expect("the made-up account signs in")
    }
}

/// The trial of issue #135: one contact and one calendar event, read by the
/// pinned SDK from ciphertext made with the account's group keys.
#[cfg(test)]
mod tests {
    use super::*;
    use tutasdk::{
        entities::generated::tutanota::{CalendarEvent, Contact},
        IdTupleCustom, IdTupleGenerated,
    };

    #[tokio::test]
    async fn the_pinned_sdk_reads_a_contact_and_a_calendar_event() {
        let account = Account::new();
        account.add_contact(
            "Pcontact---1",
            json!({"firstName": "Grace", "lastName": "Example",
                "mailAddresses": [{"type": 1, "address": "grace@example.org"}]}),
        );
        let event = account.add_event(
            SHORT_EVENTS,
            "1700000000000",
            json!({"summary": "Tea", "startTime": 1_700_000_000_000u64,
                "endTime": 1_700_003_600_000u64, "uid": "tea@example.org"}),
        );
        let session = account.session().await;
        let client = session.sdk.mail_facade().get_crypto_entity_client();

        let contact: Contact = client
            .load(&IdTupleGenerated::new(
                tutasdk::GeneratedId(CONTACTS.into()),
                tutasdk::GeneratedId("Pcontact---1".into()),
            ))
            .await
            .expect("the contact");
        assert_eq!(contact.firstName, "Grace");
        assert_eq!(contact.mailAddresses[0].address, "grace@example.org");
        assert_eq!(contact.mailAddresses[0].r#type, 1);
        assert!(contact._errors.is_empty());

        let (list, element) = event.split_once('/').unwrap();
        let event: CalendarEvent = client
            .load(&IdTupleCustom {
                list_id: tutasdk::GeneratedId(list.into()),
                element_id: tutasdk::CustomId(element.into()),
            })
            .await
            .expect("the event");
        assert_eq!(event.summary, "Tea");
        assert_eq!(event.startTime.as_millis(), 1_700_000_000_000);
        assert!(event._errors.is_empty());
        assert!(session.sdk.contact_facade.is_own_contact(&contact));
    }
}

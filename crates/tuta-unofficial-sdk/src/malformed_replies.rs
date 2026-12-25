//! What the server sends is not trusted to have the shape it promises: any
//! part of a reply can be missing or wrong, and the operation then ends with
//! an error (or without that part), never with a panic.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, LazyLock, Mutex,
    },
};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use crypto_primitives::{
    aes::{Aes128Key, Aes256Key, InitializationVector},
    key::GenericAesKey,
    randomizer_facade::RandomizerFacade,
};
use serde_json::{json, Map, Value};
use tutasdk::{
    bindings::rest_client::{
        HttpMethod, RestClient, RestClientError, RestClientOptions, RestResponse,
    },
    crypto::sha256,
    entities::generated::tutanota::Contact,
    type_model_provider::{TypeModelProvider, CLIENT_TYPE_MODEL},
    GeneratedId,
};

use crate::{changelog::load_range, Client, SavedSession};

const ORIGIN: &str = "https://tuta.test";
const NO_ID: &str = "------------";
const USER: &str = "OuserId----0";
const USER_GROUP: &str = "OuserGroup-0";
const CONTACT_GROUP: &str = "OcontactGr-0";
const CONTACT_LIST: &str = "OcontactRo-0";
const CONTACTS: &str = "OcontactsL-0";
const FORMER_KEYS: &str = "OformerKey-0";

/// The SDK's type models as JSON: its Rust types for them are private.
static MODELS: LazyLock<Value> =
    LazyLock::new(|| serde_json::to_value(&CLIENT_TYPE_MODEL.apps).expect("type models serialize"));

fn random() -> RandomizerFacade {
    RandomizerFacade::from_core(rand_core::OsRng)
}

fn new_key() -> GenericAesKey {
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
fn attribute(app: &str, type_name: &str, name: &str) -> String {
    let model = model_named(app, type_name);
    ["values", "associations"]
        .iter()
        .filter_map(|kind| model[kind].as_object())
        .flatten()
        .find(|(_, attribute)| attribute["name"] == name)
        .map(|(id, _)| id.clone())
        .unwrap_or_else(|| panic!("{type_name} has no {name}"))
}

/// An instance in wire form. Encrypted attributes are encrypted with `key`;
/// attributes not given get their default.
fn wire(app: &str, type_name: &str, key: Option<&GenericAesKey>, fields: &Value) -> Value {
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

/// The type models of the types this server has, and nothing more: they are
/// read anew for each sign-in.
fn served_models() -> Vec<u8> {
    let mut wanted: Vec<(String, String)> = Vec::new();
    let mut found: Vec<(String, &Value)> = [
        ("sys", "Session"),
        ("sys", "User"),
        ("sys", "RootInstance"),
        ("sys", "Group"),
        ("sys", "GroupKey"),
        ("tutanota", "ContactList"),
        ("tutanota", "Contact"),
    ]
    .map(|(app, name)| (app.to_string(), model_named(app, name)))
    .into();
    while let Some((app, model)) = found.pop() {
        let type_id = model["id"].to_string();
        if wanted.contains(&(app.clone(), type_id.clone())) {
            continue;
        }
        for association in model["associations"].as_object().into_iter().flatten() {
            let association = association.1;
            if association["type"] == "AGGREGATION" {
                let app = association["dependency"].as_str().unwrap_or(&app);
                let id = association["refTypeId"].to_string();
                found.push((app.to_string(), &MODELS[app]["types"][&id]));
            }
        }
        wanted.push((app, type_id));
    }
    let mut models = MODELS.clone();
    for (app, models) in models.as_object_mut().expect("apps") {
        let types = models["types"].as_object_mut().expect("types");
        types.retain(|id, _| wanted.contains(&(app.clone(), id.clone())));
    }
    models.to_string().into_bytes()
}

/// Answers each `type/ids` with the body stored for it.
#[derive(Default)]
struct Server {
    replies: Mutex<HashMap<String, Option<Vec<u8>>>>,
    hash: String,
}

#[async_trait::async_trait]
impl RestClient for Server {
    async fn request_binary(
        &self,
        url: String,
        _: HttpMethod,
        _: RestClientOptions,
    ) -> Result<RestResponse, RestClientError> {
        let path = url.strip_prefix(ORIGIN).expect("the test server");
        let path = path.strip_prefix("/rest/").expect("a REST path");
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let path = path.split_once('/').expect("an app").1.to_lowercase();
        // The second page of a list is empty.
        let more = path.starts_with("contact/") && !query.contains("start=------------&");
        let reply = self.replies.lock().expect("replies").get(&path).cloned();
        let (status, body) = match reply {
            Some(_) if more => (200, Some(b"[]".to_vec())),
            Some(body) => (200, body),
            None => (404, None),
        };
        Ok(RestResponse {
            status,
            headers: HashMap::from([("app-types-hash".to_string(), self.hash.clone())]),
            body,
        })
    }
}

struct Account {
    server: Arc<Server>,
    replies: HashMap<String, Value>,
    models: Vec<u8>,
    token: String,
    passphrase_key: Vec<u8>,
}

impl Account {
    /// One contact, in an address book whose key is in version 1; the contact
    /// still has version 0. `new_key` makes the account's keys.
    fn new(new_key: fn() -> GenericAesKey) -> Self {
        let models = served_models();
        let [access, passphrase, user_group, contact, former] = std::array::from_fn(|_| new_key());
        let encoded =
            |key: &GenericAesKey, wrapped: &GenericAesKey| STANDARD.encode(wrap(key, wrapped));
        let token = URL_SAFE_NO_PAD.encode([7u8; 25]);
        let id = crate::client::session_id_from_token(&token).expect("a session id");
        let mut session = wire(
            "sys",
            "Session",
            None,
            &json!({"_id": [id.list_id.as_str(), id.element_id.as_str()], "user": USER}),
        );
        // Marked encrypted, but sent in the clear.
        session[attribute("sys", "Session", "accessKey")] =
            json!(STANDARD.encode(access.as_bytes()));
        let membership = |group: &str, kind: i64, version: i64, key: String| {
            json!({"symEncGKey": key, "groupType": kind, "group": group, "groupKeyVersion": version,
                "groupInfo": [["OgroupInfo-0", group]], "groupMember": [["OmemberL--0", NO_ID]]})
        };
        let user = wire(
            "sys",
            "User",
            None,
            &json!({"_id": USER,
                "userGroup": membership(USER_GROUP, 0, 0, encoded(&passphrase, &user_group)),
                "memberships": [membership(CONTACT_GROUP, 6, 1, encoded(&user_group, &contact))],
                "alarmInfoList": {"alarms": ["OalarmList-0"]}, "successfulLogins": [NO_ID],
                "failedLogins": [NO_ID], "secondFactorAuthentications": [NO_ID]}),
        );
        let root_id = model_named("tutanota", "ContactList")["rootId"]
            .as_str()
            .expect("a root id");
        let root = wire(
            "sys",
            "RootInstance",
            None,
            &json!({"_id": [USER_GROUP, root_id], "reference": CONTACT_LIST}),
        );
        let owned = |type_name, version: i64, key: &GenericAesKey, mut fields: Value| {
            let session_key = new_key();
            fields["_ownerGroup"] = json!(CONTACT_GROUP);
            fields["_ownerEncSessionKey"] = json!(encoded(key, &session_key));
            fields["_ownerKeyVersion"] = json!(version);
            wire("tutanota", type_name, Some(&session_key), &fields)
        };
        let list = owned(
            "ContactList",
            1,
            &contact,
            json!({"_id": CONTACT_LIST, "contacts": [CONTACTS]}),
        );
        let entry = owned(
            "Contact",
            0,
            &former,
            json!({"_id": [CONTACTS, "Ocontact---0"], "firstName": "Bea", "lastName": "Example",
                "mailAddresses": [{"address": "bea@example.org", "type": 0, "customTypeName": ""}]}),
        );
        let group = wire(
            "sys",
            "Group",
            None,
            &json!({"_id": CONTACT_GROUP, "type": 6, "user": [USER], "groupKeyVersion": 1,
                "groupInfo": [["OgroupInfo-0", CONTACT_GROUP]], "members": ["OmemberL--0"],
                "invitations": [NO_ID], "formerGroupKeys": {"list": [FORMER_KEYS]}}),
        );
        let former_key = wire(
            "sys",
            "GroupKey",
            None,
            &json!({"_id": [FORMER_KEYS, URL_SAFE_NO_PAD.encode("0")],
                "ownerEncGKey": encoded(&contact, &former), "ownerKeyVersion": 1}),
        );
        let replies = [
            (format!("session/{}/{}", id.list_id, id.element_id), session),
            (format!("user/{USER}"), user),
            (format!("rootinstance/{USER_GROUP}/{root_id}"), root),
            (format!("contactlist/{CONTACT_LIST}"), list),
            (format!("contact/{CONTACTS}"), json!([entry])),
            (format!("group/{CONTACT_GROUP}"), group),
            (format!("groupkey/{FORMER_KEYS}"), json!([former_key])),
        ];
        Account {
            server: Arc::new(Server {
                replies: Mutex::default(),
                hash: STANDARD.encode(&sha256(&models)[..5]),
            }),
            replies: replies
                .into_iter()
                .map(|(path, reply)| (path.to_lowercase(), reply))
                .collect(),
            models,
            token,
            passphrase_key: wrap(&access, &passphrase),
        }
    }

    /// Sign in and load the contacts, with `body` in place of the reply for
    /// `path`: how many contacts there are, or `None` for an error.
    async fn load_with(&self, path: &str, body: Option<Vec<u8>>) -> Option<usize> {
        {
            let mut replies = self.server.replies.lock().expect("replies");
            *replies = self
                .replies
                .iter()
                .map(|(path, reply)| (path.clone(), Some(reply.to_string().into_bytes())))
                .collect();
            if !path.is_empty() {
                replies.insert(path.to_string(), body);
            }
        }
        let client = Client::with_transport(
            ORIGIN,
            self.server.clone(),
            TypeModelProvider::SERVER_TYPE_MODEL_JSON_FILE_NAME,
            self.models.clone(),
        );
        let saved = SavedSession::for_test(
            "ada@tuta.test",
            USER,
            &self.token,
            self.passphrase_key.clone(),
        );
        let session = client.resume(saved).await.ok()?;
        // The address book reads the same reply on its own.
        let list = GeneratedId(CONTACTS.to_string());
        let own = load_range::<Contact>(&session.sdk, &list, None, 200).await;
        let contacts = session.sdk.contact_facade.load_all_user_contacts();
        let count = contacts.await.ok()?.len();
        assert!(!path.is_empty() || own.is_ok_and(|own| own.len() == count));
        Some(count)
    }
}

fn legacy_key() -> GenericAesKey {
    GenericAesKey::Aes128(Aes128Key::generate(&random()))
}

/// What a value is replaced with.
fn junk() -> Vec<Value> {
    let bytes = |count| json!(STANDARD.encode(vec![0u8; count]));
    vec![
        Value::Null,
        json!(true),
        json!(-1),
        json!(5_000_000_000_u64),
        json!(-5_000_000_000_i64),
        json!(1.5),
        json!(""),
        json!("-1"),
        json!("7"),
        json!("18446744073709551615"),
        json!("not base64 \u{e9}"),
        json!([]),
        json!([null]),
        json!([1]),
        json!([[]]),
        json!([["a"]]),
        json!([["a", "b"]]),
        json!(["a", "b"]),
        json!([{}]),
        json!({}),
        bytes(1),
        bytes(8),
        bytes(16),
        bytes(24),
        bytes(65),
        json!(URL_SAFE_NO_PAD.encode("18446744073709551615")),
        json!(URL_SAFE_NO_PAD.encode([0xff, 0xfe])),
    ]
}

/// Every value in `reply`, as a JSON pointer.
fn places(reply: &Value, at: &str, out: &mut Vec<String>) {
    out.push(at.to_string());
    match reply {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                places(item, &format!("{at}/{index}"), out);
            }
        }
        Value::Object(fields) => {
            for (name, value) in fields {
                places(value, &format!("{at}/{name}"), out);
            }
        }
        _ => {}
    }
}

async fn survives_junk(account: Account) {
    assert_eq!(account.load_with("", None).await, Some(1), "the fixture");
    let mut bodies: Vec<(String, String, Option<String>)> = Vec::new();
    for (path, reply) in &account.replies {
        bodies.push((path.clone(), "no body".to_string(), None));
        for body in ["", "null", "[", "[]", "{}", "7", "\u{0}"] {
            bodies.push((path.clone(), body.to_string(), Some(body.to_string())));
        }
        let mut found = Vec::new();
        places(reply, "", &mut found);
        for place in found {
            for junk in junk() {
                let mut reply = reply.clone();
                let what = format!("{place} = {junk}");
                *reply.pointer_mut(&place).expect("a place") = junk;
                bodies.push((path.clone(), what, Some(reply.to_string())));
            }
        }
    }
    let account = Arc::new(account);
    let mut panics = Vec::new();
    for (path, what, body) in bodies {
        let account = account.clone();
        let place = format!("{path}: {what}");
        let load =
            tokio::spawn(
                async move { account.load_with(&path, body.map(String::into_bytes)).await },
            );
        if load.await.is_err() {
            panics.push(place);
        }
    }
    assert!(panics.is_empty(), "{} panics: {panics:#?}", panics.len());
}

#[tokio::test]
async fn a_malformed_reply_is_no_panic() {
    survives_junk(Account::new(new_key)).await;
}

#[tokio::test]
async fn a_malformed_reply_is_no_panic_with_the_older_keys() {
    survives_junk(Account::new(legacy_key)).await;
}

#[tokio::test]
async fn a_malformed_reply_is_an_error() {
    let account = Account::new(new_key);
    for path in account.replies.keys() {
        for body in [None, Some(b"".to_vec()), Some(b"[7]".to_vec())] {
            assert_eq!(account.load_with(path, body).await, None, "{path}");
        }
    }
}

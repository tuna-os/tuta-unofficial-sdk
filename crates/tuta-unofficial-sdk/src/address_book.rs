//! The account's address book as vCards: [`Session::contacts`] lists it,
//! [`Session::contact_changes`] says what changed since, and
//! [`Session::save_contact`] and [`Session::delete_contacts`] change it.
//!
//! Only the account's own contact list is read and written, and only
//! contacts its contact group owns, as the official client's `ContactModel`
//! does. A change sends the changed attributes alone. Tuta signs no
//! contacts: a [`ContactRow`]'s `signature` is always `None`.

use crate::{
    changelog::{changed, load_ids, load_range, Changes, Listed, Loaded, LogPosition},
    contacts::empty_contact,
    diag,
    error::api_code,
    ids::{is_id_part, Id},
    mail::{IdOutcome, Outcome},
    vcard, Error, Result, Session, MAIL_BATCH_LIMIT,
};
use serde::Serialize;
use std::fmt;
use tutasdk::{
    entities::{generated::tutanota::Contact, Entity},
    ApiCallError, GeneratedId, LoggedInSdk,
};

/// Largest vCard taken or given.
pub const MAX_VCARD_BYTES: usize = 1024 * 1024;
/// Contacts in one reply.
const PAGE_SIZE: usize = 200;
/// `GroupType` of a contact group.
const CONTACT_GROUP: i64 = 6;

/// One contact.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ContactRow {
    pub id: Id,
    /// The vCard's UID: Tuta stores none, so this is `id`.
    pub uid: String,
    /// One vCard 4.0; `None` when nothing of the contact can be read.
    pub vcard: Option<String>,
    /// Always `None`: Tuta does not sign contacts.
    pub signature: Option<&'static str>,
    /// Always empty, for the same reason.
    pub unsigned_fields: Vec<String>,
    /// Why (a part of) `vcard` is missing.
    pub code: Option<Error>,
    /// Always `None`: Tuta keeps no unencrypted name.
    pub server_name: Option<String>,
    /// Always `None`: Tuta keeps no time of change.
    pub modified_ms: Option<i64>,
}

/// A vCard that can be saved: one well-formed card, of at most
/// [`MAX_VCARD_BYTES`], with a name or an address.
#[derive(Clone)]
pub struct ContactCard(String);

impl ContactCard {
    /// Check `vcard`: [`Error::ContactTooLarge`] or [`Error::InvalidContact`].
    pub fn new(vcard: &str) -> Result<Self> {
        if vcard.len() > MAX_VCARD_BYTES {
            return Err(Error::ContactTooLarge);
        }
        let mut contact = empty_contact();
        vcard::apply(&mut contact, vcard, None)?;
        if vcard::is_blank(&contact) {
            return Err(Error::InvalidContact);
        }
        Ok(ContactCard(vcard.to_string()))
    }
}

/// Never the person.
impl fmt::Debug for ContactCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactCard").finish_non_exhaustive()
    }
}

/// Where a listing goes on: a [`ContactList::next_cursor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContactCursor(String);

impl ContactCursor {
    /// Parse a cursor an earlier part gave; anything else is
    /// [`Error::InvalidPage`].
    pub fn parse(value: &str) -> Result<Self> {
        if is_id_part(value) {
            Ok(ContactCursor(value.to_string()))
        } else {
            Err(Error::InvalidPage)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One part of the address book.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ContactList {
    pub contacts: Vec<ContactRow>,
    /// Where the next part starts; `None` at the end.
    pub next_cursor: Option<ContactCursor>,
    /// For [`Session::contact_changes`]; on the first part only, taken
    /// before anything was listed.
    pub event_id: Option<LogPosition>,
}

/// What changed in the address book.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ContactChanges {
    /// For the next call.
    pub event_id: LogPosition,
    pub changes: Changes<ContactRow>,
}

fn row(id: Id, vcard: Option<String>, code: Option<Error>) -> ContactRow {
    let is_too_large = vcard.as_ref().is_some_and(|v| v.len() > MAX_VCARD_BYTES);
    ContactRow {
        uid: id.to_string(),
        id,
        vcard: vcard.filter(|_| !is_too_large),
        signature: None,
        unsigned_fields: Vec::new(),
        code: if is_too_large {
            Some(Error::ContactTooLarge)
        } else {
            code
        },
        server_name: None,
        modified_ms: None,
    }
}

fn contact_row(sdk: &LoggedInSdk, loaded: Loaded<Contact>) -> ContactRow {
    let Loaded { id, instance } = loaded;
    match instance {
        Err(code) => row(id, None, Some(code)),
        // Another group's contact has no place in this list: whoever put it
        // there could read what is saved to it.
        Ok(contact) if !sdk.contact_facade.is_own_contact(&contact) => {
            row(id, None, Some(Error::ContentInvalid))
        }
        Ok(contact) => {
            let code = contact.is_incomplete().then_some(Error::DecryptionFailed);
            let card = vcard::from_contact(&contact, &id.to_string());
            row(id, Some(card), code)
        }
    }
}

fn read_failed(error: ApiCallError) -> Error {
    diag::failed("contact list", &error);
    api_code(error, Error::RequestFailed, Error::RequestFailed)
}

/// The contact group and the list its contacts are in.
async fn address_book(sdk: &LoggedInSdk) -> Result<(GeneratedId, GeneratedId)> {
    let group = sdk
        .get_user()
        .memberships
        .iter()
        .find(|membership| membership.groupType == Some(CONTACT_GROUP))
        .map(|membership| membership.group.clone())
        .ok_or(Error::IncompleteResponse)?;
    let list = sdk
        .contact_facade
        .contact_list_id()
        .await
        .map_err(read_failed)?;
    Ok((group, list))
}

/// The contact `id` as it may be written: the user's own, all of it read.
async fn writable(sdk: &LoggedInSdk, list: &GeneratedId, id: &Id) -> Result<Contact> {
    if id.list() != list.as_str() {
        return Err(Error::ContactNotFound);
    }
    let loaded = load_ids::<Contact>(sdk, std::slice::from_ref(id)).await?;
    let contact = loaded
        .into_iter()
        .find(|loaded| loaded.id == *id)
        .ok_or(Error::ContactNotFound)?
        .instance?;
    if !sdk.contact_facade.is_own_contact(&contact) {
        return Err(Error::ContactNotFound);
    }
    if contact.is_incomplete() {
        return Err(Error::DecryptionFailed);
    }
    Ok(contact)
}

fn save_failed(stage: &'static str) -> impl FnOnce(ApiCallError) -> Error {
    move |error| {
        diag::failed(stage, &error);
        api_code(error, Error::ContactSaveFailed, Error::ContactNotFound)
    }
}

impl Session {
    /// One part of the address book: about 200 contacts after `cursor` (the
    /// [`ContactList::next_cursor`] of the part before; `None` starts).
    pub async fn contacts(&self, cursor: Option<&ContactCursor>) -> Result<ContactList> {
        let (group, list) = address_book(&self.sdk).await?;
        // Taken first: what changes while the list is read comes twice, not
        // never.
        let event_id = match cursor {
            None => Some(LogPosition::newest(&self.sdk, &group).await?),
            Some(_) => None,
        };
        let loaded = load_range::<Contact>(
            &self.sdk,
            &list,
            cursor.map(ContactCursor::as_str),
            PAGE_SIZE,
        )
        .await?;
        let next_cursor = loaded
            .last()
            .filter(|_| loaded.len() >= PAGE_SIZE)
            .map(|last| ContactCursor(last.id.element().to_string()));
        let contacts = loaded
            .into_iter()
            .map(|loaded| contact_row(&self.sdk, loaded))
            .collect();
        Ok(ContactList {
            contacts,
            next_cursor,
            event_id,
        })
    }

    /// What changed in the address book after `since`, an earlier
    /// `event_id`.
    pub async fn contact_changes(&self, since: &LogPosition) -> Result<ContactChanges> {
        let (group, list) = address_book(&self.sdk).await?;
        let found = changed::<Contact>(&self.sdk, &group, &[&list], since).await?;
        let Some(ids) = found.ids else {
            return Ok(ContactChanges {
                event_id: found.position,
                changes: Changes::refresh(),
            });
        };
        let loaded = load_ids::<Contact>(&self.sdk, &ids.updated).await?;
        let mut deleted = ids.deleted;
        // Gone since the log named them.
        deleted.extend(
            ids.updated
                .into_iter()
                .filter(|id| !loaded.iter().any(|loaded| loaded.id == *id)),
        );
        Ok(ContactChanges {
            event_id: found.position,
            changes: Changes {
                refresh: false,
                more: ids.more,
                deleted,
                updated: loaded
                    .into_iter()
                    .map(|loaded| contact_row(&self.sdk, loaded))
                    .collect(),
            },
        })
    }

    /// Store `card` as a new contact, or bring the contact `id` to it.
    ///
    /// A standard property (RFC 6350) that is missing from `card` is
    /// removed from the stored contact; what a vCard cannot say about a Tuta
    /// contact (its photo, the password for encrypted mail) stays. The
    /// returned row shows what Tuta kept: it has no place for every
    /// property.
    pub async fn save_contact(&self, id: Option<&Id>, card: &ContactCard) -> Result<ContactRow> {
        let Some(id) = id else {
            let mut contact = empty_contact();
            vcard::apply(&mut contact, &card.0, None)?;
            let created = self
                .sdk
                .contact_facade
                .create_contact(contact.clone())
                .await
                .map_err(save_failed("contact create"))?;
            let id = Id::from_tuple(created);
            let card = vcard::from_contact(&contact, &id.to_string());
            return Ok(row(id, Some(card), None));
        };
        // Refuse another contact's vCard before anything is asked of the
        // server.
        vcard::apply(&mut empty_contact(), &card.0, Some(&id.to_string()))?;
        let (_, list) = address_book(&self.sdk).await?;
        let stored = writable(&self.sdk, &list, id).await?;
        let mut contact = stored.clone();
        vcard::apply(&mut contact, &card.0, Some(&id.to_string()))?;
        self.sdk
            .contact_facade
            .update_contact(&stored, contact.clone())
            .await
            .map_err(save_failed("contact change (Contact patch)"))?;
        let card = vcard::from_contact(&contact, &id.to_string());
        Ok(row(id.clone(), Some(card), None))
    }

    /// Delete contacts for good, at most [`MAIL_BATCH_LIMIT`]. An id that is
    /// not a contact of the account's own list is `contact_not_found`.
    pub async fn delete_contacts(&self, ids: &[Id]) -> Result<Vec<IdOutcome>> {
        if ids.len() > MAIL_BATCH_LIMIT {
            return Err(Error::InvalidBatch);
        }
        let (_, list) = address_book(&self.sdk).await?;
        let own: Vec<Id> = ids
            .iter()
            .filter(|id| id.list() == list.as_str())
            .cloned()
            .collect();
        // The server deletes unknown ids silently; look first, so that a
        // caller learns which there were.
        let stored: Vec<Id> = load_ids::<Contact>(&self.sdk, &own)
            .await?
            .into_iter()
            .map(|loaded| loaded.id)
            .collect();
        let elements: Vec<GeneratedId> = stored
            .iter()
            .map(|id| GeneratedId(id.element().to_string()))
            .collect();
        let deleted = self
            .sdk
            .get_entity_client()
            .erase_list_elements(&Contact::type_ref(), &list, &elements)
            .await
            .map_err(|error| {
                diag::failed("contact delete", &error);
                api_code(error, Error::RequestFailed, Error::ContactNotFound)
            });
        Ok(ids
            .iter()
            .map(|id| IdOutcome {
                id: id.clone(),
                code: match deleted {
                    _ if !stored.contains(id) => Outcome::Failed(Error::ContactNotFound),
                    Ok(()) => Outcome::Applied,
                    Err(error) => Outcome::Failed(error),
                },
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testserver::{attribute, Account, CALENDAR, CONTACTS, CONTACT_GROUP as GROUP};
    use serde_json::json;

    fn id(element: &str) -> Id {
        Id::parse(&format!("{CONTACTS}/{element}")).unwrap()
    }

    fn card(vcard: &str) -> ContactCard {
        ContactCard::new(vcard).unwrap()
    }

    fn ada() -> Account {
        let account = Account::new();
        account.add_contact(
            "Pcontact---1",
            json!({"firstName": "Grace", "lastName": "Example", "presharedPassword": "open sesame",
                "phoneticFirst": "grejs",
                "mailAddresses": [{"type": 1, "address": "grace@example.org"},
                    {"type": 0, "address": "home@example.org"}],
                "phoneNumbers": [{"type": 2, "number": "+41 44 000 00 00"}]}),
        );
        account
    }

    #[tokio::test]
    async fn the_address_book_is_listed_in_parts() {
        let account = Account::new();
        for number in 0..PAGE_SIZE + 1 {
            account.add_contact(
                &format!("Pcontact-{number:03}"),
                json!({"firstName": "Grace", "lastName": number.to_string()}),
            );
        }
        account.add_batch(GROUP, "Pbatch-----1", &[]);
        let session = account.session().await;
        let first = session.contacts(None).await.unwrap();
        assert_eq!(first.contacts.len(), PAGE_SIZE);
        assert!(first
            .event_id
            .unwrap()
            .to_string()
            .starts_with("Pbatch-----1/"));
        let second = session.contacts(first.next_cursor.as_ref()).await.unwrap();
        assert_eq!(second.contacts.len(), 1);
        assert_eq!((second.next_cursor, second.event_id), (None, None));
        let row = &second.contacts[0];
        assert_eq!(row.id, id("Pcontact-200"));
        assert_eq!(row.uid, row.id.to_string());
        assert!(row.vcard.as_ref().unwrap().contains("\r\nFN:Grace 200\r\n"));
        assert_eq!(row.code, None);
        assert_eq!(ContactCursor::parse("a/b").err(), Some(Error::InvalidPage));
    }

    #[tokio::test]
    async fn a_contact_that_cannot_be_read_costs_no_other() {
        let account = ada();
        account.add_contact("Pcontact---2", json!({"firstName": "Broken"}));
        account.add_contact("Pcontact---3", json!({"firstName": "Foreign"}));
        account.add_contact(
            "Pcontact---4",
            // The type of an address is a number.
            json!({"firstName": "Half", "mailAddresses": [
                {"type": "x", "address": "half@example.org", "customTypeName": ""}]}),
        );
        let edit = |element: &str, name: &str, value: serde_json::Value| {
            let id = format!("{CONTACTS}/{element}");
            let mut contact = account.server.get("Contact", &id).unwrap();
            contact[attribute("tutanota", "Contact", name)] = value;
            account.server.put("Contact", &id, contact);
        };
        edit("Pcontact---2", "_ownerEncSessionKey", json!("AAAA"));
        // Under the calendar's key: readable, but not the contact group's.
        let foreign = account.owned_under(
            "tutanota",
            "Contact",
            CALENDAR,
            &account.calendar_key,
            json!({"_id": [CONTACTS, "Pcontact---3"], "firstName": "Foreign"}),
        );
        account
            .server
            .put("Contact", &format!("{CONTACTS}/Pcontact---3"), foreign);
        let session = account.session().await;
        let rows = session.contacts(None).await.unwrap().contacts;
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].code, None);
        assert_eq!(rows[1].code, Some(Error::DecryptionFailed));
        assert_eq!(rows[1].vcard, None);
        assert_eq!(rows[2].code, Some(Error::ContentInvalid));
        assert_eq!(rows[2].vcard, None);
        assert_eq!(rows[3].code, Some(Error::DecryptionFailed));
        assert!(rows[3].vcard.as_ref().unwrap().contains("Half"));
        // Nor are they changed.
        let card = card("BEGIN:VCARD\nVERSION:4.0\nFN:New Name\nEND:VCARD\n");
        for (element, code) in [
            ("Pcontact---2", Error::DecryptionFailed),
            ("Pcontact---3", Error::ContactNotFound),
            ("Pcontact---4", Error::DecryptionFailed),
            ("Pcontact---9", Error::ContactNotFound),
        ] {
            let saved = session.save_contact(Some(&id(element)), &card).await;
            assert_eq!(saved.err(), Some(code), "{element}");
        }
        assert!(account.server.writes().is_empty());
    }

    #[tokio::test]
    async fn changes_come_from_the_contact_groups_log() {
        let account = ada();
        account.add_batch(GROUP, "Pbatch-----1", &[]);
        let session = account.session().await;
        let start = session.contacts(None).await.unwrap().event_id.unwrap();
        account.add_contact("Pcontact---2", json!({"firstName": "New"}));
        let of = |element: &str| format!("{CONTACTS}/{element}");
        account.add_batch(
            GROUP,
            "Pbatch-----2",
            &[
                ("Contact", &of("Pcontact---2"), 0),
                ("Contact", &of("Pcontact---3"), 0),
                ("Contact", "Oother-----0/Pcontact---4", 0),
            ],
        );
        account.add_batch(
            GROUP,
            "Pbatch-----3",
            &[
                ("Contact", &of("Pcontact---3"), 2),
                ("Contact", &of("Pcontact---5"), 1),
            ],
        );
        let found = session.contact_changes(&start).await.unwrap();
        assert!(found.event_id.to_string().starts_with("Pbatch-----3/"));
        assert!(!found.changes.refresh && !found.changes.more);
        assert_eq!(
            found.changes.deleted,
            [id("Pcontact---3"), id("Pcontact---5")]
        );
        assert_eq!(found.changes.updated.len(), 1);
        assert_eq!(found.changes.updated[0].id, id("Pcontact---2"));
        let quiet = session.contact_changes(&found.event_id).await.unwrap();
        assert!(quiet.changes.updated.is_empty() && quiet.changes.deleted.is_empty());

        let old = LogPosition::parse("Pbatch-----1/1000").unwrap();
        assert!(session.contact_changes(&old).await.unwrap().changes.refresh);
    }

    #[tokio::test]
    async fn a_change_sends_the_changed_attributes_alone() {
        let account = ada();
        let session = account.session().await;
        let id = id("Pcontact---1");
        let before = session.contacts(None).await.unwrap().contacts.remove(0);
        let shown = before.vcard.clone().unwrap();
        let same = session
            .save_contact(Some(&id), &card(&shown))
            .await
            .unwrap();
        assert_eq!(same, before);
        assert!(account.server.writes().is_empty(), "nothing changed");

        let changed = shown
            .replace("N:Example;", "N:Sample;")
            .replace("TYPE=work:grace@", "TYPE=work:g@")
            .replace("EMAIL;TYPE=home:home@example.org\r\n", "")
            .replace("END:VCARD", "NOTE:hello\r\nEND:VCARD");
        let saved = session
            .save_contact(Some(&id), &card(&changed))
            .await
            .unwrap();
        let writes = account.server.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].method, "PATCH");
        let body = writes[0].body.as_ref().unwrap();
        let paths: Vec<String> = body[attribute("sys", "PatchList", "patches")]
            .as_array()
            .unwrap()
            .iter()
            .map(|patch| {
                let path = &patch[attribute("sys", "Patch", "attributePath")];
                let path = path.as_str().unwrap();
                path.split('/').next().unwrap().to_string()
            })
            .collect();
        let allowed = ["lastName", "comment", "mailAddresses"]
            .map(|name| attribute("tutanota", "Contact", name));
        assert!(paths.iter().all(|path| allowed.contains(path)), "{paths:?}");
        assert!(allowed.iter().all(|path| paths.contains(path)), "{paths:?}");
        for plain in ["Sample", "hello", "g@example.org"] {
            assert!(!body.to_string().contains(plain));
        }

        let after = session.contacts(None).await.unwrap().contacts.remove(0);
        assert_eq!(after, saved);
        let after = after.vcard.unwrap();
        assert!(after.contains("N:Sample;Grace;;;") && after.contains("NOTE:hello"));
        assert!(after.contains("g@example.org") && !after.contains("home@example.org"));
        assert!(after.contains("X-PHONETIC-FIRST-NAME:grejs"));
        let stored = session.sdk.contact_facade.load_all_user_contacts().await;
        assert_eq!(
            stored.unwrap()[0].presharedPassword.as_deref(),
            Some("open sesame")
        );
    }

    #[tokio::test]
    async fn a_new_contact_is_created_in_the_accounts_own_list() {
        let account = Account::new();
        let session = account.session().await;
        let new = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:elsewhere\r\nFN:Grace Example\r\n\
            EMAIL;TYPE=work:grace@example.org\r\nX-UNKNOWN:lost\r\nEND:VCARD\r\n";
        let saved = session.save_contact(None, &card(new)).await.unwrap();
        assert_eq!(saved.id.list(), CONTACTS);
        assert_eq!(saved.uid, saved.id.to_string());
        assert!(!saved.vcard.as_ref().unwrap().contains("X-UNKNOWN"));
        let listed = session.contacts(None).await.unwrap().contacts;
        assert_eq!(listed, [saved]);
        account.server.refuse("contact/", 507);
        let refused = session.save_contact(None, &card(new)).await;
        assert_eq!(refused.err(), Some(Error::ContactSaveFailed));
    }

    #[tokio::test]
    async fn bad_vcards_are_refused_without_a_request() {
        let blank = "BEGIN:VCARD\nVERSION:4.0\nFN:\nEND:VCARD\n";
        let huge = "x".repeat(MAX_VCARD_BYTES + 1);
        for (vcard, code) in [
            ("nonsense", Error::InvalidContact),
            (blank, Error::InvalidContact),
            (huge.as_str(), Error::ContactTooLarge),
        ] {
            assert_eq!(ContactCard::new(vcard).err(), Some(code));
        }
        let account = ada();
        let session = account.session().await;
        let requests = account.server.requests();
        let other = card("BEGIN:VCARD\nVERSION:4.0\nUID:a/b\nFN:x\nEND:VCARD\n");
        let saved = session
            .save_contact(Some(&id("Pcontact---1")), &other)
            .await;
        assert_eq!(saved.err(), Some(Error::InvalidContact));
        assert_eq!(account.server.requests(), requests);
    }

    #[tokio::test]
    async fn contacts_are_deleted_from_the_own_list_only() {
        let account = ada();
        account.add_contact("Pcontact---2", json!({"firstName": "Stays"}));
        let session = account.session().await;
        let ids = [
            id("Pcontact---1"),
            id("Pcontact---9"),
            Id::parse("Oother-----0/Pcontact---2").unwrap(),
        ];
        let outcomes = session.delete_contacts(&ids).await.unwrap();
        assert_eq!(
            serde_json::to_value(&outcomes).unwrap(),
            json!([{"id": ids[0].to_string(), "code": null},
                {"id": ids[1].to_string(), "code": "contact_not_found"},
                {"id": ids[2].to_string(), "code": "contact_not_found"}])
        );
        let writes = account.server.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].method, "DELETE");
        assert_eq!(
            writes[0].path,
            format!("contact/{CONTACTS}?ids=Pcontact---1")
        );
        let left = session.contacts(None).await.unwrap().contacts;
        assert_eq!(left.len(), 1);
        // Nothing to delete: nothing is sent.
        session.delete_contacts(&ids).await.unwrap();
        assert_eq!(account.server.writes().len(), 1);
        assert_eq!(
            session
                .delete_contacts(&vec![ids[0].clone(); MAIL_BATCH_LIMIT + 1])
                .await
                .err(),
            Some(Error::InvalidBatch)
        );
    }
}

//! Contacts and calendars: the requests and replies the Proton SDK's helper
//! has too, so that one caller can speak to both. What Tuta has nothing for
//! (signatures, a total, times of change) is `null` or empty.

use crate::protocol::{batch, resume, value};
use serde::Deserialize;
use serde_json::{json, Value};
use tuta_unofficial_sdk::{
    CalendarId, Client, ContactCard, ContactCursor, Error, EventCursor, EventRange, Id,
    LogPosition, Result, SavedSession,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactsSync {
    session: SavedSession,
    /// The `next_cursor` of the part before.
    cursor: Option<String>,
    /// An earlier `event_id`: what changed instead of everything.
    since: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactSave {
    session: SavedSession,
    /// The contact to change; absent makes a new one.
    id: Option<String>,
    vcard: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactDelete {
    session: SavedSession,
    ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Calendars {
    session: SavedSession,
}

/// Either a range of time, with an optional cursor, or `since`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CalendarEvents {
    session: SavedSession,
    calendar: String,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    cursor: Option<String>,
    since: Option<String>,
}

pub(crate) async fn contacts_sync(client: &Client, r: ContactsSync) -> Result<Value> {
    if r.cursor.is_some() && r.since.is_some() {
        return Err(Error::InvalidRequest);
    }
    let since = r.since.as_deref().map(LogPosition::parse).transpose()?;
    let cursor = r.cursor.as_deref().map(ContactCursor::parse).transpose()?;
    let session = resume(client, r.session).await?;
    let mut reply = match since {
        Some(since) => changes_reply("contacts", value(session.contact_changes(&since).await?)),
        None => listing_reply(value(session.contacts(cursor.as_ref()).await?)),
    };
    reply["total"] = Value::Null;
    reply["all_ids"] = Value::Null;
    Ok(reply)
}

/// A listing's reply: it has every key the reply about changes has.
fn listing_reply(mut found: Value) -> Value {
    found["changes"] = Value::Null;
    found
}

/// The reply about changes: it has every key a listing's reply has.
fn changes_reply(rows: &str, mut found: Value) -> Value {
    found[rows] = json!([]);
    found["next_cursor"] = Value::Null;
    found
}

pub(crate) async fn contact_save(client: &Client, r: ContactSave) -> Result<Value> {
    let id = r.id.as_deref().map(Id::parse).transpose()?;
    let card = ContactCard::new(&r.vcard)?;
    let session = resume(client, r.session).await?;
    Ok(json!({"contact": session.save_contact(id.as_ref(), &card).await?}))
}

pub(crate) async fn contact_delete(client: &Client, r: ContactDelete) -> Result<Value> {
    let ids = batch(&r.ids)?;
    let session = resume(client, r.session).await?;
    Ok(json!({"outcomes": session.delete_contacts(&ids).await?}))
}

pub(crate) async fn calendars(client: &Client, r: Calendars) -> Result<Value> {
    let session = resume(client, r.session).await?;
    Ok(json!({"calendars": session.calendars().await?}))
}

pub(crate) async fn calendar_events(client: &Client, r: CalendarEvents) -> Result<Value> {
    let calendar = CalendarId::parse(&r.calendar)?;
    let mut reply = match (r.start_ms, r.end_ms, r.since) {
        (Some(start), Some(end), None) => {
            let range = EventRange::new(start, end)?;
            let cursor = r.cursor.as_deref().map(EventCursor::parse).transpose()?;
            let session = resume(client, r.session).await?;
            listing_reply(value(
                session.events(&calendar, range, cursor.as_ref()).await?,
            ))
        }
        (None, None, Some(since)) if r.cursor.is_none() => {
            let since = LogPosition::parse(&since)?;
            let session = resume(client, r.session).await?;
            changes_reply(
                "events",
                value(session.event_changes(&calendar, &since).await?),
            )
        }
        _ => return Err(Error::InvalidRequest),
    };
    reply["calendar"] = value(calendar);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tuta_unofficial_sdk::{Changes, ContactChanges, ContactList};

    #[test]
    fn a_listing_and_changes_have_the_same_keys() {
        let position = LogPosition::parse("Pbatch-----1/17").unwrap();
        let listing = listing_reply(value(ContactList {
            contacts: Vec::new(),
            next_cursor: Some(ContactCursor::parse("Pcontact---1").unwrap()),
            event_id: Some(position.clone()),
        }));
        let changes = changes_reply(
            "contacts",
            value(ContactChanges {
                event_id: position,
                changes: Changes {
                    refresh: false,
                    more: true,
                    deleted: vec![Id::parse("a/b").unwrap()],
                    updated: Vec::new(),
                },
            }),
        );
        assert_eq!(
            listing,
            json!({"contacts": [], "next_cursor": "Pcontact---1",
                "event_id": "Pbatch-----1/17", "changes": null})
        );
        assert_eq!(
            changes,
            json!({"contacts": [], "next_cursor": null, "event_id": "Pbatch-----1/17",
                "changes": {"refresh": false, "more": true, "deleted": ["a/b"], "updated": []}})
        );
    }
}

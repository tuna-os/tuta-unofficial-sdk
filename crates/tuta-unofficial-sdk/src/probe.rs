//! A first, read-only trial of contacts and calendars (#135): one own
//! contact and one calendar event, read and decrypted by the pinned SDK.
//! Provisional: the vCard and iCalendar APIs will replace it.
//!
//! What it returns is account data: the types have no Debug form, carry no
//! contact password, and nothing here reaches the diagnostics.

use crate::{
    contacts::{load_contacts, transport_or},
    diag, Error, Result, Session,
};
use tutasdk::{
    date::{calendar_facade::BIRTHDAY_CALENDAR_BASE_ID, DateTime},
    entities::generated::tutanota::{CalendarEvent, CalendarRepeatRule, Contact as SdkContact},
    ApiCallError,
};

/// A contact's names, mail addresses and phone numbers.
pub struct Contact {
    pub first_name: String,
    pub last_name: String,
    pub mail_addresses: Vec<String>,
    pub phone_numbers: Vec<String>,
}

/// A calendar event. Times are milliseconds since the Unix epoch.
pub struct Event {
    pub summary: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub repeat: Option<Repeat>,
}

/// An event's repeat rule, in the values Tuta stores.
pub struct Repeat {
    pub frequency: Frequency,
    pub interval: i64,
    pub end: RepeatEnd,
    /// The start times of the instances left out, in milliseconds.
    pub excluded_ms: Vec<u64>,
    pub time_zone: String,
    /// The `BY*` rules as (Tuta's rule type, value).
    pub advanced: Vec<(i64, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frequency {
    Daily,
    Weekly,
    Monthly,
    Annually,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeatEnd {
    Never,
    /// After this many instances.
    Count(i64),
    /// At this time, in milliseconds.
    Until(i64),
    Unknown,
}

/// The first contact that decrypted whole.
fn contact_of(contacts: &[SdkContact]) -> Option<Contact> {
    let contact = contacts.iter().find(|contact| contact._errors.is_empty())?;
    Some(Contact {
        first_name: contact.firstName.clone(),
        last_name: contact.lastName.clone(),
        mail_addresses: contact
            .mailAddresses
            .iter()
            .map(|entry| entry.address.clone())
            .collect(),
        phone_numbers: contact
            .phoneNumbers
            .iter()
            .map(|entry| entry.number.clone())
            .collect(),
    })
}

/// The first event that decrypted whole.
fn event_of(events: &[CalendarEvent]) -> Option<Event> {
    let event = events.iter().find(|event| event._errors.is_empty())?;
    Some(Event {
        summary: event.summary.clone(),
        start_ms: event.startTime.as_millis(),
        end_ms: event.endTime.as_millis(),
        repeat: event.repeatRule.as_ref().map(repeat_of),
    })
}

/// The numbers are the SDK's `RepeatPeriod` and `EndType`.
fn repeat_of(rule: &CalendarRepeatRule) -> Repeat {
    Repeat {
        frequency: match rule.frequency {
            0 => Frequency::Daily,
            1 => Frequency::Weekly,
            2 => Frequency::Monthly,
            3 => Frequency::Annually,
            _ => Frequency::Unknown,
        },
        interval: rule.interval,
        end: match (rule.endType, rule.endValue) {
            (0, _) => RepeatEnd::Never,
            (1, Some(count)) => RepeatEnd::Count(count),
            (2, Some(until)) => RepeatEnd::Until(until),
            _ => RepeatEnd::Unknown,
        },
        excluded_ms: rule
            .excludedDates
            .iter()
            .map(|excluded| excluded.date.as_millis())
            .collect(),
        time_zone: rule.timeZone.clone(),
        advanced: rule
            .advancedRules
            .iter()
            .map(|advanced| (advanced.ruleType, advanced.interval.clone()))
            .collect(),
    }
}

/// One contact of the user's own contact group, or `None` when it has none.
pub async fn own_contact(session: &Session) -> Result<Option<Contact>> {
    Ok(contact_of(&load_contacts(&session.sdk).await?))
}

/// One event between the days of `from_ms` and `to_ms` (milliseconds since
/// the Unix epoch, the end day excluded), from the first calendar that has
/// one; the birthday calendar the SDK makes up from contacts is left out.
/// `None` also when the SDK could not list the calendars, which it does not
/// report as an error.
pub async fn calendar_event(session: &Session, from_ms: u64, to_ms: u64) -> Result<Option<Event>> {
    let calendars = session.sdk.calendar_facade();
    let mut ids: Vec<_> = calendars
        .get_calendars_render_data()
        .await
        .map_err(|error| failed("calendar list", &error))?
        .into_keys()
        .filter(|id| !id.as_str().contains(BIRTHDAY_CALENDAR_BASE_ID))
        .collect();
    ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    for id in ids {
        let events = calendars
            .get_calendar_events(
                &id,
                DateTime::from_millis(from_ms),
                DateTime::from_millis(to_ms),
            )
            .await
            .map_err(|error| failed("calendar events", &error))?;
        if let Some(event) =
            event_of(&events.short_events).or_else(|| event_of(&events.long_events))
        {
            return Ok(Some(event));
        }
    }
    Ok(None)
}

fn failed(stage: &'static str, error: &ApiCallError) -> Error {
    diag::failed(stage, error);
    transport_or(error, Error::RequestFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tutasdk::entities::generated::{
        sys::DateWrapper,
        tutanota::{AdvancedRepeatRule, ContactMailAddress, ContactPhoneNumber},
    };

    fn contact(first_name: &str) -> SdkContact {
        SdkContact {
            _id: None,
            _permissions: tutasdk::GeneratedId::min_id(),
            _format: 0,
            _ownerEncSessionKey: None,
            firstName: first_name.into(),
            lastName: "Lovelace".into(),
            company: String::new(),
            role: String::new(),
            oldBirthdayDate: None,
            comment: String::new(),
            presharedPassword: Some("secret".into()),
            _ownerGroup: None,
            nickname: None,
            title: None,
            birthdayIso: None,
            middleName: None,
            nameSuffix: None,
            phoneticFirst: None,
            phoneticMiddle: None,
            phoneticLast: None,
            department: None,
            _ownerKeyVersion: None,
            _kdfNonce: None,
            mailAddresses: vec![ContactMailAddress {
                _id: None,
                r#type: 0,
                address: "ada@example.org".into(),
                customTypeName: String::new(),
                _errors: Default::default(),
            }],
            phoneNumbers: vec![ContactPhoneNumber {
                _id: None,
                r#type: 0,
                number: "+44 1".into(),
                customTypeName: String::new(),
                _errors: Default::default(),
            }],
            addresses: Vec::new(),
            socialIds: Vec::new(),
            oldBirthdayAggregate: None,
            photo: None,
            customDate: Vec::new(),
            websites: Vec::new(),
            relationships: Vec::new(),
            messengerHandles: Vec::new(),
            pronouns: Vec::new(),
            _errors: Default::default(),
        }
    }

    fn event(summary: &str, repeat: Option<CalendarRepeatRule>) -> CalendarEvent {
        CalendarEvent {
            _id: None,
            _permissions: tutasdk::GeneratedId::min_id(),
            _format: 0,
            _ownerGroup: None,
            _ownerEncSessionKey: None,
            summary: summary.into(),
            description: String::new(),
            startTime: DateTime::from_millis(1_000),
            endTime: DateTime::from_millis(2_000),
            location: String::new(),
            uid: None,
            hashedUid: None,
            sequence: 0,
            invitedConfidentially: None,
            recurrenceId: None,
            _ownerKeyVersion: None,
            sender: None,
            pendingInvitation: None,
            _kdfNonce: None,
            startTimeZone: None,
            endTimeZone: None,
            repeatRule: repeat,
            alarmInfos: Vec::new(),
            attendees: Vec::new(),
            organizer: None,
            _errors: Default::default(),
        }
    }

    fn rule(frequency: i64, end_type: i64, end_value: Option<i64>) -> CalendarRepeatRule {
        CalendarRepeatRule {
            _id: None,
            frequency,
            endType: end_type,
            endValue: end_value,
            interval: 2,
            timeZone: "Europe/Berlin".into(),
            excludedDates: vec![DateWrapper {
                _id: None,
                date: DateTime::from_millis(5_000),
                _errors: Default::default(),
            }],
            advancedRules: vec![AdvancedRepeatRule {
                _id: None,
                ruleType: 2,
                interval: "MO".into(),
                _errors: Default::default(),
            }],
            _errors: Default::default(),
        }
    }

    /// A value that failed to decrypt is left empty and named in `_errors`.
    fn broken() -> tutasdk::entities::Errors {
        serde_json::from_str(r#"{"1":"Null"}"#).unwrap()
    }

    #[test]
    fn a_contact_is_converted_without_its_password() {
        let mut unreadable = contact("");
        unreadable._errors = broken();
        let converted = contact_of(&[unreadable, contact("Ada")]).expect("a contact");
        assert_eq!(converted.first_name, "Ada");
        assert_eq!(converted.last_name, "Lovelace");
        assert_eq!(converted.mail_addresses, ["ada@example.org"]);
        assert_eq!(converted.phone_numbers, ["+44 1"]);
        assert!(contact_of(&[]).is_none());
    }

    #[test]
    fn an_event_is_converted_with_its_repeat_rule() {
        let mut unreadable = event("", None);
        unreadable._errors = broken();
        let events = [unreadable, event("Tea", Some(rule(1, 1, Some(10))))];
        let converted = event_of(&events).expect("an event");
        assert_eq!(converted.summary, "Tea");
        assert_eq!((converted.start_ms, converted.end_ms), (1_000, 2_000));
        let repeat = converted.repeat.expect("a repeat rule");
        assert_eq!(repeat.frequency, Frequency::Weekly);
        assert_eq!(repeat.interval, 2);
        assert_eq!(repeat.end, RepeatEnd::Count(10));
        assert_eq!(repeat.excluded_ms, [5_000]);
        assert_eq!(repeat.time_zone, "Europe/Berlin");
        assert_eq!(repeat.advanced, [(2, "MO".to_string())]);
        assert!(event_of(&[event("Once", None)]).unwrap().repeat.is_none());
    }

    #[test]
    fn repeat_values_map_to_their_names() {
        let repeat = |frequency, end_type, end_value| {
            event_of(&[event("", Some(rule(frequency, end_type, end_value)))])
                .and_then(|event| event.repeat)
                .map(|repeat| (repeat.frequency, repeat.end))
                .expect("a repeat rule")
        };
        assert_eq!(repeat(0, 0, None), (Frequency::Daily, RepeatEnd::Never));
        assert_eq!(
            repeat(2, 2, Some(9)),
            (Frequency::Monthly, RepeatEnd::Until(9))
        );
        assert_eq!(
            repeat(3, 1, None),
            (Frequency::Annually, RepeatEnd::Unknown)
        );
        assert_eq!(repeat(9, 9, None), (Frequency::Unknown, RepeatEnd::Unknown));
    }

    /// The SDK expands repeating events while loading them; its log must not
    /// carry their titles (`sdk-patches/09-quiet-event-title-log.patch`).
    #[test]
    fn the_sdk_logs_no_event_title() {
        let source = include_str!(
            "../../../prepared/sdk/generated/tuta-sdk/rust/sdk/src/date/calendar_facade.rs"
        );
        assert!(!source.contains("event.summary"));
    }
}

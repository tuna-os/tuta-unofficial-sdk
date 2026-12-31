//! A Tuta calendar event as iCalendar (RFC 5545), following the official
//! client's `CalendarExporter.ts` (tutanota, GPL-3.0). It differs where the
//! exporter relies on the reader: dates of an all-day series are written as
//! dates everywhere, and the description, which Tuta stores as HTML, as text.

use crate::{
    contentline::{escape, ContentLine},
    search::html_text,
    Error,
};
use time::OffsetDateTime;
use time_tz::{timezones, Offset, TimeZone, Tz};
use tutasdk::entities::generated::tutanota::{
    CalendarEvent, CalendarRepeatRule, EncryptedMailAddress,
};

pub(crate) const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// `EndType` of a repeat rule.
const END_COUNT: i64 = 1;
const END_UNTIL: i64 = 2;
/// `RepeatPeriod`, by number.
const FREQUENCIES: [&str; 4] = ["DAILY", "WEEKLY", "MONTHLY", "YEARLY"];
/// `ByRule`, by number.
const BY_RULES: [&str; 9] = [
    "BYMINUTE",
    "BYHOUR",
    "BYDAY",
    "BYMONTHDAY",
    "BYYEARDAY",
    "BYWEEKNO",
    "BYMONTH",
    "BYSETPOS",
    "WKST",
];
/// `CalendarAttendeeStatus`, by number: added and needs action are the same
/// to iCalendar.
const PARTICIPATION: [&str; 5] = [
    "NEEDS-ACTION",
    "NEEDS-ACTION",
    "ACCEPTED",
    "DECLINED",
    "TENTATIVE",
];

pub(crate) fn millis(time: tutasdk::date::DateTime) -> i64 {
    i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
}

/// Tuta's rule: an event is all-day when it starts and ends at midnight UTC.
pub(crate) fn is_all_day(event: &CalendarEvent) -> bool {
    [event.startTime, event.endTime]
        .into_iter()
        .all(|time| millis(time) % DAY_MS == 0)
}

fn utc(ms: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000)).ok()
}

fn date(ms: i64) -> Option<String> {
    let time = utc(ms)?;
    Some(format!(
        "{:04}{:02}{:02}",
        time.year(),
        u8::from(time.month()),
        time.day()
    ))
}

fn clock(time: OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

fn utc_clock(ms: i64) -> Option<String> {
    Some(format!("{}Z", clock(utc(ms)?)))
}

/// How the times of one property are written.
#[derive(Clone, Copy)]
enum Form<'a> {
    Date,
    Zone(&'a str, &'static Tz),
    Utc,
}

impl<'a> Form<'a> {
    /// The form of a time in `zone`; an unknown zone is UTC, which keeps the
    /// instant but not the wall clock, so it counts as a fault.
    fn zone(zone: Option<&'a str>, is_faulty: &mut bool) -> Self {
        let Some(name) = zone.filter(|name| !name.is_empty()) else {
            return Form::Utc;
        };
        match timezones::get_by_name(name) {
            Some(_) if ["UTC", "Etc/UTC"].contains(&name) => Form::Utc,
            Some(zone) => Form::Zone(name, zone),
            None => {
                *is_faulty = true;
                Form::Utc
            }
        }
    }

    fn value(self, ms: i64) -> Option<String> {
        match self {
            Form::Date => date(ms),
            // Not `to_timezone`: it panics when the local time is past the
            // last year.
            Form::Zone(_, zone) => {
                let time = utc(ms)?;
                let offset = zone.get_offset_utc(&time).to_utc();
                time.checked_to_offset(offset).map(clock)
            }
            Form::Utc => utc_clock(ms),
        }
    }

    fn line(self, name: &str, times: impl IntoIterator<Item = i64>) -> Option<ContentLine> {
        let values: Option<Vec<String>> = times.into_iter().map(|time| self.value(time)).collect();
        let line = ContentLine::new(name, values?.join(","));
        Some(match self {
            Form::Date => line.param("VALUE", "DATE"),
            Form::Zone(zone, _) => line.param("TZID", zone),
            Form::Utc => line,
        })
    }
}

/// `RRULE`; None when it is not one this version understands.
fn repeat_line(rule: &CalendarRepeatRule, is_all_day: bool) -> Option<ContentLine> {
    let frequency = FREQUENCIES.get(usize::try_from(rule.frequency).ok()?)?;
    if rule.interval < 1 {
        return None;
    }
    let mut value = format!("FREQ={frequency};INTERVAL={}", rule.interval);
    match (rule.endType, rule.endValue) {
        (END_COUNT, Some(count)) if count > 0 => value.push_str(&format!(";COUNT={count}")),
        // Tuta's end is exclusive, iCalendar's is not.
        (END_UNTIL, Some(end)) if is_all_day => {
            let last = end.checked_sub(1)?;
            value.push_str(&format!(";UNTIL={}", date(last)?));
        }
        (END_UNTIL, Some(end)) => {
            let last = end.checked_sub(1000)?;
            value.push_str(&format!(";UNTIL={}", utc_clock(last)?));
        }
        (END_COUNT | END_UNTIL, _) => return None,
        _ => {}
    }
    for (number, name) in BY_RULES.iter().enumerate() {
        let parts: Vec<&str> = rule
            .advancedRules
            .iter()
            .filter(|by| usize::try_from(by.ruleType) == Ok(number))
            .map(|by| by.interval.trim())
            .collect();
        if parts.is_empty() {
            continue;
        }
        let parts = parts.join(",");
        let is_plain = parts
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b",+-".contains(&b));
        if !is_plain || parts.split(',').any(str::is_empty) {
            return None;
        }
        value.push_str(&format!(";{name}={}", parts.to_ascii_uppercase()));
    }
    let is_known = rule
        .advancedRules
        .iter()
        .all(|by| usize::try_from(by.ruleType).is_ok_and(|kind| kind < BY_RULES.len()));
    is_known.then(|| ContentLine::new("RRULE", value))
}

fn person(name: &str, person: &EncryptedMailAddress) -> Option<ContentLine> {
    let address: String = person
        .address
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if address.is_empty() {
        return None;
    }
    let line = ContentLine::new(name, format!("mailto:{address}"));
    Some(if person.name.is_empty() {
        line
    } else {
        line.param("CN", &person.name)
    })
}

/// The stored HTML as text, with its line and paragraph breaks.
fn description(html: &str) -> String {
    if !html.contains(['<', '&']) {
        return html.trim().to_string();
    }
    const BREAKS: [&str; 6] = ["<br", "</p", "</div", "</li", "</h", "</tr"];
    let mut marked = String::with_capacity(html.len());
    for piece in html.split_inclusive('>') {
        marked.push_str(piece);
        let tag = piece
            .rfind('<')
            .map(|at| piece[at..].chars().take(5).collect::<String>())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if BREAKS.iter().any(|name| tag.starts_with(name)) {
            // Not a character `html_text` treats as white space.
            marked.push('\u{1}');
        }
    }
    let text = html_text(&marked);
    let lines: Vec<&str> = text.split('\u{1}').map(str::trim).collect();
    lines.join("\n").trim().to_string()
}

/// `trigger` (`30M`, `2H`, `1D`, `1W`) as a duration before the start.
fn trigger(trigger: &str) -> Option<String> {
    let (number, unit) = trigger.split_at_checked(trigger.len().checked_sub(1)?)?;
    let number: u32 = number.parse().ok()?;
    match unit {
        "M" | "H" => Some(format!("-PT{number}{unit}")),
        "D" | "W" => Some(format!("-P{number}{unit}")),
        _ => None,
    }
}

/// One event as a `VCALENDAR` with one `VEVENT`, and whether something of it
/// had to be left out. None when not even its times can be written.
///
/// `in_all_day_series`: whether the series an altered occurrence belongs to
/// is an all-day one, which its RECURRENCE-ID has to match.
pub(crate) fn from_event(
    event: &CalendarEvent,
    uid: &str,
    in_all_day_series: bool,
    triggers: &[String],
) -> Option<(String, Option<Error>)> {
    let mut is_faulty = false;
    let rule = event
        .repeatRule
        .as_ref()
        .filter(|_| event.recurrenceId.is_none());
    let rule_zone = rule.map(|rule| rule.timeZone.as_str());
    let is_all_day = is_all_day(event);
    let start_zone = event.startTimeZone.as_deref().or(rule_zone);
    let end_zone = event.endTimeZone.as_deref().or(rule_zone);
    let (start_form, end_form) = if is_all_day {
        (Form::Date, Form::Date)
    } else {
        (
            Form::zone(start_zone, &mut is_faulty),
            Form::zone(end_zone, &mut is_faulty),
        )
    };
    let (start, end) = (millis(event.startTime), millis(event.endTime));
    let mut lines = vec![
        ContentLine::new("BEGIN", "VCALENDAR"),
        ContentLine::new("VERSION", "2.0"),
        ContentLine::new("PRODID", "-//tuna-os//tuta-unofficial-sdk//EN"),
        ContentLine::new("BEGIN", "VEVENT"),
        ContentLine::new("UID", escape(uid)),
        // Tuta keeps no time of change; the property is required.
        ContentLine::new("DTSTAMP", "19700101T000000Z"),
        start_form.line("DTSTART", [start])?,
        end_form.line("DTEND", [end.max(start)])?,
    ];
    if let Some(original) = event.recurrenceId.map(millis) {
        let form = if in_all_day_series {
            Form::Date
        } else {
            Form::Utc
        };
        lines.push(form.line("RECURRENCE-ID", [original])?);
    }
    if let Some(rule) = rule {
        match repeat_line(rule, is_all_day) {
            Some(line) => lines.push(line),
            None => is_faulty = true,
        }
        let excluded: Vec<i64> = rule
            .excludedDates
            .iter()
            .map(|excluded| millis(excluded.date))
            .collect();
        if !excluded.is_empty() {
            match start_form.line("EXDATE", excluded) {
                Some(line) => lines.push(line),
                None => is_faulty = true,
            }
        }
    }
    for (name, text) in [
        ("SUMMARY", event.summary.trim().to_string()),
        ("LOCATION", event.location.trim().to_string()),
        ("DESCRIPTION", description(&event.description)),
    ] {
        if !text.is_empty() {
            lines.push(ContentLine::new(name, escape(&text)));
        }
    }
    lines.push(ContentLine::new(
        "SEQUENCE",
        event.sequence.max(0).to_string(),
    ));
    if let Some(organizer) = &event.organizer {
        lines.extend(person("ORGANIZER", organizer));
    }
    for attendee in &event.attendees {
        let status = usize::try_from(attendee.status)
            .ok()
            .and_then(|status| PARTICIPATION.get(status));
        lines.extend(
            person("ATTENDEE", &attendee.address).map(|line| match status {
                Some(status) => line.param("PARTSTAT", status),
                None => line,
            }),
        );
    }
    for stored in triggers {
        let Some(duration) = trigger(stored) else {
            is_faulty = true;
            continue;
        };
        lines.extend([
            ContentLine::new("BEGIN", "VALARM"),
            ContentLine::new("ACTION", "DISPLAY"),
            ContentLine::new("DESCRIPTION", "Reminder"),
            ContentLine::new("TRIGGER", duration),
            ContentLine::new("END", "VALARM"),
        ]);
    }
    lines.push(ContentLine::new("END", "VEVENT"));
    lines.push(ContentLine::new("END", "VCALENDAR"));
    let mut calendar = String::new();
    for line in &lines {
        line.write(&mut calendar);
    }
    Some((calendar, is_faulty.then_some(Error::ContentInvalid)))
}

/// Run the iCalendar writer over arbitrary text, for the fuzz target:
/// whatever an event holds, it stays inside its own properties.
#[cfg(any(test, fuzzing))]
pub fn check_untrusted(text: &str, number: i64) {
    use tutasdk::entities::generated::tutanota::{AdvancedRepeatRule, CalendarEventAttendee};
    let person = EncryptedMailAddress {
        _id: None,
        name: text.into(),
        address: text.into(),
        _errors: Default::default(),
    };
    let time = |ms: i64| tutasdk::date::DateTime::from_millis(ms.unsigned_abs());
    let event = CalendarEvent {
        summary: text.into(),
        description: text.into(),
        location: text.into(),
        startTime: time(number),
        endTime: time(number.rotate_left(7)),
        startTimeZone: Some(text.into()),
        organizer: Some(person.clone()),
        attendees: vec![CalendarEventAttendee {
            _id: None,
            status: number,
            address: person,
            _errors: Default::default(),
        }],
        repeatRule: Some(CalendarRepeatRule {
            _id: None,
            frequency: number % 5,
            endType: number % 4,
            endValue: Some(number),
            interval: number % 100,
            timeZone: "Europe/Zurich".into(),
            excludedDates: Vec::new(),
            advancedRules: vec![AdvancedRepeatRule {
                _id: None,
                ruleType: number % 10,
                interval: text.into(),
                _errors: Default::default(),
            }],
            _errors: Default::default(),
        }),
        ..empty_event()
    };
    let Some((calendar, _)) = from_event(&event, text, false, &[text.to_string()]) else {
        return;
    };
    let lines = crate::contentline::parse(&calendar).expect("well-formed lines");
    let names: Vec<&str> = lines.iter().map(|line| line.name.as_str()).collect();
    let count = |name: &str| names.iter().filter(|given| **given == name).count();
    assert_eq!(count("BEGIN"), count("END"));
    assert!(count("BEGIN") <= 3 && count("UID") == 1 && count("DTSTART") == 1);
    assert_eq!(names.last(), Some(&"END"));
}

/// An event with nothing in it.
#[cfg(any(test, fuzzing))]
pub(crate) fn empty_event() -> CalendarEvent {
    CalendarEvent {
        _id: None,
        _permissions: tutasdk::GeneratedId::min_id(),
        _format: 0,
        _ownerGroup: None,
        _ownerEncSessionKey: None,
        summary: String::new(),
        description: String::new(),
        startTime: tutasdk::date::DateTime::from_millis(0),
        endTime: tutasdk::date::DateTime::from_millis(0),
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
        repeatRule: None,
        alarmInfos: Vec::new(),
        attendees: Vec::new(),
        organizer: None,
        _errors: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tutasdk::{
        date::DateTime,
        entities::generated::{
            sys::DateWrapper,
            tutanota::{AdvancedRepeatRule, CalendarEventAttendee},
        },
    };

    // 2026-03-23T09:00:00Z, a Monday before the clocks change in Zurich.
    const START: u64 = 1_774_256_400_000;
    const DAY: u64 = DAY_MS as u64;

    fn timed() -> CalendarEvent {
        CalendarEvent {
            summary: "Tea; with, friends".into(),
            startTime: DateTime::from_millis(START),
            endTime: DateTime::from_millis(START + 3_600_000),
            ..empty_event()
        }
    }

    fn rule(frequency: i64, zone: &str) -> CalendarRepeatRule {
        CalendarRepeatRule {
            _id: None,
            frequency,
            endType: 0,
            endValue: None,
            interval: 1,
            timeZone: zone.into(),
            excludedDates: Vec::new(),
            advancedRules: Vec::new(),
            _errors: Default::default(),
        }
    }

    fn excluded(times: &[u64]) -> Vec<DateWrapper> {
        times
            .iter()
            .map(|time| DateWrapper {
                _id: None,
                date: DateTime::from_millis(*time),
                _errors: Default::default(),
            })
            .collect()
    }

    fn lines(event: &CalendarEvent) -> (Vec<String>, Option<Error>) {
        let (calendar, code) = from_event(event, "uid-1", is_all_day(event), &[]).unwrap();
        (calendar.split("\r\n").map(str::to_string).collect(), code)
    }

    #[track_caller]
    fn holds(event: &CalendarEvent, wanted: &[&str]) {
        let (lines, code) = lines(event);
        assert_eq!(code, None);
        for line in wanted {
            assert!(
                lines.iter().any(|given| given == line),
                "{line}\n{lines:#?}"
            );
        }
    }

    #[test]
    fn a_single_event_is_in_utc_or_its_own_zones() {
        holds(
            &timed(),
            &[
                "DTSTART:20260323T090000Z",
                "DTEND:20260323T100000Z",
                "SUMMARY:Tea\\; with\\, friends",
                "UID:uid-1",
            ],
        );
        let flight = CalendarEvent {
            startTimeZone: Some("Europe/Zurich".into()),
            endTimeZone: Some("America/New_York".into()),
            ..timed()
        };
        holds(
            &flight,
            &[
                "DTSTART;TZID=Europe/Zurich:20260323T100000",
                "DTEND;TZID=America/New_York:20260323T060000",
            ],
        );
    }

    #[test]
    fn a_series_keeps_its_wall_clock_and_its_exceptions() {
        let event = CalendarEvent {
            repeatRule: Some(CalendarRepeatRule {
                interval: 2,
                endType: END_UNTIL,
                endValue: Some((START + 60 * DAY) as i64),
                // The second is after the clocks changed: still 10:00.
                excludedDates: excluded(&[START + 2 * DAY, START + 14 * DAY - 3_600_000]),
                advancedRules: ["MO", "WE"]
                    .map(|day| AdvancedRepeatRule {
                        _id: None,
                        ruleType: 2,
                        interval: day.into(),
                        _errors: Default::default(),
                    })
                    .to_vec(),
                ..rule(1, "Europe/Zurich")
            }),
            ..timed()
        };
        holds(
            &event,
            &[
                "DTSTART;TZID=Europe/Zurich:20260323T100000",
                "RRULE:FREQ=WEEKLY;INTERVAL=2;UNTIL=20260522T085959Z;BYDAY=MO,WE",
                "EXDATE;TZID=Europe/Zurich:20260325T100000,20260406T100000",
            ],
        );
    }

    #[test]
    fn an_all_day_series_has_dates_everywhere() {
        let start = START - START % DAY;
        let event = CalendarEvent {
            startTime: DateTime::from_millis(start),
            endTime: DateTime::from_millis(start + DAY),
            repeatRule: Some(CalendarRepeatRule {
                endType: END_UNTIL,
                endValue: Some((start + 10 * DAY) as i64),
                excludedDates: excluded(&[start + 3 * DAY]),
                ..rule(0, "Pacific/Auckland")
            }),
            ..timed()
        };
        holds(
            &event,
            &[
                "DTSTART;VALUE=DATE:20260323",
                "DTEND;VALUE=DATE:20260324",
                "RRULE:FREQ=DAILY;INTERVAL=1;UNTIL=20260401",
                "EXDATE;VALUE=DATE:20260326",
            ],
        );
        // One day of it moved to an hour keeps its date as the original.
        let altered = CalendarEvent {
            recurrenceId: Some(DateTime::from_millis(start + 5 * DAY)),
            ..timed()
        };
        let (calendar, _) = from_event(&altered, "uid-1", true, &[]).unwrap();
        assert!(calendar.contains("RECURRENCE-ID;VALUE=DATE:20260328\r\n"));
        assert!(calendar.contains("DTSTART:20260323T090000Z"));
    }

    #[test]
    fn an_altered_occurrence_names_its_original_and_no_rule() {
        let event = CalendarEvent {
            recurrenceId: Some(DateTime::from_millis(START + 7 * DAY)),
            repeatRule: Some(rule(1, "Europe/Zurich")),
            ..timed()
        };
        holds(&event, &["RECURRENCE-ID:20260330T090000Z"]);
        assert!(!lines(&event).0.iter().any(|line| line.starts_with("RRULE")));
    }

    #[test]
    fn people_reminders_and_text() {
        let person = |name: &str, address: &str| EncryptedMailAddress {
            _id: None,
            name: name.into(),
            address: address.into(),
            _errors: Default::default(),
        };
        let event = CalendarEvent {
            organizer: Some(person("Ada, \"A\"", "ada@tuta.test")),
            attendees: vec![CalendarEventAttendee {
                _id: None,
                status: 2,
                address: person("", "grace@example.org"),
                _errors: Default::default(),
            }],
            description: "<p>One</p><p>Two &amp; <b>three</b><br>Four</p>".into(),
            ..timed()
        };
        let triggers = ["30M", "2H", "1D", "1W"].map(str::to_string);
        let (calendar, code) = from_event(&event, "u", false, &triggers).unwrap();
        assert_eq!(code, None);
        for wanted in [
            "ORGANIZER;CN=\"Ada, A\":mailto:ada@tuta.test\r\n",
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:grace@example.org\r\n",
            "DESCRIPTION:One\\nTwo & three\\nFour\r\n",
            "TRIGGER:-PT30M\r\n",
            "TRIGGER:-PT2H\r\n",
            "TRIGGER:-P1D\r\n",
            "TRIGGER:-P1W\r\n",
        ] {
            assert!(calendar.contains(wanted), "{wanted}\n{calendar}");
        }
    }

    #[test]
    fn inline_formatting_adds_no_space_to_the_description() {
        assert_eq!(description("<b>Hello</b>, world"), "Hello, world");
    }

    #[test]
    fn what_cannot_be_written_is_said() {
        let odd = |change: &dyn Fn(&mut CalendarEvent)| {
            let mut event = CalendarEvent {
                repeatRule: Some(rule(1, "Europe/Zurich")),
                ..timed()
            };
            change(&mut event);
            let (lines, code) = lines(&event);
            (lines.join("\n"), code)
        };
        let (text, code) = odd(&|event| event.startTimeZone = Some("Nowhere/X".into()));
        assert_eq!(code, Some(Error::ContentInvalid));
        assert!(text.contains("DTSTART:20260323T090000Z"));
        let (text, code) = odd(&|event| {
            event.repeatRule = Some(CalendarRepeatRule {
                advancedRules: vec![AdvancedRepeatRule {
                    _id: None,
                    ruleType: 2,
                    interval: "MO\r\nX:y".into(),
                    _errors: Default::default(),
                }],
                ..rule(1, "Europe/Zurich")
            });
        });
        assert_eq!(code, Some(Error::ContentInvalid));
        assert!(!text.contains("RRULE") && !text.contains("X:y"));
        let (_, code) = odd(&|event| event.repeatRule = Some(rule(9, "Europe/Zurich")));
        assert_eq!(code, Some(Error::ContentInvalid));
        let far = CalendarEvent {
            startTime: DateTime::from_millis(u64::MAX),
            ..timed()
        };
        assert!(from_event(&far, "u", false, &[]).is_none());
    }

    #[test]
    fn a_local_time_past_the_last_year_is_not_written() {
        // 9999-12-31T23:59:59Z, which in Zurich is in year 10000.
        const LAST: u64 = 253_402_300_799_000;
        let event = CalendarEvent {
            startTime: DateTime::from_millis(LAST),
            endTime: DateTime::from_millis(LAST),
            startTimeZone: Some("Europe/Zurich".into()),
            ..empty_event()
        };
        assert!(from_event(&event, "u", false, &[]).is_none());
        let series = CalendarEvent {
            repeatRule: Some(CalendarRepeatRule {
                excludedDates: excluded(&[LAST]),
                ..rule(1, "Europe/Zurich")
            }),
            ..timed()
        };
        let (lines, code) = lines(&series);
        assert_eq!(code, Some(Error::ContentInvalid));
        assert!(!lines.iter().any(|line| line.starts_with("EXDATE")));
    }

    #[test]
    fn untrusted_text_stays_in_its_property() {
        for (text, number) in [
            ("a\r\nEND:VEVENT\r\nBEGIN:VEVENT", 0),
            ("\";X=y:z\n\u{0}<br>\\", START as i64),
            ("é<style><p>", -5),
            ("MO,,TU", 1_700_000_000_002),
        ] {
            check_untrusted(text, number);
        }
    }
}

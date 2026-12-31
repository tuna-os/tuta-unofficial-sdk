//! A Tuta contact as a vCard 4.0, and a vCard's changes onto a contact.
//!
//! The mapping follows the official client's exporter and importer
//! (tutanota `VCardExporter.ts` and `VCardImporter.ts`, GPL-3.0), extended
//! to the fields they leave out, so that a contact read here, changed and
//! written back keeps what the caller did not touch.

use crate::{
    contacts::first_and_last_name,
    contentline::{components, escape, parse, unescape, ContentLine},
    Error, Result,
};
use tutasdk::{
    entities::generated::tutanota::{
        Contact, ContactAddress, ContactCustomDate, ContactMailAddress, ContactMessengerHandle,
        ContactPhoneNumber, ContactPronouns, ContactRelationship, ContactSocialId, ContactWebsite,
    },
    CustomId,
};

/// What a list entry's `type` numbers mean: the vCard parameter value of
/// each, and which numbers stand for "other" and "custom". The numbers are
/// the enums of tutanota `src/entities/tutanota/Utils.ts`.
struct Kinds {
    names: &'static [(i64, &'static str)],
    other: i64,
    custom: i64,
}

const PLACE: Kinds = Kinds {
    names: &[(0, "home"), (1, "work")],
    other: 2,
    custom: 3,
};
const PHONE: Kinds = Kinds {
    names: &[(0, "home"), (1, "work"), (3, "fax"), (2, "cell")],
    other: 4,
    custom: 5,
};
const SOCIAL: Kinds = Kinds {
    names: &[
        (0, "Twitter"),
        (1, "Facebook"),
        (2, "Xing"),
        (3, "LinkedIn"),
        (4, "Bluesky"),
        (5, "Fediverse"),
    ],
    other: 6,
    custom: 7,
};
const MESSENGER: Kinds = Kinds {
    names: &[
        (0, "Signal"),
        (1, "WhatsApp"),
        (2, "Telegram"),
        (3, "Discord"),
        (4, "Matrix"),
    ],
    other: 5,
    custom: 6,
};
/// vCard has no word for some of these: an entry whose TYPE comes back as
/// it was written keeps its number.
const RELATION: Kinds = Kinds {
    names: &[
        (0, "parent"),
        (3, "child"),
        (4, "friend"),
        (5, "kin"),
        (6, "spouse"),
        (7, "sweetheart"),
        (8, "agent"),
        // A new sibling is a relative: neither brother nor sister is known.
        (5, "sibling"),
        (1, "sibling"),
        (2, "sibling"),
        (9, "x-manager"),
    ],
    other: 10,
    custom: 11,
};
const DATE_ANNIVERSARY: i64 = 0;
const DATE: Kinds = Kinds {
    names: &[],
    other: 1,
    custom: 2,
};
/// Pronouns have a language instead of a type; it travels as the label.
const PRONOUN: Kinds = Kinds {
    names: &[],
    other: 0,
    custom: 0,
};

impl Kinds {
    fn name(&self, kind: i64) -> Option<&'static str> {
        self.names
            .iter()
            .find(|(number, _)| *number == kind)
            .map(|(_, name)| *name)
    }

    /// The first of `names` that `given` holds, in the table's order.
    fn find(&self, given: &[String]) -> Option<i64> {
        self.names
            .iter()
            .find(|(_, name)| given.iter().any(|given| given.eq_ignore_ascii_case(name)))
            .map(|(number, _)| *number)
    }

    /// Whether an entry stored as `kind` and `label` is written the way one
    /// of the kind `sent` is.
    fn same(&self, kind: i64, label: &str, sent: i64) -> bool {
        let written = self.name(kind).unwrap_or(label);
        kind == sent || !written.is_empty() && self.find(&[written.to_string()]) == Some(sent)
    }
}

/// A label without what a vCard cannot carry, and without Apple's wrapping
/// of its own labels.
fn clean_label(label: &str) -> String {
    let label: String = label
        .chars()
        .filter(|c| *c != '"' && !c.is_control())
        .collect();
    let label = label.trim();
    label
        .strip_prefix("_$!<")
        .and_then(|label| label.strip_suffix(">!$_"))
        .unwrap_or(label)
        .trim()
        .to_string()
}

/// One entry of a contact's lists.
trait Entry {
    fn kind(&self) -> i64;
    fn label(&self) -> &str;
    fn value(&self) -> &str;
    fn id(&self) -> &Option<CustomId>;
    fn build(id: Option<CustomId>, kind: i64, label: String, value: String) -> Self;
}

macro_rules! entry {
    ($type:ident, $value:ident) => {
        impl Entry for $type {
            fn kind(&self) -> i64 {
                self.r#type
            }
            fn label(&self) -> &str {
                &self.customTypeName
            }
            fn value(&self) -> &str {
                &self.$value
            }
            fn id(&self) -> &Option<CustomId> {
                &self._id
            }
            fn build(id: Option<CustomId>, kind: i64, label: String, value: String) -> Self {
                $type {
                    _id: id,
                    r#type: kind,
                    customTypeName: label,
                    $value: value,
                    _errors: Default::default(),
                }
            }
        }
    };
}

entry!(ContactMailAddress, address);
entry!(ContactPhoneNumber, number);
entry!(ContactAddress, address);
entry!(ContactWebsite, url);
entry!(ContactSocialId, socialId);
entry!(ContactMessengerHandle, handle);
entry!(ContactRelationship, person);
entry!(ContactCustomDate, dateIso);

impl Entry for ContactPronouns {
    fn kind(&self) -> i64 {
        PRONOUN.other
    }
    fn label(&self) -> &str {
        &self.language
    }
    fn value(&self) -> &str {
        &self.pronouns
    }
    fn id(&self) -> &Option<CustomId> {
        &self._id
    }
    fn build(id: Option<CustomId>, _kind: i64, label: String, value: String) -> Self {
        ContactPronouns {
            _id: id,
            language: label,
            pronouns: value,
            _errors: Default::default(),
        }
    }
}

/// The value of a URI property: not escaped, on one line.
fn uri(value: &str) -> String {
    value.trim().chars().filter(|c| !c.is_control()).collect()
}

/// A messenger handle in a URI: what a URI cannot hold is percent-encoded.
fn handle_uri(handle: &str) -> String {
    let mut out = String::from("im:");
    for byte in handle.trim().bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~@:+#/".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The handle of an IMPP value: the scheme and percent-encoding removed, as
/// the official importer removes the scheme.
fn handle_from_uri(value: &str) -> String {
    let handle = match value.split_once(':') {
        Some((scheme, rest))
            if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) =>
        {
            rest
        }
        _ => value,
    };
    let bytes = handle.as_bytes();
    let hex = |at: usize| {
        let digits = bytes.get(at + 1..at + 3)?;
        u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    };
    let (mut out, mut at) = (Vec::with_capacity(bytes.len()), 0);
    while at < bytes.len() {
        match (bytes[at], hex(at)) {
            (b'%', Some(byte)) => {
                out.push(byte);
                at += 3;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

/// `YYYY-MM-DD` or `--MM-DD`, as Tuta stores a birthday, from the forms a
/// vCard may have. The official exporter writes a birthday without a year
/// with the year 1111.
fn iso_date(value: &str) -> Option<String> {
    let date = value.split('T').next()?.trim();
    let (year, rest) = match date.strip_prefix("--") {
        Some(rest) => (None, rest),
        None => (Some(date.get(..4)?), date.get(4..)?.trim_start_matches('-')),
    };
    let digits = rest.replace('-', "");
    let number = |text: &str| -> Option<u32> {
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse().ok())?
    };
    if digits.len() != 4 {
        return None;
    }
    let (month, day) = digits.split_at_checked(2)?;
    let (month, day) = (number(month)?, number(day)?);
    let longest = match month {
        2 => 29,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=longest).contains(&day) {
        return None;
    }
    match year {
        None | Some("1111") => Some(format!("--{month:02}-{day:02}")),
        Some(year) => Some(format!("{:04}-{month:02}-{day:02}", number(year)?)),
    }
}

/// The vCard form of a stored date.
fn vcard_date(iso: &str) -> Option<String> {
    let iso = iso_date(iso)?;
    Some(match iso.strip_prefix("--") {
        Some(rest) => format!("--{}", rest.replace('-', "")),
        None => iso.replace('-', ""),
    })
}

fn full_name(contact: &Contact) -> String {
    let words = [
        contact.title.as_deref(),
        Some(contact.firstName.as_str()),
        contact.middleName.as_deref(),
        Some(contact.lastName.as_str()),
    ];
    let name = words
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let suffix = text(&contact.nameSuffix);
    if !name.is_empty() {
        return match suffix {
            Some(suffix) => format!("{name}, {suffix}"),
            None => name,
        };
    }
    [
        text(&contact.nickname).map(str::to_string),
        Some(contact.company.clone()),
        contact
            .mailAddresses
            .first()
            .map(|mail| mail.address.clone()),
        suffix.map(str::to_string),
    ]
    .into_iter()
    .flatten()
    .find(|name| !name.trim().is_empty())
    .unwrap_or_default()
}

fn text(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|value| !value.is_empty())
}

/// How the entries of one list are written: the property, and what it does
/// with the kind and the label.
struct Writer<'a> {
    lines: &'a mut Vec<ContentLine>,
    labels: usize,
}

impl Writer<'_> {
    fn text(&mut self, name: &str, value: &str) {
        if !value.is_empty() {
            self.lines.push(ContentLine::new(name, escape(value)));
        }
    }

    /// An entry whose custom type is an `X-ABLABEL` in its group, the way
    /// address books commonly write one.
    fn labelled(&mut self, line: ContentLine, entry: &impl Entry, kinds: &Kinds) {
        let line = match kinds.name(entry.kind()) {
            Some(name) => line.param("TYPE", name),
            None => line,
        };
        if entry.kind() != kinds.custom || entry.label().is_empty() {
            self.lines.push(line);
            return;
        }
        self.labels += 1;
        let group = format!("item{}", self.labels);
        self.lines.push(line.group(&group));
        self.lines
            .push(ContentLine::new("X-ABLABEL", escape(entry.label())).group(&group));
    }

    /// An entry of a named service (RFC 9554).
    fn service(&mut self, line: ContentLine, entry: &impl Entry, kinds: &Kinds) {
        let custom = if entry.kind() == kinds.custom {
            clean_label(entry.label())
        } else {
            String::new()
        };
        let service = kinds.name(entry.kind()).unwrap_or(&custom);
        self.lines.push(if service.is_empty() {
            line
        } else {
            line.param("SERVICE-TYPE", service)
        });
    }
}

/// `contact` as one vCard 4.0 whose UID is `uid`.
pub(crate) fn from_contact(contact: &Contact, uid: &str) -> String {
    let optional = |value: &Option<String>| escape(text(value).unwrap_or(""));
    let mut lines = vec![
        ContentLine::new("BEGIN", "VCARD"),
        ContentLine::new("VERSION", "4.0"),
        ContentLine::new("UID", escape(uid)),
        ContentLine::new("FN", escape(&full_name(contact))),
        ContentLine::new(
            "N",
            format!(
                "{};{};{};{};{}",
                escape(&contact.lastName),
                escape(&contact.firstName),
                optional(&contact.middleName),
                optional(&contact.title),
                optional(&contact.nameSuffix),
            ),
        ),
    ];
    let mut out = Writer {
        lines: &mut lines,
        labels: 0,
    };
    out.text("NICKNAME", text(&contact.nickname).unwrap_or(""));
    for (name, value) in [
        ("X-PHONETIC-FIRST-NAME", &contact.phoneticFirst),
        ("X-PHONETIC-MIDDLE-NAME", &contact.phoneticMiddle),
        ("X-PHONETIC-LAST-NAME", &contact.phoneticLast),
    ] {
        out.text(name, text(value).unwrap_or(""));
    }
    if let Some(date) = text(&contact.birthdayIso).and_then(vcard_date) {
        out.lines.push(ContentLine::new("BDAY", date));
    }
    out.text("TITLE", &contact.role);
    let department = optional(&contact.department);
    if !contact.company.is_empty() || !department.is_empty() {
        let mut value = escape(&contact.company);
        if !department.is_empty() {
            value = format!("{value};{department}");
        }
        out.lines.push(ContentLine::new("ORG", value));
    }
    for entry in &contact.mailAddresses {
        out.labelled(
            ContentLine::new("EMAIL", escape(&entry.address)),
            entry,
            &PLACE,
        );
    }
    for entry in &contact.phoneNumbers {
        out.labelled(
            ContentLine::new("TEL", escape(&entry.number)),
            entry,
            &PHONE,
        );
    }
    for entry in &contact.addresses {
        // Tuta's address is one free text: it goes where the street goes.
        let value = format!(";;{};;;;", escape(&entry.address));
        out.labelled(ContentLine::new("ADR", value), entry, &PLACE);
    }
    for entry in &contact.websites {
        out.labelled(ContentLine::new("URL", uri(&entry.url)), entry, &PLACE);
    }
    for entry in &contact.socialIds {
        let line =
            ContentLine::new("SOCIALPROFILE", escape(&entry.socialId)).param("VALUE", "text");
        out.service(line, entry, &SOCIAL);
    }
    for entry in &contact.messengerHandles {
        let line = ContentLine::new("IMPP", handle_uri(&entry.handle));
        out.service(line, entry, &MESSENGER);
    }
    for entry in &contact.relationships {
        let line = ContentLine::new("RELATED", escape(&entry.person)).param("VALUE", "text");
        out.labelled(line, entry, &RELATION);
    }
    for entry in &contact.pronouns {
        let line = ContentLine::new("PRONOUNS", escape(&entry.pronouns));
        out.lines.push(match entry.language.as_str() {
            "" => line,
            language => line.param("LANGUAGE", language),
        });
    }
    for entry in &contact.customDate {
        let Some(date) = vcard_date(&entry.dateIso) else {
            continue;
        };
        if entry.r#type == DATE_ANNIVERSARY {
            out.lines.push(ContentLine::new("ANNIVERSARY", date));
        } else {
            out.labelled(ContentLine::new("X-ABDATE", date), entry, &DATE);
        }
    }
    out.text("NOTE", &contact.comment);
    lines.push(ContentLine::new("END", "VCARD"));
    let mut card = String::new();
    for line in &lines {
        line.write(&mut card);
    }
    card
}

/// One list entry as the caller sent it.
struct Sent {
    kind: i64,
    label: String,
    value: String,
}

/// The entries `sent` asks for. One that is stored already keeps its id and
/// whatever the vCard could not say about it; one whose type alone changed
/// keeps its id. `normal` is a stored value as it comes back from a vCard.
fn merge<T: Entry + Clone>(
    stored: &[T],
    sent: Vec<Sent>,
    kinds: &Kinds,
    normal: impl Fn(&str) -> String,
) -> Vec<T> {
    let mut left: Vec<Option<(&T, String)>> = stored
        .iter()
        .map(|entry| Some((entry, normal(entry.value()))))
        .collect();
    let mut take = |wanted: &dyn Fn(&T, &str) -> bool| {
        left.iter_mut()
            .find(|slot| {
                slot.as_ref()
                    .is_some_and(|(entry, value)| wanted(entry, value))
            })
            .and_then(Option::take)
            .map(|(entry, _)| entry)
    };
    let unchanged: Vec<Option<&T>> = sent
        .iter()
        .map(|new| {
            take(&|entry, value| {
                let label = clean_label(entry.label());
                let same_kind = kinds.same(entry.kind(), &label, new.kind);
                let same_label = new.label.is_empty() || new.label == label;
                // A client that dropped the label did not mean to.
                let lost_label =
                    new.kind == kinds.other && new.label.is_empty() && entry.kind() == kinds.custom;
                value == new.value && (same_kind && same_label || lost_label)
            })
        })
        .collect();
    sent.iter()
        .zip(unchanged)
        .map(|(new, unchanged)| {
            if let Some(entry) = unchanged {
                return entry.clone();
            }
            let retyped = take(&|_, value| value == new.value);
            T::build(
                retyped.and_then(|entry| entry.id().clone()),
                new.kind,
                new.label.clone(),
                retyped.map_or_else(|| new.value.clone(), |entry| entry.value().to_string()),
            )
        })
        .collect()
}

/// The properties of one vCard.
struct Card(Vec<ContentLine>);

impl Card {
    fn parse(vcard: &str) -> Result<Card> {
        let lines = parse(vcard).ok_or(Error::InvalidContact)?;
        let is = |line: &ContentLine, name: &str, value: &str| {
            line.name == name && line.value.trim().eq_ignore_ascii_case(value)
        };
        let marks = |name: &str| lines.iter().filter(|line| line.name == name).count();
        let framed = lines.first().is_some_and(|line| is(line, "BEGIN", "VCARD"))
            && lines.last().is_some_and(|line| is(line, "END", "VCARD"));
        let version = lines
            .iter()
            .any(|line| is(line, "VERSION", "4.0") || is(line, "VERSION", "3.0"));
        if !framed || !version || marks("BEGIN") != 1 || marks("END") != 1 {
            return Err(Error::InvalidContact);
        }
        Ok(Card(lines))
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a ContentLine> {
        self.0.iter().filter(move |line| line.name == name)
    }

    /// The first line's text, trimmed; None when absent or blank.
    fn text(&self, name: &str) -> Option<String> {
        self.all(name)
            .map(|line| unescape(&line.value).trim().to_string())
            .find(|text| !text.is_empty())
    }

    /// The `X-ABLABEL` of the line's group; Apple's own labels are wrapped.
    fn label(&self, line: &ContentLine) -> String {
        if line.group.is_empty() {
            return String::new();
        }
        self.all("X-ABLABEL")
            .find(|label| label.group == line.group)
            .map(|label| clean_label(&unescape(&label.value)))
            .unwrap_or_default()
    }

    /// The entries of the property `name`, whose type is the TYPE parameter
    /// or the group's label.
    fn labelled(
        &self,
        name: &str,
        kinds: &Kinds,
        value: impl Fn(&ContentLine) -> Option<String>,
    ) -> Result<Vec<Sent>> {
        self.all(name)
            .map(|line| {
                let value = value(line).ok_or(Error::InvalidContact)?;
                let label = self.label(line);
                let (kind, label) = match kinds.find(&line.param_values("TYPE")) {
                    Some(kind) => (kind, String::new()),
                    None if label.is_empty() => (kinds.other, label),
                    None => (kinds.custom, label),
                };
                Ok(Sent { kind, label, value })
            })
            .filter(|sent| !matches!(sent, Ok(Sent { value, .. }) if value.is_empty()))
            .collect()
    }

    /// The entries of the property `name`, whose type is a service's name.
    fn services(
        &self,
        name: &str,
        kinds: &Kinds,
        value: impl Fn(&ContentLine) -> String,
    ) -> Vec<Sent> {
        self.all(name)
            .map(|line| {
                let named: Vec<String> = ["SERVICE-TYPE", "X-SERVICE-TYPE", "TYPE"]
                    .into_iter()
                    .map(|param| line.param_values(param))
                    .find(|names| !names.is_empty())
                    .unwrap_or_default()
                    .iter()
                    .map(|name| clean_label(name))
                    .filter(|name| !name.is_empty())
                    .collect();
                let (kind, label) = match (kinds.find(&named), named.into_iter().next()) {
                    (Some(kind), _) => (kind, String::new()),
                    (None, Some(name)) => (kinds.custom, name),
                    (None, None) => (kinds.other, String::new()),
                };
                Sent {
                    kind,
                    label,
                    value: value(line),
                }
            })
            .filter(|sent| !sent.value.is_empty())
            .collect()
    }
}

/// Replace an optional text; a stored blank and no value are the same.
fn set(field: &mut Option<String>, new: Option<String>) {
    if text(field) != new.as_deref() {
        *field = new;
    }
}

/// An address as one text: the parts on lines of their own, as the official
/// importer joins them.
fn address_text(value: &str) -> String {
    components(value, Some(';'))
        .iter()
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn plain_text(line: &ContentLine) -> Option<String> {
    Some(unescape(&line.value).trim().to_string())
}

/// `text` as it comes back from a text property.
fn normal_text(text: &str) -> String {
    unescape(&escape(text)).trim().to_string()
}

/// A phone number without the scheme vCard 4.0 may give it.
fn phone_number(number: &str) -> String {
    let number = number.trim();
    let scheme = number
        .get(..4)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("tel:"));
    number[if scheme { 4 } else { 0 }..].trim().to_string()
}

/// Bring `contact` to what `vcard` says.
///
/// A property of RFC 6350 that is missing from `vcard` is removed. What
/// belongs to no such property stays as stored: the phonetic names, social
/// profiles, pronouns and dates other than anniversaries unless the vCard
/// has them, and always the photo and the password for encrypted mail.
/// `uid` is what the vCard's UID must be, if it has one.
pub(crate) fn apply(contact: &mut Contact, vcard: &str, uid: Option<&str>) -> Result<()> {
    let card = Card::parse(vcard)?;
    if let (Some(uid), Some(sent)) = (uid, card.text("UID")) {
        if sent != uid {
            return Err(Error::InvalidContact);
        }
    }
    apply_names(contact, &card);
    set(&mut contact.nickname, card.text("NICKNAME"));
    let titles: Vec<String> = card
        .all("TITLE")
        .chain(card.all("ROLE"))
        .filter_map(plain_text)
        .filter(|title| !title.is_empty())
        .collect();
    let role = titles.join(" ");
    if role != normal_text(&contact.role) {
        contact.role = role;
    }
    let mut organization = card
        .all("ORG")
        .next()
        .map(|line| components(&line.value, Some(';')))
        .unwrap_or_default()
        .into_iter()
        .map(|part| part.trim().to_string());
    let company = organization.next().unwrap_or_default();
    if company != normal_text(&contact.company) {
        contact.company = company;
    }
    let units: Vec<String> = organization.filter(|unit| !unit.is_empty()).collect();
    set(
        &mut contact.department,
        Some(units.join(", ")).filter(|units| !units.is_empty()),
    );
    let note = card.text("NOTE").unwrap_or_default();
    if note != normal_text(&contact.comment) {
        contact.comment = note;
    }
    apply_dates(contact, &card)?;
    apply_lists(contact, &card)
}

fn apply_names(contact: &mut Contact, card: &Card) {
    let name = card.all("N").next().map(|line| {
        components(&line.value, Some(';'))
            .iter()
            .map(|part| part.trim().to_string())
            .collect::<Vec<_>>()
    });
    match name.filter(|parts| parts.iter().any(|part| !part.is_empty())) {
        Some(parts) => {
            let part = |at: usize| parts.get(at).cloned().unwrap_or_default();
            let optional = |at: usize| Some(part(at)).filter(|part| !part.is_empty());
            if part(0) != normal_text(&contact.lastName) {
                contact.lastName = part(0);
            }
            if part(1) != normal_text(&contact.firstName) {
                contact.firstName = part(1);
            }
            set(&mut contact.middleName, optional(2));
            set(&mut contact.title, optional(3));
            set(&mut contact.nameSuffix, optional(4));
        }
        // Only a full name, or none: split it, unless it is what the stored
        // contact already shows.
        None => {
            let full = card.text("FN").unwrap_or_default();
            if full != normal_text(&full_name(contact)) {
                (contact.firstName, contact.lastName) = if full.is_empty() {
                    Default::default()
                } else {
                    first_and_last_name(&full, "")
                };
                for field in [
                    &mut contact.middleName,
                    &mut contact.title,
                    &mut contact.nameSuffix,
                ] {
                    set(field, None);
                }
            }
        }
    }
    for (name, field) in [
        ("X-PHONETIC-FIRST-NAME", &mut contact.phoneticFirst),
        ("X-PHONETIC-MIDDLE-NAME", &mut contact.phoneticMiddle),
        ("X-PHONETIC-LAST-NAME", &mut contact.phoneticLast),
    ] {
        if card.all(name).next().is_some() {
            set(field, card.text(name));
        }
    }
}

fn apply_dates(contact: &mut Contact, card: &Card) -> Result<()> {
    let date = |line: &ContentLine| iso_date(&unescape(&line.value));
    let birthday = match card.all("BDAY").next() {
        Some(line) => Some(date(line).ok_or(Error::InvalidContact)?),
        None => None,
    };
    let stored = text(&contact.birthdayIso).and_then(iso_date);
    // A stored date that cannot be read was not shown: it is not removed.
    if birthday != stored {
        contact.birthdayIso = birthday;
    }
    let (shown, unreadable): (Vec<_>, Vec<_>) = contact
        .customDate
        .iter()
        .cloned()
        .partition(|entry| iso_date(&entry.dateIso).is_some());
    let (anniversaries, others): (Vec<_>, Vec<_>) = shown
        .into_iter()
        .partition(|entry| entry.r#type == DATE_ANNIVERSARY);
    let normal = |stored: &str| iso_date(stored).unwrap_or_default();
    let sent = card
        .all("ANNIVERSARY")
        .map(|line| {
            Ok(Sent {
                kind: DATE_ANNIVERSARY,
                label: String::new(),
                value: date(line).ok_or(Error::InvalidContact)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut dates = merge(&anniversaries, sent, &DATE, normal);
    let sent = card.labelled("X-ABDATE", &DATE, date)?;
    dates.extend(if sent.is_empty() {
        others
    } else {
        merge(&others, sent, &DATE, normal)
    });
    dates.extend(unreadable);
    // Same entries: the stored order, not anniversaries first.
    if dates.len() != contact.customDate.len()
        || !dates.iter().all(|date| {
            contact.customDate.iter().any(|stored| {
                stored._id == date._id
                    && stored.dateIso == date.dateIso
                    && stored.r#type == date.r#type
                    && stored.customTypeName == date.customTypeName
            })
        })
    {
        contact.customDate = dates;
    }
    Ok(())
}

fn apply_lists(contact: &mut Contact, card: &Card) -> Result<()> {
    let mails = card.labelled("EMAIL", &PLACE, plain_text)?;
    // A new address is one word; one that is stored already may stay.
    if mails.iter().any(|sent| {
        sent.value
            .contains(|c: char| c.is_whitespace() || c.is_control())
            && !contact
                .mailAddresses
                .iter()
                .any(|stored| normal_text(&stored.address) == sent.value)
    }) {
        return Err(Error::InvalidContact);
    }
    contact.mailAddresses = merge(&contact.mailAddresses, mails, &PLACE, normal_text);
    let phones = card.labelled("TEL", &PHONE, |line| {
        Some(phone_number(&unescape(&line.value)))
    })?;
    contact.phoneNumbers = merge(&contact.phoneNumbers, phones, &PHONE, |number| {
        phone_number(&normal_text(number))
    });
    let addresses = card.labelled("ADR", &PLACE, |line| Some(address_text(&line.value)))?;
    contact.addresses = merge(&contact.addresses, addresses, &PLACE, normal_text);
    let websites = card.labelled("URL", &PLACE, |line| Some(uri(&line.value)))?;
    contact.websites = merge(&contact.websites, websites, &PLACE, uri);
    let handles = card.services("IMPP", &MESSENGER, |line| {
        handle_from_uri(&uri(&line.value))
    });
    contact.messengerHandles = merge(&contact.messengerHandles, handles, &MESSENGER, |handle| {
        handle_from_uri(&handle_uri(handle))
    });
    let relations = card.labelled("RELATED", &RELATION, plain_text)?;
    contact.relationships = merge(&contact.relationships, relations, &RELATION, normal_text);
    for name in ["SOCIALPROFILE", "X-SOCIALPROFILE"] {
        let profiles = card.services(name, &SOCIAL, |line| plain_text(line).unwrap_or_default());
        if !profiles.is_empty() {
            contact.socialIds = merge(&contact.socialIds, profiles, &SOCIAL, normal_text);
            break;
        }
    }
    let pronouns: Vec<Sent> = card
        .all("PRONOUNS")
        .map(|line| Sent {
            kind: PRONOUN.other,
            label: line
                .param_values("LANGUAGE")
                .into_iter()
                .next()
                .unwrap_or_default(),
            value: plain_text(line).unwrap_or_default(),
        })
        .filter(|sent| !sent.value.is_empty())
        .collect();
    if !pronouns.is_empty() {
        contact.pronouns = merge(&contact.pronouns, pronouns, &PRONOUN, normal_text);
    }
    Ok(())
}

/// Whether a contact has neither a name nor an address: nothing to find it
/// by.
pub(crate) fn is_blank(contact: &Contact) -> bool {
    full_name(contact).trim().is_empty()
}

/// The SDK's types have no `PartialEq`.
#[cfg(any(test, fuzzing))]
fn json(value: &(impl serde::Serialize + ?Sized)) -> serde_json::Value {
    serde_json::to_value(value).expect("JSON")
}

/// Run the vCard reader over arbitrary input, for the fuzz target: a card
/// that is taken must survive being written and applied again unchanged.
#[cfg(any(test, fuzzing))]
pub fn check_untrusted(input: &str) {
    let mut contact = crate::contacts::empty_contact();
    if apply(&mut contact, input, None).is_err() {
        return;
    }
    let written = from_contact(&contact, "a/b");
    let mut again = contact.clone();
    apply(&mut again, &written, Some("a/b")).expect("a written vCard is taken");
    assert_eq!(
        json(&contact),
        json(&again),
        "a written vCard changes nothing"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::empty_contact;

    fn entry<T: Entry>(id: &str, kind: i64, label: &str, value: &str) -> T {
        T::build(Some(CustomId(id.into())), kind, label.into(), value.into())
    }

    fn full_contact() -> Contact {
        Contact {
            firstName: "Grace".into(),
            lastName: "Example; Jr".into(),
            middleName: Some("B.".into()),
            title: Some("Dr.".into()),
            nameSuffix: Some("PhD".into()),
            nickname: Some("Amazing".into()),
            phoneticFirst: Some("grejs".into()),
            company: "Example, Inc".into(),
            department: Some("Navy".into()),
            role: "Admiral".into(),
            comment: "line one\nline two".into(),
            birthdayIso: Some("--12-09".into()),
            presharedPassword: Some("open sesame".into()),
            mailAddresses: vec![
                entry("m1", 1, "", "grace@example.org"),
                entry("m2", 3, "boat", "deck@example.org"),
            ],
            phoneNumbers: vec![entry("p1", 2, "", "+41 44 000 00 00")],
            addresses: vec![entry("a1", 0, "", "1 Example St\nExampletown")],
            websites: vec![entry("w1", 2, "", "example.org/a,b")],
            socialIds: vec![
                entry("s1", 3, "", "grace"),
                entry("s2", 7, "Forum", "grace;1"),
            ],
            messengerHandles: vec![entry("h1", 4, "", "@grace:example.org")],
            relationships: vec![entry("r1", 2, "", "Mary"), entry("r2", 9, "", "Ada")],
            pronouns: vec![entry("n1", 0, "en", "she/her")],
            customDate: vec![
                entry("d2", 2, "First ship", "1944-07-01"),
                entry("d1", 0, "", "1930-06-15"),
            ],
            ..empty_contact()
        }
    }

    #[test]
    fn a_contact_becomes_a_vcard() {
        let card = from_contact(&full_contact(), "l/e");
        let lines: Vec<&str> = card.split("\r\n").collect();
        for line in [
            "BEGIN:VCARD",
            "VERSION:4.0",
            "UID:l/e",
            "FN:Dr. Grace B. Example\\; Jr\\, PhD",
            "N:Example\\; Jr;Grace;B.;Dr.;PhD",
            "NICKNAME:Amazing",
            "X-PHONETIC-FIRST-NAME:grejs",
            "BDAY:--1209",
            "TITLE:Admiral",
            "ORG:Example\\, Inc;Navy",
            "EMAIL;TYPE=work:grace@example.org",
            "item1.EMAIL:deck@example.org",
            "item1.X-ABLABEL:boat",
            "TEL;TYPE=cell:+41 44 000 00 00",
            "ADR;TYPE=home:;;1 Example St\\nExampletown;;;;",
            "URL:example.org/a,b",
            "SOCIALPROFILE;VALUE=text;SERVICE-TYPE=LinkedIn:grace",
            "SOCIALPROFILE;VALUE=text;SERVICE-TYPE=Forum:grace\\;1",
            "IMPP;SERVICE-TYPE=Matrix:im:@grace:example.org",
            "RELATED;VALUE=text;TYPE=sibling:Mary",
            "RELATED;VALUE=text;TYPE=x-manager:Ada",
            "PRONOUNS;LANGUAGE=en:she/her",
            "ANNIVERSARY:19300615",
            "item2.X-ABDATE:19440701",
            "item2.X-ABLABEL:First ship",
            "NOTE:line one\\nline two",
            "END:VCARD",
        ] {
            assert!(lines.contains(&line), "{line}\n{card}");
        }
        assert!(!card.contains("open sesame"));
    }

    #[test]
    fn a_vcard_sent_back_unchanged_changes_nothing() {
        let stored = full_contact();
        let mut contact = stored.clone();
        apply(&mut contact, &from_contact(&stored, "l/e"), Some("l/e")).unwrap();
        assert_eq!(json(&contact), json(&stored));
    }

    #[test]
    fn a_change_keeps_what_the_vcard_could_not_say() {
        let stored = full_contact();
        // As a client that knows only the common properties writes it.
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:l/e\r\nFN:Grace Example\r\n\
            N:Example;Grace;;;\r\nEMAIL:deck@example.org\r\n\
            EMAIL;TYPE=home:grace@example.org\r\nEMAIL:new@example.org\r\n\
            RELATED;TYPE=sibling:Mary\r\nEND:VCARD\r\n";
        let mut contact = stored.clone();
        apply(&mut contact, card, Some("l/e")).unwrap();
        assert_eq!(contact.lastName, "Example");
        assert_eq!(contact.title, None);
        // The label the client dropped is still there, the type it changed
        // is changed in place, the new address is new.
        assert_eq!(
            json(&contact.mailAddresses[0]),
            json(&stored.mailAddresses[1])
        );
        assert_eq!(contact.mailAddresses[1]._id, stored.mailAddresses[0]._id);
        assert_eq!(contact.mailAddresses[1].r#type, 0);
        assert_eq!(contact.mailAddresses[2]._id, None);
        assert_eq!(
            json(&contact.relationships),
            json(&stored.relationships[..1])
        );
        // Standard properties that are missing are removed.
        assert!(contact.phoneNumbers.is_empty() && contact.birthdayIso.is_none());
        assert!(contact.comment.is_empty() && contact.company.is_empty());
        // Anything else stays.
        assert_eq!(contact.presharedPassword, stored.presharedPassword);
        assert_eq!(json(&contact.socialIds), json(&stored.socialIds[..]));
        assert_eq!(json(&contact.pronouns), json(&stored.pronouns[..]));
        assert_eq!(contact.phoneticFirst, stored.phoneticFirst);
        assert_eq!(json(&contact.customDate), json(&stored.customDate[..1]));
    }

    #[test]
    fn dates_are_read_in_every_form() {
        for (sent, stored) in [
            ("19061209", Some("1906-12-09")),
            ("1906-12-09", Some("1906-12-09")),
            ("1906-12-09T00:00:00Z", Some("1906-12-09")),
            ("--1209", Some("--12-09")),
            ("--12-09", Some("--12-09")),
            ("1111-12-09", Some("--12-09")),
            ("19061309", None),
            ("19060231", None),
            ("1906", None),
            ("circa 1800", None),
            ("é1061209", None),
            ("19901é1", None),
            ("1990-1é1", None),
            ("--1é1", None),
        ] {
            assert_eq!(iso_date(sent).as_deref(), stored, "{sent}");
        }
    }

    #[test]
    fn a_stored_birthday_that_is_no_date_is_left_out() {
        let mut contact = empty_contact();
        contact.birthdayIso = Some("1990-1é1".into());
        assert!(!from_contact(&contact, "l/e").contains("BDAY"));
    }

    #[test]
    fn a_name_without_its_parts_is_split_once() {
        let mut contact = empty_contact();
        let card = |name: &str| format!("BEGIN:VCARD\nVERSION:4.0\nFN:{name}\nEND:VCARD\n");
        apply(&mut contact, &card("Grace Brewster Example"), None).unwrap();
        assert_eq!(contact.firstName, "Grace");
        assert_eq!(contact.lastName, "Brewster Example");
        let mut stored = full_contact();
        let shown = escape(&full_name(&stored));
        apply(&mut stored, &card(&shown), None).unwrap();
        assert_eq!(stored.lastName, "Example; Jr");
    }

    #[test]
    fn a_suffix_alone_does_not_hide_the_fallback_names() {
        let mut contact = empty_contact();
        contact.nameSuffix = Some("Jr.".into());
        assert_eq!(full_name(&contact), "Jr.");
        contact.nickname = Some("Amazing".into());
        assert_eq!(full_name(&contact), "Amazing");
        // Sent back as a full name only, it leaves the stored name alone.
        let card = "BEGIN:VCARD\nVERSION:4.0\nFN:Amazing\nEND:VCARD\n";
        apply(&mut contact, card, None).unwrap();
        assert_eq!(contact.firstName, "");
        assert_eq!(contact.lastName, "");
        assert_eq!(contact.nameSuffix.as_deref(), Some("Jr."));
        contact.firstName = "First".into();
        assert_eq!(full_name(&contact), "First, Jr.");
    }

    #[test]
    fn what_is_not_one_vcard_is_refused() {
        let good = "BEGIN:VCARD\nVERSION:4.0\nFN:a\nEND:VCARD\n";
        for bad in [
            "",
            "hello",
            "BEGIN:VCARD\nVERSION:4.0\nFN:a\n",
            "BEGIN:VCARD\nVERSION:2.1\nFN:a\nEND:VCARD\n",
            "BEGIN:VCARD\nVERSION:4.0\nBDAY:soon\nEND:VCARD\n",
            "BEGIN:VCARD\nVERSION:4.0\nBDAY:19901é1\nEND:VCARD\n",
            "BEGIN:VCARD\nVERSION:4.0\nEMAIL:a b@example.org\nEND:VCARD\n",
            "BEGIN:VCARD\nVERSION:4.0\nUID:other\nEND:VCARD\n",
            "BEGIN:VCARD\nVERSION:4.0\ngarbage\nEND:VCARD\n",
            &good.repeat(2),
        ] {
            assert_eq!(
                apply(&mut empty_contact(), bad, Some("l/e")).err(),
                Some(Error::InvalidContact),
                "{bad}"
            );
        }
        assert!(apply(&mut empty_contact(), good, Some("l/e")).is_ok());
    }

    #[test]
    fn untrusted_vcards_settle() {
        for input in [
            "BEGIN:VCARD\nVERSION:3.0\nN:;;;;\nFN: \nIMPP:x:%zz%41\nEND:VCARD",
            "BEGIN:VCARD\nVERSION:3.0\nitem1.TEL;CELL:TEL:tel:1\nitem1.X-ABLabel:_$!<Main>!$_\nEND:VCARD",
            "BEGIN:VCARD\nVERSION:3.0\nORG:;;b,c\nADR:a\\;b;;c\nURL: \\,x\nTITLE:a\nROLE:b\nEND:VCARD",
        ] {
            check_untrusted(input);
        }
    }
}

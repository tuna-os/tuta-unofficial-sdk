//! Searching mail by scanning it, a bounded slice per call.
//!
//! Tuta has no server-side search on any plan: mail is end-to-end encrypted,
//! so the server cannot read a subject, and the official clients build their
//! search index on the device from mail they download and decrypt. This
//! crate keeps no index, so [`Session::search`] does what such an index
//! would be built from, in the open: it walks a folder newest first,
//! decrypts each mail's header (subject, sender, first recipient, date,
//! read flag), and downloads a body only when a criterion needs one. Each
//! call stops after [`SEARCH_SCAN_LIMIT`] mails, [`SEARCH_BODY_LIMIT`]
//! bodies, `limit` matches or [`SEARCH_TIME_BUDGET`], and hands back a
//! cursor to go on from. A caller that wants every match keeps calling
//! with the cursor until it comes back empty; one that keeps its own index
//! can use `sync` and `message` instead.
//!
//! Dates cost nothing to bound: a folder's entries are ordered by their
//! received date, so `before_ms` starts the walk at that date and
//! `after_ms` ends it there, without loading the mail outside.

use crate::{
    diag,
    error::api_code,
    ids::{id, Id},
    mail::{ListedMail, MailHeader},
    mail_set_kind::IMPORTED_FOLDER_TYPE,
    mailbox_ops, thread, Error, Result, Session,
};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use tokio::time::Instant;
use tutabridge_tuta::{mail::MailExtensions, mail_set_entry_id};
use tutasdk::{
    date::DateTime,
    entities::generated::tutanota::{Mail, MailAddress, MailDetails, MailSet, MailSetEntry},
    CustomId, GeneratedId, ListLoadDirection,
};

/// The most matches one call returns.
pub const MAX_SEARCH_LIMIT: usize = 100;
/// The most mails one call examines.
pub const SEARCH_SCAN_LIMIT: usize = 500;
/// The most bodies one call downloads.
pub const SEARCH_BODY_LIMIT: usize = 50;
/// How long one call scans before it hands back its cursor; well inside the
/// helper protocol's 90-second limit.
pub const SEARCH_TIME_BUDGET: Duration = Duration::from_secs(30);
/// The longest text criterion, in characters.
pub const MAX_SEARCH_TEXT_CHARS: usize = 256;
/// Entries loaded per range request.
const ENTRY_PAGE: usize = 100;

/// What to look for. Every criterion given must hold; text criteria are
/// case-insensitive substrings. `keyword` looks in the subject, the sender,
/// the recipients and the body text; `recipient` in To, Cc and Bcc. Dates
/// are milliseconds since the epoch, `after_ms` inclusive and `before_ms`
/// exclusive, against the received date.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchQuery {
    pub keyword: Option<String>,
    pub subject: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub after_ms: Option<u64>,
    pub before_ms: Option<u64>,
    pub is_unread: Option<bool>,
}

/// A checked [`SearchQuery`] with its page size: what [`Session::search`]
/// runs.
#[derive(Clone, Debug)]
pub struct Search {
    keyword: Option<String>,
    subject: Option<String>,
    sender: Option<String>,
    recipient: Option<String>,
    after_ms: Option<u64>,
    before_ms: Option<u64>,
    is_unread: Option<bool>,
    limit: usize,
}

impl Search {
    /// At least one criterion and 1 to [`MAX_SEARCH_LIMIT`] matches; text
    /// that is blank or over [`MAX_SEARCH_TEXT_CHARS`], or `after_ms` not
    /// before `before_ms`, is [`Error::InvalidRequest`].
    pub fn new(query: SearchQuery, limit: usize) -> Result<Self> {
        if limit == 0 || limit > MAX_SEARCH_LIMIT {
            return Err(Error::InvalidPage);
        }
        if let (Some(after), Some(before)) = (query.after_ms, query.before_ms) {
            if after >= before {
                return Err(Error::InvalidRequest);
            }
        }
        let text = |value: Option<String>| -> Result<Option<String>> {
            let Some(value) = value else { return Ok(None) };
            let value = value.trim();
            if value.is_empty() || value.chars().count() > MAX_SEARCH_TEXT_CHARS {
                return Err(Error::InvalidRequest);
            }
            Ok(Some(fold(value)))
        };
        let search = Search {
            keyword: text(query.keyword)?,
            subject: text(query.subject)?,
            sender: text(query.sender)?,
            recipient: text(query.recipient)?,
            after_ms: query.after_ms,
            before_ms: query.before_ms,
            is_unread: query.is_unread,
            limit,
        };
        let has_criterion = search.keyword.is_some()
            || search.subject.is_some()
            || search.sender.is_some()
            || search.recipient.is_some()
            || search.after_ms.is_some()
            || search.before_ms.is_some()
            || search.is_unread.is_some();
        if !has_criterion {
            return Err(Error::InvalidRequest);
        }
        Ok(search)
    }

    /// The criteria a mail's header alone decides: `Some(false)` rules it
    /// out, `Some(true)` matches, `None` needs the body.
    fn on_header(&self, mail: &Mail) -> Option<bool> {
        let date = mail.receivedDate.as_millis();
        if self.after_ms.is_some_and(|after| date < after)
            || self.before_ms.is_some_and(|before| date >= before)
            || self.is_unread.is_some_and(|unread| unread != mail.unread)
        {
            return Some(false);
        }
        let subject = fold(&mail.subject);
        let sender = address_text(&mail.sender);
        if self.subject.as_ref().is_some_and(|s| !subject.contains(s))
            || self.sender.as_ref().is_some_and(|s| !sender.contains(s))
        {
            return Some(false);
        }
        let first_recipient = mail.firstRecipient.as_ref().map(address_text);
        let recipient_settled = match &self.recipient {
            None => true,
            Some(needle) => first_recipient.as_ref().is_some_and(|r| r.contains(needle)),
        };
        let keyword_settled = match &self.keyword {
            None => true,
            Some(needle) => {
                subject.contains(needle)
                    || sender.contains(needle)
                    || first_recipient.as_ref().is_some_and(|r| r.contains(needle))
            }
        };
        (recipient_settled && keyword_settled).then_some(true)
    }

    /// The criteria that needed the body, given it.
    fn on_details(&self, mail: &Mail, details: &MailDetails) -> bool {
        let recipients = &details.recipients;
        let recipient_text: Vec<String> = recipients
            .toRecipients
            .iter()
            .chain(&recipients.ccRecipients)
            .chain(&recipients.bccRecipients)
            .chain(mail.firstRecipient.as_ref())
            .map(address_text)
            .collect();
        if let Some(needle) = &self.recipient {
            if !recipient_text.iter().any(|r| r.contains(needle)) {
                return false;
            }
        }
        let Some(needle) = &self.keyword else {
            return true;
        };
        if fold(&mail.subject).contains(needle)
            || address_text(&mail.sender).contains(needle)
            || recipient_text.iter().any(|r| r.contains(needle))
        {
            return true;
        }
        let html = details
            .body
            .compressedText
            .as_deref()
            .or(details.body.text.as_deref())
            .unwrap_or_default();
        fold(&html_text(html)).contains(needle)
    }

    /// Where a folder's walk starts: just after `before_ms`, or at the top.
    fn first_entry(&self) -> CustomId {
        // The newest date an entry id holds: 32 bits of `ms >> 10`.
        let newest = u64::from(u32::MAX) << 10;
        let date = self.before_ms.map_or(newest, |before| before.min(newest));
        mail_set_entry_id::construct(DateTime::from_millis(date), &GeneratedId::max_id())
    }

    /// Whether an entry, by the date its id holds, is older than `after_ms`
    /// and so is every entry after it.
    fn is_past_end(&self, entry: &CustomId) -> bool {
        let Some(after) = self.after_ms else {
            return false;
        };
        match mail_set_entry_id::deconstruct(entry) {
            // The id keeps the date to 1024 ms below the real one.
            Ok((date, _)) => date.as_millis() + 1023 < after,
            Err(_) => false,
        }
    }
}

/// Where a search goes on from: the folder and the last entry examined. On
/// the wire it is an opaque string; hand it back unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchCursor {
    folder: Id,
    entry: String,
}

impl SearchCursor {
    /// A cursor as `search` handed it out; anything else is
    /// [`Error::InvalidRequest`].
    pub fn parse(value: &str) -> Result<Self> {
        let (folder, entry) = value.rsplit_once('/').ok_or(Error::InvalidRequest)?;
        let folder = Id::parse(folder).map_err(|_| Error::InvalidRequest)?;
        if entry.is_empty()
            || entry.len() > 64
            || !entry
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::InvalidRequest);
        }
        Ok(SearchCursor {
            folder,
            entry: entry.to_string(),
        })
    }

    /// The folder the search was in when it handed the cursor out.
    pub fn folder(&self) -> &Id {
        &self.folder
    }
}

impl std::fmt::Display for SearchCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.folder, self.entry)
    }
}

impl Serialize for SearchCursor {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// A match: the mail as `sync` lists it, and the folder it was found in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SearchHit {
    #[serde(flatten)]
    pub mail: ListedMail,
    pub folder: Id,
}

/// One call's matches, newest first within each folder, and where the next
/// call goes on from (None: the search is complete).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SearchPage {
    pub messages: Vec<SearchHit>,
    pub next_cursor: Option<SearchCursor>,
    /// How many mails this call examined.
    pub scanned: usize,
}

/// Lowercased for comparison.
fn fold(text: &str) -> String {
    text.to_lowercase()
}

fn address_text(address: &MailAddress) -> String {
    fold(&format!("{} {}", address.name, address.address))
}

/// Whether `tag`, which starts with `<`, opens or closes an element that does
/// not separate words. Reads no further than the longest of the names.
fn is_inline(tag: &str) -> bool {
    const INLINE: [&str; 15] = [
        "a", "abbr", "b", "code", "em", "font", "i", "mark", "s", "small", "span", "strong", "sub",
        "sup", "u",
    ];
    let after = &tag.as_bytes()[1..];
    let after = after.strip_prefix(b"/").unwrap_or(after);
    INLINE.iter().any(|name| {
        after
            .get(..name.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(name.as_bytes()))
            && after
                .get(name.len())
                .is_some_and(|&end| end == b'>' || end == b'/' || end.is_ascii_whitespace())
    })
}

/// The text of an HTML body, roughly: tags and the content of `style` and
/// `script` dropped, the common entities decoded, whitespace collapsed. A tag
/// separates words unless it is of an inline element such as `b` or `span`.
///
/// The body comes from the sender of a mail, so the time must grow with its
/// size and no faster: nothing here copies or reads again the rest of the
/// body for each tag.
pub(crate) fn html_text(html: &str) -> String {
    const SKIPPED: [(&str, &str); 2] = [("style", "</style"), ("script", "</script")];
    // Set when the rest of the body has no closing tag of that name. Then a
    // later opening tag of that name has none, and the search is not repeated.
    let mut unclosed = [false; SKIPPED.len()];
    let mut text = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(open) = rest.find('<') {
        text.push_str(&rest[..open]);
        let tag = &rest[open..];
        if !is_inline(tag) {
            text.push(' ');
        }
        let lower: String = tag.chars().take(8).collect::<String>().to_ascii_lowercase();
        let skip_to = SKIPPED
            .iter()
            .position(|(name, _)| {
                lower[1..].starts_with(name)
                    && lower[1 + name.len()..].starts_with(|c: char| c == '>' || c.is_whitespace())
            })
            .filter(|&skipped| !unclosed[skipped])
            .and_then(|skipped| {
                let close = find_ignore_ascii_case(tag, SKIPPED[skipped].1);
                unclosed[skipped] = close.is_none();
                close
            });
        let from = skip_to.unwrap_or(0);
        match tag[from..].find('>') {
            Some(end) => rest = &tag[from + end + 1..],
            None => {
                rest = "";
                break;
            }
        }
    }
    text.push_str(rest);
    let decoded = text
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Entry point for the fuzz targets in `fuzz/` (built with `--cfg fuzzing`).
#[cfg(fuzzing)]
#[doc(hidden)]
#[must_use]
pub fn fuzz_html_text(html: &str) -> String {
    html_text(html)
}

/// The byte offset of the first `needle` in `text`, with ASCII case ignored
/// in `text`. `needle` is lower-case ASCII and starts with `<`.
fn find_ignore_ascii_case(text: &str, needle: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let needle = needle.as_bytes();
    let mut from = 0;
    while let Some(found) = text[from..].find('<') {
        let at = from + found;
        let candidate = bytes.get(at..at + needle.len())?;
        if candidate.eq_ignore_ascii_case(needle) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

impl Session {
    /// Search `folder` (a folder or a label), or with None every folder
    /// (not labels) in the mailbox's order, from `cursor` on: see the
    /// [module docs](crate::search) for what is scanned and the limits.
    pub async fn search(
        &self,
        folder: Option<&Id>,
        search: &Search,
        cursor: Option<&SearchCursor>,
    ) -> Result<SearchPage> {
        // A cursor from a search of another folder is not this search's.
        if let (Some(folder), Some(cursor)) = (folder, cursor) {
            if *folder != cursor.folder {
                return Err(Error::InvalidRequest);
            }
        }
        let started = Instant::now();
        let mailbox = mailbox_ops::load_mailbox(&self.sdk).await?;
        let label_ids: HashSet<String> = mailbox
            .sets
            .iter()
            .filter(|set| mailbox_ops::is_label(set))
            .filter_map(|set| set._id.as_ref().map(id))
            .collect();
        let mut targets: Vec<(Id, &MailSet)> = Vec::new();
        for set in &mailbox.sets {
            if !set._errors.is_empty() {
                continue;
            }
            let Some(set_id) = set._id.clone().map(Id::from_tuple) else {
                continue;
            };
            let wanted = match folder {
                Some(folder) => *folder == set_id,
                None => !mailbox_ops::is_label(set) && set.folderType != IMPORTED_FOLDER_TYPE,
            };
            if wanted {
                targets.push((set_id, set));
            }
        }
        if folder.is_some() && targets.is_empty() {
            return Err(Error::FolderNotFound);
        }
        let (mut index, mut resume_at) = match cursor {
            None => (0, None),
            Some(cursor) => {
                let index = targets
                    .iter()
                    .position(|(set_id, _)| *set_id == cursor.folder)
                    .ok_or(Error::FolderNotFound)?;
                (index, Some(CustomId(cursor.entry.clone())))
            }
        };
        let mut walk = Walk {
            session: self,
            search,
            started,
            scanned: 0,
            bodies: 0,
            hits: Vec::new(),
        };
        let mut next_cursor = None;
        while let Some((set_id, set)) = targets.get(index) {
            let start = resume_at.take().unwrap_or_else(|| search.first_entry());
            match walk.folder(set, start).await? {
                None => index += 1,
                Some(entry) => {
                    next_cursor = Some(SearchCursor {
                        folder: set_id.clone(),
                        entry,
                    });
                    break;
                }
            }
        }
        let scanned = walk.scanned;
        let hits = walk.hits;
        let mails: Vec<Mail> = hits.iter().map(|(_, mail)| mail.clone()).collect();
        let message_ids = thread::message_ids(&self.sdk, &mails).await;
        let mut messages = Vec::with_capacity(hits.len());
        for (folder, mail) in &hits {
            messages.push(SearchHit {
                mail: ListedMail {
                    header: MailHeader::of(mail, thread::message_id_of(&message_ids, mail))?,
                    labels: mailbox_ops::mail_labels(&mail.sets, &label_ids),
                },
                folder: folder.clone(),
            });
        }
        Ok(SearchPage {
            messages,
            next_cursor,
            scanned,
        })
    }
}

/// One call's progress across folders.
struct Walk<'a> {
    session: &'a Session,
    search: &'a Search,
    started: Instant,
    scanned: usize,
    bodies: usize,
    hits: Vec<(Id, Mail)>,
}

impl Walk<'_> {
    /// Walk one folder from `start` (exclusive), newest first. None: the
    /// folder is done; else the entry to go on after next time.
    async fn folder(&mut self, set: &MailSet, start: CustomId) -> Result<Option<String>> {
        let set_id = Id::from_tuple(set._id.clone().ok_or(Error::IncompleteResponse)?);
        let client = self.session.sdk.mail_facade().get_crypto_entity_client();
        // The last entry examined, or where the walk started.
        let mut resume = start.0;
        loop {
            let count = ENTRY_PAGE.min(SEARCH_SCAN_LIMIT - self.scanned);
            if count == 0 {
                return Ok(Some(resume));
            }
            let entries: Vec<MailSetEntry> = client
                .load_range(
                    &set.entries,
                    &CustomId(resume.clone()),
                    count,
                    ListLoadDirection::DESC,
                )
                .await
                .map_err(|error| {
                    diag::failed("search entries", &error);
                    api_code(error, Error::RequestFailed, Error::FolderNotFound)
                })?;
            let mut ids = Vec::with_capacity(entries.len());
            for entry in &entries {
                let entry_id = entry._id.as_ref().ok_or(Error::IncompleteResponse)?;
                if self.search.is_past_end(&entry_id.element_id) {
                    break;
                }
                ids.push((entry_id.element_id.0.clone(), entry.mail.clone()));
            }
            let reached_end = ids.len() < entries.len() || entries.len() < count;
            let mails = self.load_mails(&ids).await?;
            for (entry, mail_id) in ids {
                // A mail gone since its entry was listed, or undecryptable,
                // matches nothing.
                let matched = match mails.get(&id(&mail_id)) {
                    None => false,
                    Some(mail) => {
                        let matched = match self.search.on_header(mail) {
                            Some(matched) => matched,
                            // Out of bodies: this entry is examined again
                            // next time.
                            None if self.bodies == SEARCH_BODY_LIMIT => return Ok(Some(resume)),
                            None => {
                                self.bodies += 1;
                                match self.details(mail).await {
                                    Some(details) => self.search.on_details(mail, &details),
                                    None => false,
                                }
                            }
                        };
                        if matched {
                            self.hits.push((set_id.clone(), mail.clone()));
                        }
                        matched
                    }
                };
                self.scanned += 1;
                resume = entry;
                if (matched && self.hits.len() == self.search.limit)
                    || self.started.elapsed() >= SEARCH_TIME_BUDGET
                {
                    return Ok(Some(resume));
                }
            }
            if reached_end {
                return Ok(None);
            }
        }
    }

    /// The mails `ids` name, decrypted, by compound id; a mail that is gone
    /// or cannot be decrypted is left out.
    async fn load_mails(
        &self,
        ids: &[(String, tutasdk::IdTupleGenerated)],
    ) -> Result<HashMap<String, Mail>> {
        let client = self.session.sdk.mail_facade().get_crypto_entity_client();
        let mut lists: Vec<(GeneratedId, Vec<GeneratedId>)> = Vec::new();
        for (_, mail_id) in ids {
            match lists.iter_mut().find(|(list, _)| *list == mail_id.list_id) {
                Some((_, elements)) => elements.push(mail_id.element_id.clone()),
                None => lists.push((mail_id.list_id.clone(), vec![mail_id.element_id.clone()])),
            }
        }
        let mut mails = HashMap::new();
        for (list, elements) in lists {
            let loaded: Vec<Mail> =
                client
                    .load_multiple(&list, &elements)
                    .await
                    .map_err(|error| {
                        diag::failed("search mails", &error);
                        api_code(error, Error::RequestFailed, Error::RequestFailed)
                    })?;
            for mail in loaded {
                if !mail._errors.is_empty() {
                    continue;
                }
                if let Some(mail_id) = &mail._id {
                    mails.insert(id(mail_id), mail);
                }
            }
        }
        Ok(mails)
    }

    /// A mail's body and recipients; None when they cannot be read (the
    /// mail is then matched on its header alone, so it does not match).
    async fn details(&self, mail: &Mail) -> Option<MailDetails> {
        let extensions = MailExtensions::new(self.session.sdk.clone());
        let details = if mail.mailDetailsDraft.is_some() {
            extensions.load_mail_details_draft(mail).await
        } else if mail.mailDetails.is_some() {
            extensions.load_mail_details_blob(mail).await
        } else {
            return None;
        };
        match details {
            Ok(details) if details.body._errors.is_empty() => Some(details),
            Ok(_) => None,
            Err(error) => {
                diag::failed("search body", &error);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tutasdk::IdTupleGenerated;

    fn query() -> SearchQuery {
        SearchQuery::default()
    }

    #[test]
    fn a_search_needs_a_criterion_and_a_sane_page() {
        assert_eq!(Search::new(query(), 10).err(), Some(Error::InvalidRequest));
        let keyword = SearchQuery {
            keyword: Some("x".into()),
            ..query()
        };
        assert_eq!(
            Search::new(keyword.clone(), 0).err(),
            Some(Error::InvalidPage)
        );
        assert_eq!(
            Search::new(keyword.clone(), MAX_SEARCH_LIMIT + 1).err(),
            Some(Error::InvalidPage)
        );
        assert!(Search::new(keyword, MAX_SEARCH_LIMIT).is_ok());
        for blank in ["", "   ", &"x".repeat(MAX_SEARCH_TEXT_CHARS + 1)] {
            let q = SearchQuery {
                subject: Some(blank.to_string()),
                ..query()
            };
            assert_eq!(Search::new(q, 10).err(), Some(Error::InvalidRequest));
        }
        let backwards = SearchQuery {
            after_ms: Some(10),
            before_ms: Some(10),
            ..query()
        };
        assert_eq!(
            Search::new(backwards, 10).err(),
            Some(Error::InvalidRequest)
        );
        let unread = SearchQuery {
            is_unread: Some(true),
            ..query()
        };
        assert!(Search::new(unread, 10).is_ok());
    }

    #[test]
    fn cursors_round_trip_and_refuse_junk() {
        let cursor = SearchCursor::parse("fl/fe/AbC-_9").unwrap();
        assert_eq!(cursor.folder, Id::parse("fl/fe").unwrap());
        assert_eq!(cursor.to_string(), "fl/fe/AbC-_9");
        for junk in ["", "fl/fe", "fl/fe/", "fl/fe/a b", "fe/x", "fl/fe/a/b/c"] {
            assert_eq!(
                SearchCursor::parse(junk).err(),
                Some(Error::InvalidRequest),
                "{junk}"
            );
        }
    }

    #[test]
    fn the_walk_starts_at_the_date_bound() {
        let search = |before_ms| {
            Search::new(
                SearchQuery {
                    before_ms,
                    is_unread: Some(true),
                    ..query()
                },
                10,
            )
            .unwrap()
        };
        let top = search(None).first_entry();
        let (date, mail) = mail_set_entry_id::deconstruct(&top).unwrap();
        assert_eq!(date.as_millis(), u64::from(u32::MAX) << 10);
        assert_eq!(mail, GeneratedId::max_id());
        let bounded = search(Some(1_700_000_000_000)).first_entry();
        let (date, _) = mail_set_entry_id::deconstruct(&bounded).unwrap();
        assert_eq!(date.as_millis(), 1_700_000_000_000 >> 10 << 10);
    }

    #[test]
    fn entries_older_than_after_end_the_walk() {
        let search = Search::new(
            SearchQuery {
                after_ms: Some(1_700_000_000_500),
                ..query()
            },
            10,
        )
        .unwrap();
        let entry =
            |ms| mail_set_entry_id::construct(DateTime::from_millis(ms), &GeneratedId::max_id());
        assert!(!search.is_past_end(&entry(1_700_000_000_500)));
        // Same 1024 ms bucket: the id cannot tell it is older.
        assert!(!search.is_past_end(&entry(1_700_000_000_000)));
        assert!(search.is_past_end(&entry(1_699_999_999_000)));
    }

    #[test]
    fn html_bodies_are_searched_as_text() {
        let html = "<html><head><style>p { color: red }</style><script type=x>var secret = 1</script></head>\
                    <body><p>Hello&nbsp;<b>Ada</b> &amp; Bo</p><STYLE>.x{}</STYLE>bye</body></html>";
        assert_eq!(html_text(html), "Hello Ada & Bo bye");
        assert_eq!(html_text("a <unterminated"), "a");
        assert_eq!(html_text("plain"), "plain");
    }

    #[test]
    fn html_text_finds_a_closing_tag_in_any_case_and_keeps_text_after_an_unclosed_tag() {
        assert_eq!(html_text("a<STYLE>p {}</sTyLe >b"), "a b");
        assert_eq!(html_text("a<script>b"), "a b");
        assert_eq!(html_text("a<style>b<style>c</style>d"), "a d");
        assert_eq!(html_text("a<script>b<style>c</style>d<script>e"), "a b d e");
        assert_eq!(html_text("a<style>\u{e9}</styl"), "a \u{e9}");
    }

    /// A body comes from the sender of a mail. The time to convert it must
    /// grow with its size and no faster. Each row is 2 MiB of one repeated
    /// text. A conversion that copies or reads again the rest of the body
    /// for each tag needs from 3 s to 50 s for a row in an optimized build
    /// and minutes in a test build; this one needs a small part of a second.
    #[test]
    fn html_text_time_is_linear_in_the_body_size() {
        const SIZE: usize = 2 * 1024 * 1024;
        const BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
        let rows = [
            ("opening tags, no closing tag", "<style>"),
            ("opening and closing tags", "<style></style>"),
            ("two names, no closing tag", "<style><script>"),
        ];
        for (name, unit) in rows {
            let body = unit.repeat(SIZE / unit.len());
            let started = std::time::Instant::now();
            let text = html_text(&body);
            let used = started.elapsed();
            assert_eq!(text, "", "{name}");
            assert!(used < BUDGET, "{name}: {used:?} for {} bytes", body.len());
        }
    }

    #[test]
    fn text_criteria_fold_case() {
        let search = Search::new(
            SearchQuery {
                keyword: Some("  GRÜSSE ".into()),
                ..query()
            },
            1,
        )
        .unwrap();
        assert_eq!(search.keyword.as_deref(), Some("grüsse"));
    }

    fn addr(name: &str, address: &str) -> MailAddress {
        MailAddress {
            _id: None,
            name: name.into(),
            address: address.into(),
            contact: None,
            _errors: Default::default(),
        }
    }

    /// A mail from "Ann <ann@tuta.com>", subject "Quarterly Report",
    /// received at 1000 ms, read, with `first` as its first recipient.
    fn mail(first: Option<MailAddress>) -> Mail {
        Mail {
            _id: None,
            _permissions: GeneratedId("p".into()),
            _format: 0,
            _ownerEncSessionKey: None,
            subject: "Quarterly Report".into(),
            receivedDate: DateTime::from_millis(1000),
            state: 2,
            unread: false,
            confidential: true,
            replyType: 0,
            _ownerGroup: None,
            differentEnvelopeSender: None,
            listUnsubscribe: false,
            movedTime: None,
            phishingStatus: 0,
            authStatus: None,
            method: 0,
            recipientCount: 1,
            encryptionAuthStatus: None,
            _ownerKeyVersion: None,
            processingState: 0,
            processNeeded: false,
            sendAt: None,
            serverClassificationData: None,
            _kdfNonce: None,
            sender: addr("Ann", "ann@tuta.com"),
            attachments: Vec::new(),
            conversationEntry: IdTupleGenerated::new(
                GeneratedId("c".into()),
                GeneratedId("e".into()),
            ),
            firstRecipient: first,
            mailDetails: None,
            mailDetailsDraft: None,
            bucketKey: None,
            sets: Vec::new(),
            clientSpamClassifierResult: None,
            _errors: Default::default(),
        }
    }

    fn details(
        to: &[MailAddress],
        cc: &[MailAddress],
        bcc: &[MailAddress],
        html: &str,
    ) -> MailDetails {
        use tutasdk::entities::generated::tutanota::{Body, Recipients};
        MailDetails {
            _id: None,
            sentDate: DateTime::from_millis(1000),
            authStatus: 0,
            replyTos: Vec::new(),
            recipients: Recipients {
                _id: None,
                toRecipients: to.to_vec(),
                ccRecipients: cc.to_vec(),
                bccRecipients: bcc.to_vec(),
            },
            headers: None,
            body: Body {
                _id: None,
                text: Some(html.into()),
                compressedText: None,
                _errors: Default::default(),
            },
        }
    }

    fn search(q: SearchQuery) -> Search {
        Search::new(q, 10).unwrap()
    }

    #[test]
    fn on_header_bounds_the_date_after_inclusive_before_exclusive() {
        let m = mail(None);
        let after = |ms| {
            search(SearchQuery {
                after_ms: Some(ms),
                ..query()
            })
            .on_header(&m)
        };
        assert_eq!(after(1000), Some(true));
        assert_eq!(after(999), Some(true));
        assert_eq!(after(1001), Some(false));
        let before = |ms| {
            search(SearchQuery {
                before_ms: Some(ms),
                ..query()
            })
            .on_header(&m)
        };
        assert_eq!(before(1001), Some(true));
        assert_eq!(before(1000), Some(false));
        assert_eq!(before(999), Some(false));
        let both = search(SearchQuery {
            after_ms: Some(1000),
            before_ms: Some(1001),
            ..query()
        });
        assert_eq!(both.on_header(&m), Some(true));
    }

    #[test]
    fn on_header_filters_on_the_read_flag() {
        let mut m = mail(None);
        let unread = |flag| {
            search(SearchQuery {
                is_unread: Some(flag),
                ..query()
            })
        };
        assert_eq!(unread(true).on_header(&m), Some(false));
        assert_eq!(unread(false).on_header(&m), Some(true));
        m.unread = true;
        assert_eq!(unread(true).on_header(&m), Some(true));
        assert_eq!(unread(false).on_header(&m), Some(false));
    }

    #[test]
    fn on_header_matches_subject_and_sender_as_folded_substrings() {
        let m = mail(None);
        let q = |subject: Option<&str>, sender: Option<&str>| {
            search(SearchQuery {
                subject: subject.map(Into::into),
                sender: sender.map(Into::into),
                ..query()
            })
            .on_header(&m)
        };
        assert_eq!(q(Some("QUARTERLY"), None), Some(true));
        assert_eq!(q(Some("annual"), None), Some(false));
        assert_eq!(q(None, Some("ANN@tuta")), Some(true));
        // The sender's display name counts as well as the address.
        assert_eq!(q(None, Some("ann ann@")), Some(true));
        assert_eq!(q(None, Some("bob")), Some(false));
        assert_eq!(q(Some("report"), Some("ann")), Some(true));
        assert_eq!(q(Some("report"), Some("bob")), Some(false));
        assert_eq!(q(Some("nope"), Some("ann")), Some(false));
    }

    #[test]
    fn on_header_settles_a_recipient_on_the_first_recipient_only() {
        let q = search(SearchQuery {
            recipient: Some("BOB@".into()),
            ..query()
        });
        // A first recipient that matches settles it without the body.
        assert_eq!(
            q.on_header(&mail(Some(addr("Bob", "bob@x.org")))),
            Some(true)
        );
        // One that does not, or none at all, leaves it to the body: the
        // mail may have other recipients.
        assert_eq!(q.on_header(&mail(Some(addr("Cy", "cy@x.org")))), None);
        assert_eq!(q.on_header(&mail(None)), None);
    }

    #[test]
    fn on_header_settles_a_keyword_on_subject_sender_or_first_recipient() {
        let k = |w: &str| {
            search(SearchQuery {
                keyword: Some(w.into()),
                ..query()
            })
        };
        let m = mail(Some(addr("Bob", "bob@x.org")));
        assert_eq!(k("quarterly").on_header(&m), Some(true));
        assert_eq!(k("ann@tuta").on_header(&m), Some(true));
        assert_eq!(k("bob@x").on_header(&m), Some(true));
        // Anywhere else the keyword could be is in the body.
        assert_eq!(k("zebra").on_header(&m), None);
    }

    #[test]
    fn on_header_rules_out_before_asking_for_the_body() {
        // A non-matching cheap criterion wins over a keyword or recipient
        // that would need the body.
        let m = mail(None);
        for q in [
            SearchQuery {
                subject: Some("zzz".into()),
                keyword: Some("zebra".into()),
                ..query()
            },
            SearchQuery {
                sender: Some("zzz".into()),
                recipient: Some("zebra".into()),
                ..query()
            },
            SearchQuery {
                is_unread: Some(true),
                keyword: Some("zebra".into()),
                ..query()
            },
            SearchQuery {
                after_ms: Some(2000),
                recipient: Some("zebra".into()),
                ..query()
            },
            SearchQuery {
                before_ms: Some(1000),
                keyword: Some("zebra".into()),
                ..query()
            },
        ] {
            assert_eq!(search(q.clone()).on_header(&m), Some(false), "{q:?}");
        }
        // A matching cheap criterion still leaves the unsettled one open.
        let q = search(SearchQuery {
            subject: Some("report".into()),
            keyword: Some("zebra".into()),
            ..query()
        });
        assert_eq!(q.on_header(&m), None);
    }

    #[test]
    fn on_header_needs_both_recipient_and_keyword_settled() {
        let m = mail(Some(addr("Bob", "bob@x.org")));
        let both = search(SearchQuery {
            recipient: Some("bob".into()),
            keyword: Some("zebra".into()),
            ..query()
        });
        assert_eq!(both.on_header(&m), None);
        let both = search(SearchQuery {
            recipient: Some("zebra".into()),
            keyword: Some("quarterly".into()),
            ..query()
        });
        assert_eq!(both.on_header(&m), None);
        let both = search(SearchQuery {
            recipient: Some("bob".into()),
            keyword: Some("quarterly".into()),
            ..query()
        });
        assert_eq!(both.on_header(&m), Some(true));
    }

    #[test]
    fn on_details_matches_a_recipient_in_to_cc_bcc_or_first_recipient() {
        let d = details(
            &[addr("To", "to@x.org")],
            &[addr("Cc", "cc@x.org")],
            &[addr("Bcc", "bcc@x.org")],
            "<p>hi</p>",
        );
        let m = mail(Some(addr("First", "first@x.org")));
        let r = |w: &str| {
            search(SearchQuery {
                recipient: Some(w.into()),
                ..query()
            })
            .on_details(&m, &d)
        };
        assert!(r("to@x"));
        assert!(r("CC@x"));
        assert!(r("bcc@x"));
        assert!(r("first@x"));
        assert!(!r("other@x"));
        // Without a recipient criterion the details alone decide nothing.
        assert!(search(SearchQuery {
            subject: Some("report".into()),
            ..query()
        })
        .on_details(&m, &d));
    }

    #[test]
    fn on_details_matches_a_keyword_in_headers_recipients_or_the_stripped_body() {
        let d = details(
            &[addr("To", "to@x.org")],
            &[],
            &[addr("Bcc", "bcc@x.org")],
            "<style>.hidden{}</style><p>Meet at the <b>Harbour</b> &amp; Pier</p>",
        );
        let m = mail(None);
        let k = |w: &str| {
            search(SearchQuery {
                keyword: Some(w.into()),
                ..query()
            })
            .on_details(&m, &d)
        };
        assert!(k("quarterly"));
        assert!(k("ann@tuta"));
        assert!(k("bcc@x"));
        assert!(k("HARBOUR"));
        assert!(k("harbour & pier"));
        assert!(!k("<b>"));
        assert!(!k("hidden"));
        assert!(!k("zebra"));
    }

    #[test]
    fn on_details_needs_the_recipient_and_the_keyword_together() {
        let d = details(&[addr("To", "to@x.org")], &[], &[], "<p>harbour</p>");
        let m = mail(None);
        let q = |recipient: &str, keyword: &str| {
            search(SearchQuery {
                recipient: Some(recipient.into()),
                keyword: Some(keyword.into()),
                ..query()
            })
            .on_details(&m, &d)
        };
        assert!(q("to@x", "harbour"));
        assert!(!q("to@x", "zebra"));
        assert!(!q("nobody", "harbour"));
    }

    #[test]
    fn on_details_reads_the_compressed_body_before_the_plain_one() {
        let mut d = details(&[], &[], &[], "<p>plain</p>");
        d.body.compressedText = Some("<p>packed</p>".into());
        let m = mail(None);
        let k = |w: &str| {
            search(SearchQuery {
                keyword: Some(w.into()),
                ..query()
            })
            .on_details(&m, &d)
        };
        assert!(k("packed"));
        assert!(!k("plain"));
    }

    #[test]
    fn text_is_folded_and_addresses_are_name_then_address() {
        assert_eq!(fold("ÄbC"), "äbc");
        assert_eq!(fold(""), "");
        assert_eq!(
            address_text(&addr("Ann B", "Ann@Tuta.com")),
            "ann b ann@tuta.com"
        );
        assert_eq!(address_text(&addr("", "a@x.io")), " a@x.io");
    }

    #[test]
    fn a_text_criterion_may_be_as_long_as_the_limit() {
        let at = |len: usize| {
            Search::new(
                SearchQuery {
                    keyword: Some("é".repeat(len)),
                    ..query()
                },
                1,
            )
        };
        assert!(at(MAX_SEARCH_TEXT_CHARS).is_ok());
        assert_eq!(
            at(MAX_SEARCH_TEXT_CHARS + 1).err(),
            Some(Error::InvalidRequest)
        );
    }

    #[test]
    fn any_one_criterion_is_enough() {
        let each = [
            SearchQuery {
                subject: Some("s".into()),
                ..query()
            },
            SearchQuery {
                sender: Some("s".into()),
                ..query()
            },
            SearchQuery {
                recipient: Some("r".into()),
                ..query()
            },
            SearchQuery {
                after_ms: Some(1),
                ..query()
            },
            SearchQuery {
                before_ms: Some(1),
                ..query()
            },
            SearchQuery {
                keyword: Some("k".into()),
                ..query()
            },
        ];
        for q in each {
            assert!(Search::new(q.clone(), 1).is_ok(), "{q:?}");
        }
        let both = SearchQuery {
            after_ms: Some(1),
            before_ms: Some(2),
            ..query()
        };
        assert!(Search::new(both, 1).is_ok());
    }

    #[test]
    fn a_cursor_names_its_folder_and_serialises_as_its_text() {
        let cursor = SearchCursor::parse("fl/fe/AbC-_9").unwrap();
        assert_eq!(cursor.folder(), &Id::parse("fl/fe").unwrap());
        assert_eq!(
            serde_json::to_value(&cursor).unwrap(),
            serde_json::json!("fl/fe/AbC-_9")
        );
        let longest = format!("fl/fe/{}", "a".repeat(64));
        assert_eq!(SearchCursor::parse(&longest).unwrap().to_string(), longest);
        let too_long = format!("fl/fe/{}", "a".repeat(65));
        assert_eq!(
            SearchCursor::parse(&too_long).err(),
            Some(Error::InvalidRequest)
        );
    }

    #[test]
    fn the_walk_never_starts_above_the_newest_entry_id() {
        let newest = u64::from(u32::MAX) << 10;
        let search = |before_ms| {
            Search::new(
                SearchQuery {
                    before_ms: Some(before_ms),
                    ..query()
                },
                10,
            )
            .unwrap()
        };
        for before in [u64::MAX, newest + 5000] {
            let (date, _) = mail_set_entry_id::deconstruct(&search(before).first_entry()).unwrap();
            assert_eq!(date.as_millis(), newest);
        }
    }

    #[test]
    fn the_end_of_the_walk_is_exact_to_the_entry_bucket() {
        let entry =
            |ms| mail_set_entry_id::construct(DateTime::from_millis(ms), &GeneratedId::max_id());
        let bucket = 1_700_000_000_000; // a multiple of 1024
        let search = |after_ms| {
            Search::new(
                SearchQuery {
                    after_ms: Some(after_ms),
                    ..query()
                },
                10,
            )
            .unwrap()
        };
        // The bucket's last millisecond is not older than `after`.
        assert!(!search(bucket + 1023).is_past_end(&entry(bucket)));
        assert!(search(bucket + 1024).is_past_end(&entry(bucket)));
        // With no lower bound the walk has no end.
        let unbounded = Search::new(
            SearchQuery {
                before_ms: Some(5),
                ..query()
            },
            10,
        )
        .unwrap();
        assert!(!unbounded.is_past_end(&entry(0)));
    }

    #[test]
    fn the_closing_tag_is_found_by_byte_offset() {
        assert_eq!(find_ignore_ascii_case("ab</STYLE>", "</style"), Some(2));
        assert_eq!(find_ignore_ascii_case("</style", "</style"), Some(0));
        assert_eq!(find_ignore_ascii_case("<a></Style>", "</style"), Some(3));
        assert_eq!(find_ignore_ascii_case("<<</style>", "</style"), Some(2));
        assert_eq!(find_ignore_ascii_case("ab</sty", "</style"), None);
        assert_eq!(find_ignore_ascii_case("<a><b>", "</style"), None);
        assert_eq!(find_ignore_ascii_case("no tags", "</style"), None);
        assert_eq!(find_ignore_ascii_case("", "</style"), None);
    }

    #[test]
    fn html_text_decodes_entities_and_only_skips_whole_tag_names() {
        assert_eq!(
            html_text("&lt;a&gt; &quot;q&quot; &#39;s&#39; &amp;amp; x&nbsp;y"),
            "<a> \"q\" 's' &amp; x y"
        );
        assert_eq!(html_text("a<styled>b</styled>c"), "a b c");
        assert_eq!(html_text("a<style >b</style>c"), "a c");
        assert_eq!(html_text("a<script\n>b</script>c"), "a c");
        assert_eq!(html_text("  a \n\t b  "), "a b");
        assert_eq!(html_text(""), "");
    }

    #[test]
    fn html_text_puts_no_space_at_an_inline_tag() {
        assert_eq!(html_text("wor<b>ld</b>"), "world");
        assert_eq!(html_text("<b>Hello</b>, world"), "Hello, world");
        assert_eq!(html_text("<p>a</p><p>b</p>"), "a b");
        for name in [
            "a", "abbr", "b", "code", "em", "font", "i", "mark", "s", "small", "span", "strong",
            "sub", "sup", "u",
        ] {
            let upper = name.to_ascii_uppercase();
            let html = format!("x<{name} c=\"d\">y</{upper}>z<{upper}\n>w</{name} >v<{name}/>u");
            assert_eq!(html_text(&html), "xyzwvu", "{name}");
        }
        for name in ["br", "div", "td", "bdi", "blink", "strongest", "b-x", "ém"] {
            let html = format!("x<{name}>y</{name}>z");
            assert_eq!(html_text(&html), "x y z", "{name}");
        }
        assert_eq!(html_text("x<//b>y</ b>z"), "x y z");
    }
}

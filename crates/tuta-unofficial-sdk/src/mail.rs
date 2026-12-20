//! Listing and reading mail: the folder tree, labels, a folder's page of
//! headers, one decrypted message, and the read flag.

use crate::{
    diag,
    error::api_code,
    ids::{id, Id},
    mail_set_kind::{
        ARCHIVE_FOLDER_TYPE, DRAFT_FOLDER_TYPE, IMPORTED_FOLDER_TYPE, INBOX_FOLDER_TYPE,
        SENT_FOLDER_TYPE, SPAM_FOLDER_TYPE, TRASH_FOLDER_TYPE,
    },
    mailbox_ops, thread, Error, Result, Session, MAIL_BATCH_LIMIT,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Serialize, Serializer};
use std::collections::HashSet;
use tutabridge_tuta::mail::MailExtensions;
use tutasdk::{
    entities::generated::tutanota::{
        Mail, MailAddress, MailDetails, MailSet, MailSetEntry, TutanotaFile,
    },
    ApiCallError, ListLoadDirection,
};

/// The most mails `sync` lists per page.
pub const MAX_PAGE_LIMIT: usize = 1000;
/// The furthest `sync` pages into a folder.
pub const MAX_PAGE_OFFSET: usize = 1_000_000;

/// What a system folder is for; custom folders are `Other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FolderRole {
    Inbox,
    Sent,
    Trash,
    Archive,
    /// Spam.
    Junk,
    Drafts,
    Other,
}

impl FolderRole {
    /// The role of a Tuta folder type, with the label a system folder shows
    /// when the server gives it no name.
    pub(crate) fn of(kind: i64) -> (FolderRole, &'static str) {
        match kind {
            INBOX_FOLDER_TYPE => (FolderRole::Inbox, "Inbox"),
            SENT_FOLDER_TYPE => (FolderRole::Sent, "Sent"),
            TRASH_FOLDER_TYPE => (FolderRole::Trash, "Trash"),
            ARCHIVE_FOLDER_TYPE => (FolderRole::Archive, "Archive"),
            SPAM_FOLDER_TYPE => (FolderRole::Junk, "Spam"),
            DRAFT_FOLDER_TYPE => (FolderRole::Drafts, "Drafts"),
            _ => (FolderRole::Other, "Folder"),
        }
    }
}

/// TS `MailState.DRAFT`.
const MAIL_STATE_DRAFT: i64 = 0;

/// One folder of the tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Folder {
    pub id: Id,
    pub role: FolderRole,
    /// Its name, or the role's English name for an unnamed system folder.
    pub label: String,
    /// The parent folder; None at the top level (`""` on the wire).
    #[serde(serialize_with = "id_or_empty")]
    pub parent: Option<Id>,
}

fn id_or_empty<S: Serializer>(
    value: &Option<Id>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match value {
        Some(id) => serializer.collect_str(id),
        None => serializer.serialize_str(""),
    }
}

/// A label: a mail set beside the folders, colour `#rrggbb` (or empty).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Label {
    pub id: Id,
    pub name: String,
    pub color: String,
}

/// A name and an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Address {
    pub name: String,
    pub address: String,
}

impl Address {
    fn of(address: &MailAddress) -> Self {
        Address {
            name: address.name.clone(),
            address: address.address.clone(),
        }
    }

    fn list(addresses: &[MailAddress]) -> Vec<Self> {
        addresses.iter().map(Self::of).collect()
    }
}

/// A mail's header as listed and as read.
///
/// `conversation` is the conversation entry's list id: Tuta files every mail
/// of one conversation in one such list. `message_id` is the mail's own
/// Message-ID as its conversation entry keeps it, bare (None for a draft, or
/// when it could not be read): mail between Tuta accounts has no header block
/// that would carry one. `reply_type` is Tuta's own replied/forwarded mark
/// (0 none, 1 replied, 2 forwarded, 3 both).
///
/// Three fields say how far `sender` can be believed. Show them: a mail
/// that failed its checks otherwise reads like any other.
///
/// - `auth_status` is the server's check of mail from outside Tuta (SPF,
///   DKIM, DMARC), Tuta's `MailAuthenticationStatus`: 0 authenticated, 1
///   hard fail, 2 soft fail, 3 invalid From, 4 missing From. Anything but 0
///   is a sender the server could not confirm. A listing has it only for
///   mail that keeps it on the mail itself (None otherwise);
///   [`Session::message`] always has it.
/// - `encryption_auth_status` is the SDK's check of who encrypted an
///   end-to-end mail, Tuta's `EncryptionAuthStatus`: 0 RSA (no
///   authentication), 1 TutaCrypt with the sender's key confirmed, 2
///   TutaCrypt with a key that is not the sender's, 3 password-protected (no
///   authentication), 4 the account's own sent mail, 5 RSA although the
///   account has TutaCrypt keys. None when Tuta recorded none.
/// - `envelope_sender` is the address that really handed the mail over
///   (SMTP's envelope sender) when it differs from `sender`.
/// - `is_draft` is true for a mail in the draft state that has a draft body.
/// - `is_scheduled` is true when the mail has a send time set (a scheduled
///   send). A saved draft is unscheduled when `is_draft && !is_scheduled`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MailHeader {
    pub id: Id,
    pub subject: String,
    pub date_ms: u64,
    pub sender: Address,
    pub recipient: Option<Address>,
    pub is_unread: bool,
    pub confidential: bool,
    pub conversation: String,
    pub message_id: Option<String>,
    pub has_attachments: bool,
    pub reply_type: i64,
    pub auth_status: Option<i64>,
    pub encryption_auth_status: Option<i64>,
    pub envelope_sender: Option<String>,
    /// The mail is in Tuta's draft state with a draft body: the same test a
    /// draft update applies. A client that saved a draft checks it before
    /// preparing the next one.
    pub is_draft: bool,
    /// The mail has a scheduled send time (`sendAt`).
    pub is_scheduled: bool,
}

impl MailHeader {
    pub(crate) fn of(mail: &Mail, message_id: Option<&str>) -> Result<Self> {
        if !mail._errors.is_empty() {
            return Err(Error::DecryptionFailed);
        }
        let mail_id = mail._id.clone().ok_or(Error::IncompleteResponse)?;
        Ok(MailHeader {
            id: Id::from_tuple(mail_id),
            subject: mail.subject.clone(),
            date_ms: mail.receivedDate.as_millis(),
            sender: Address::of(&mail.sender),
            recipient: mail.firstRecipient.as_ref().map(Address::of),
            is_unread: mail.unread,
            confidential: mail.confidential,
            conversation: mail.conversationEntry.list_id.to_string(),
            message_id: message_id.map(str::to_string),
            has_attachments: !mail.attachments.is_empty(),
            reply_type: mail.replyType,
            auth_status: mail.authStatus,
            encryption_auth_status: mail.encryptionAuthStatus,
            envelope_sender: mail.differentEnvelopeSender.clone(),
            is_draft: mail.state == MAIL_STATE_DRAFT && mail.mailDetailsDraft.is_some(),
            is_scheduled: mail.sendAt.is_some(),
        })
    }

    /// The header of a mail read with its details, which keep the server's
    /// sender check for every mail that does not carry its own.
    fn read(mail: &Mail, message_id: Option<&str>, details_auth_status: i64) -> Result<Self> {
        let mut header = Self::of(mail, message_id)?;
        header.auth_status = header.auth_status.or(Some(details_auth_status));
        Ok(header)
    }
}

/// A listed mail: its header and the labels it carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ListedMail {
    #[serde(flatten)]
    pub header: MailHeader,
    pub labels: Vec<Id>,
}

/// Which slice of a folder `sync` lists, newest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    limit: usize,
    offset: usize,
}

impl Page {
    /// At most [`MAX_PAGE_LIMIT`] mails from `offset` (at most
    /// [`MAX_PAGE_OFFSET`]); a zero limit is [`Error::InvalidPage`].
    pub fn new(limit: usize, offset: usize) -> Result<Self> {
        if limit == 0 || limit > MAX_PAGE_LIMIT || offset > MAX_PAGE_OFFSET {
            return Err(Error::InvalidPage);
        }
        Ok(Page { limit, offset })
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// One `sync` page: the folder tree, the labels, the selected folder's page
/// of mail, and on the first page (offset zero) every mail id it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SyncPage {
    pub folders: Vec<Folder>,
    pub labels: Vec<Label>,
    pub messages: Vec<ListedMail>,
    /// The folder listed.
    pub folder: Id,
    /// How many mails it holds.
    pub exists: usize,
    /// Every mail id it holds, newest first, on the first page only. It is
    /// authoritative: a caller may prune what it does not list.
    pub all_ids: Option<Vec<Id>>,
    pub offset: usize,
}

/// A decrypted message, in parts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Message {
    pub header: MailHeader,
    /// The HTML body.
    pub html: String,
    /// The original header block, empty for mail between Tuta accounts.
    pub headers: String,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    /// The Bcc list as stored, normally set only on drafts and on mail this
    /// account sent, and empty for received mail.
    pub bcc: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub attachments: Vec<Attachment>,
}

impl Message {
    /// Assemble a decrypted [`Message`] from its header, details, and loaded
    /// attachments.
    fn from_details(
        header: MailHeader,
        details: MailDetails,
        attachments: Vec<(TutanotaFile, Vec<u8>)>,
    ) -> Result<Self> {
        Ok(Message {
            header,
            html: details
                .body
                .compressedText
                .or(details.body.text)
                .ok_or(Error::IncompleteResponse)?,
            headers: details
                .headers
                .and_then(|h| h.compressedHeaders.or(h.headers))
                .unwrap_or_default(),
            to: Address::list(&details.recipients.toRecipients),
            cc: Address::list(&details.recipients.ccRecipients),
            bcc: Address::list(&details.recipients.bccRecipients),
            reply_to: details
                .replyTos
                .iter()
                .map(|a| Address {
                    name: a.name.clone(),
                    address: a.address.clone(),
                })
                .collect(),
            attachments: attachments
                .into_iter()
                .map(|(file, data)| Attachment {
                    name: file.name,
                    mime_type: file.mimeType,
                    cid: file.cid,
                    data,
                })
                .collect(),
        })
    }
}

/// A decrypted attachment (standard base64 `data` on the wire).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Attachment {
    pub name: String,
    pub mime_type: Option<String>,
    pub cid: Option<String>,
    #[serde(serialize_with = "base64")]
    pub data: Vec<u8>,
}

impl std::fmt::Debug for Attachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attachment")
            .field("name", &self.name)
            .field("mime_type", &self.mime_type)
            .field("cid", &self.cid)
            .field("bytes", &self.data.len())
            .finish()
    }
}

fn base64<S: Serializer>(data: &[u8], serializer: S) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&STANDARD.encode(data))
}

/// What became of one id of a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Applied (`null` on the wire).
    Applied,
    /// The batch holding it failed with this error.
    Failed(Error),
    /// A batch before it failed, so it was never tried (`not_attempted`).
    NotAttempted,
}

impl Serialize for Outcome {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Outcome::Applied => serializer.serialize_none(),
            Outcome::Failed(error) => serializer.serialize_str(error.code()),
            Outcome::NotAttempted => serializer.serialize_str("not_attempted"),
        }
    }
}

/// One id's outcome, in request order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IdOutcome {
    pub id: Id,
    pub code: Outcome,
}

/// Per-id outcomes for a mutation batch, in input order: every id up to the
/// first failure applied, the failed id carries its code, and the rest were
/// never attempted. A chunk is one service call, so a failed chunk reports
/// its head and the tail stays unknown -- all three mutations are idempotent,
/// and the next sync reconciles whatever the server did apply.
fn prefix_outcomes(ids: &[Id], applied: usize, code: Option<Error>) -> Vec<IdOutcome> {
    ids.iter()
        .enumerate()
        .map(|(index, id)| IdOutcome {
            id: id.clone(),
            code: if index < applied {
                Outcome::Applied
            } else if index == applied {
                code.map_or(Outcome::Applied, Outcome::Failed)
            } else {
                Outcome::NotAttempted
            },
        })
        .collect()
}

fn folder_row(folder: &MailSet, folder_id: Id) -> Folder {
    let (role, fallback) = FolderRole::of(folder.folderType);
    Folder {
        id: folder_id,
        role,
        label: if folder.name.is_empty() {
            fallback.to_string()
        } else {
            folder.name.clone()
        },
        parent: folder.parentFolder.clone().map(Id::from_tuple),
    }
}

/// Outcomes for a `mark_read` batch whose chunk failed: the failed id keeps
/// the shared code of the SDK error (session, rate limit, transport, ...).
fn mark_read_failure(ids: &[Id], applied: usize, error: ApiCallError) -> Vec<IdOutcome> {
    diag::failed("mark_read: set unread status", &error);
    let code = api_code(error, Error::RequestFailed, Error::RequestFailed);
    prefix_outcomes(ids, applied, Some(code))
}

impl Session {
    /// The folder tree, labels and the IMPORTED set left out.
    pub async fn folders(&self) -> Result<Vec<Folder>> {
        let mailbox = mailbox_ops::load_mailbox(&self.sdk).await?;
        let mut rows = Vec::new();
        for folder in &mailbox.sets {
            if mailbox_ops::is_label(folder) || folder.folderType == IMPORTED_FOLDER_TYPE {
                continue;
            }
            let folder_id = folder._id.clone().ok_or(Error::IncompleteResponse)?;
            rows.push(folder_row(folder, Id::from_tuple(folder_id)));
        }
        Ok(rows)
    }

    /// The labels.
    pub async fn labels(&self) -> Result<Vec<Label>> {
        let mailbox = mailbox_ops::load_mailbox(&self.sdk).await?;
        Ok(mailbox
            .sets
            .iter()
            .filter(|set| mailbox_ops::is_label(set))
            .filter_map(mailbox_ops::label_row)
            .collect())
    }

    /// List a folder (or a label's mail): the Inbox when `folder` is None.
    pub async fn sync(&self, selected: Option<&Id>, page: Page) -> Result<SyncPage> {
        let facade = self.sdk.mail_facade();
        let client = facade.get_crypto_entity_client();
        let mailbox = facade.load_user_mailbox().await.map_err(mailbox_ops::fail(
            "sync: load mailbox",
            Error::RequestFailed,
            Error::RequestFailed,
        ))?;
        let folders: Vec<MailSet> = client
            .load_all(&mailbox.mailSets.mailSets, ListLoadDirection::ASC)
            .await
            .map_err(mailbox_ops::fail(
                "sync: load folders",
                Error::RequestFailed,
                Error::FolderNotFound,
            ))?;
        let label_ids: HashSet<String> = folders
            .iter()
            .filter(|set| mailbox_ops::is_label(set))
            .filter_map(|set| set._id.as_ref().map(id))
            .collect();
        let mut folder_rows = Vec::new();
        let mut label_rows = Vec::new();
        let mut target: Option<MailSet> = None;
        for folder in folders {
            if !folder._errors.is_empty() {
                return Err(Error::DecryptionFailed);
            }
            let folder_id = Id::from_tuple(folder._id.clone().ok_or(Error::IncompleteResponse)?);
            // Labels are mail sets too, listed apart from the folder tree; a
            // label can still be selected to list its mail.
            if mailbox_ops::is_label(&folder) {
                label_rows.extend(mailbox_ops::label_row(&folder));
            } else if folder.folderType == IMPORTED_FOLDER_TYPE {
                // The set an import files its mail in besides the target
                // folder: the official client keeps it out of the folder tree
                // (`FolderSystem.importedMailSet`), and its mail is listed in
                // the folders it was imported into.
                continue;
            } else {
                folder_rows.push(folder_row(&folder, folder_id.clone()));
            }
            if selected == Some(&folder_id)
                || (selected.is_none() && folder.folderType == INBOX_FOLDER_TYPE)
            {
                target = Some(folder);
            }
        }
        let target = target.ok_or(Error::FolderNotFound)?;
        // Full entry enumeration is authoritative only on success; callers
        // must not prune on errors.
        let entries: Vec<MailSetEntry> = client
            .load_all(&target.entries, ListLoadDirection::DESC)
            .await
            .map_err(mailbox_ops::fail(
                "sync: load entries",
                Error::RequestFailed,
                Error::FolderNotFound,
            ))?;
        let mut mails = Vec::new();
        for entry in entries.iter().skip(page.offset).take(page.limit) {
            let mail: Mail = client.load(&entry.mail).await.map_err(mailbox_ops::fail(
                "sync: load mail",
                Error::RequestFailed,
                Error::RequestFailed,
            ))?;
            mails.push(mail);
        }
        let message_ids = thread::message_ids(&self.sdk, &mails).await;
        let mut messages = Vec::with_capacity(mails.len());
        for mail in &mails {
            messages.push(ListedMail {
                header: MailHeader::of(mail, thread::message_id_of(&message_ids, mail))?,
                labels: mailbox_ops::mail_labels(&mail.sets, &label_ids),
            });
        }
        let folder = Id::from_tuple(target._id.clone().ok_or(Error::IncompleteResponse)?);
        let exists = entries.len();
        let all_ids = (page.offset == 0).then(|| {
            entries
                .iter()
                .map(|entry| Id::from_tuple(entry.mail.clone()))
                .collect()
        });
        Ok(SyncPage {
            folders: folder_rows,
            labels: label_rows,
            messages,
            folder,
            exists,
            all_ids,
            offset: page.offset,
        })
    }

    /// One mail, decrypted: body, original headers, recipients, attachments.
    /// [`Message::to_mime`] puts it back together as an RFC 5322 message.
    pub async fn message(&self, mail_id: &Id) -> Result<Message> {
        let mail: Mail = self
            .sdk
            .mail_facade()
            .get_crypto_entity_client()
            .load(mail_id.tuple())
            .await
            .map_err(mailbox_ops::fail(
                "message: load mail",
                Error::RequestFailed,
                Error::RequestFailed,
            ))?;
        let message_ids = thread::message_ids(&self.sdk, std::slice::from_ref(&mail)).await;
        let message_id = thread::message_id_of(&message_ids, &mail);
        let extensions = MailExtensions::new(self.sdk.clone());
        let details = if mail.mailDetailsDraft.is_some() {
            extensions.load_mail_details_draft(&mail).await
        } else if mail.mailDetails.is_some() {
            extensions.load_mail_details_blob(&mail).await
        } else {
            return Err(Error::UnsupportedLegacyBody);
        }
        .map_err(|_| Error::DecryptionFailed)?;
        if !details.body._errors.is_empty() {
            return Err(Error::DecryptionFailed);
        }
        let attachments = extensions
            .load_attachments(&mail)
            .await
            .map_err(|_| Error::AttachmentFailed)?;
        if attachments.iter().any(|(file, _)| !file._errors.is_empty()) {
            return Err(Error::AttachmentFailed);
        }
        let header = MailHeader::read(&mail, message_id, details.authStatus)?;
        Message::from_details(header, details, attachments)
    }

    /// Mark up to [`MAIL_BATCH_LIMIT`] mails read or unread.
    pub async fn mark_read(&self, ids: &[Id], is_read: bool) -> Result<Vec<IdOutcome>> {
        if ids.len() > MAIL_BATCH_LIMIT {
            return Err(Error::InvalidBatch);
        }
        let unread = !is_read;
        let tuples: Vec<_> = ids.iter().map(|id| id.tuple().clone()).collect();
        let mut applied = 0;
        for chunk in tuples.chunks(MAIL_BATCH_LIMIT) {
            if let Err(error) = self
                .sdk
                .mail_facade()
                .set_unread_status_for_mails(chunk.to_vec(), unread)
                .await
            {
                return Ok(mark_read_failure(ids, applied, error));
            }
            applied += chunk.len();
        }
        Ok(prefix_outcomes(ids, applied, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use tutasdk::{date::DateTime, rest_error::HttpError, GeneratedId, IdTupleGenerated};

    fn server(source: HttpError) -> ApiCallError {
        ApiCallError::ServerResponseError { source }
    }

    #[test]
    fn mark_read_failure_keeps_the_shared_code() {
        let ids = ids(&["a/a", "b/b", "c/c"]);
        let code = |source, applied| {
            let rows = mark_read_failure(&ids, applied, server(source));
            serde_json::to_value(&rows[applied]).unwrap()["code"].clone()
        };
        let cases = [
            (HttpError::NotAuthenticatedError, "session_revoked"),
            (HttpError::SessionExpiredError, "session_revoked"),
            (HttpError::InvalidSoftwareVersionError, "client_outdated"),
            (
                HttpError::TooManyRequestsError {
                    suspension_time_sec: None,
                },
                "rate_limited",
            ),
            (HttpError::RequestTimeoutError, "timeout"),
            (HttpError::InternalServerError, "transport_failed"),
        ];
        for (source, expected) in cases {
            assert_eq!(code(source, 1), json!(expected));
        }
        let rows = mark_read_failure(&ids, 1, server(HttpError::NotAuthenticatedError));
        assert!(serde_json::to_value(&rows[0]).unwrap()["code"].is_null());
        assert_eq!(
            serde_json::to_value(&rows[2]).unwrap()["code"],
            json!("not_attempted")
        );
    }

    fn ids(values: &[&str]) -> Vec<Id> {
        values.iter().map(|v| Id::parse(v).unwrap()).collect()
    }

    #[test]
    fn unknown_folder_types_stay_browsable() {
        assert_eq!(FolderRole::of(1), (FolderRole::Inbox, "Inbox"));
        assert_eq!(FolderRole::of(5), (FolderRole::Junk, "Spam"));
        assert_eq!(FolderRole::of(99), (FolderRole::Other, "Folder"));
        assert_eq!(
            serde_json::to_value(FolderRole::Junk).unwrap(),
            json!("junk")
        );
    }

    #[test]
    fn batch_outcomes_report_the_successful_prefix() {
        let ids = ids(&["a/a", "b/b", "c/c"]);
        let codes = |rows: Vec<IdOutcome>| -> Vec<Value> {
            rows.iter()
                .map(|row| serde_json::to_value(row).unwrap()["code"].clone())
                .collect()
        };
        assert_eq!(
            codes(prefix_outcomes(&ids, 3, None)),
            vec![Value::Null, Value::Null, Value::Null]
        );
        let partial = codes(prefix_outcomes(&ids, 1, Some(Error::RequestFailed)));
        assert!(partial[0].is_null());
        assert_eq!(partial[1], json!("request_failed"));
        assert_eq!(partial[2], json!("not_attempted"));
        assert!(prefix_outcomes(&[], 0, None).is_empty());
        assert_eq!(
            serde_json::to_value(&prefix_outcomes(&ids[..1], 1, None)[0]).unwrap(),
            json!({"id": "a/a", "code": null})
        );
    }

    #[test]
    fn pages_are_bounded() {
        assert_eq!(Page::new(0, 0), Err(Error::InvalidPage));
        assert_eq!(Page::new(MAX_PAGE_LIMIT + 1, 0), Err(Error::InvalidPage));
        assert_eq!(Page::new(1, MAX_PAGE_OFFSET + 1), Err(Error::InvalidPage));
        let page = Page::new(MAX_PAGE_LIMIT, MAX_PAGE_OFFSET).unwrap();
        assert_eq!(
            (page.limit(), page.offset()),
            (MAX_PAGE_LIMIT, MAX_PAGE_OFFSET)
        );
    }

    fn header() -> MailHeader {
        MailHeader {
            id: Id::parse("l/m").unwrap(),
            subject: "s".into(),
            date_ms: 7,
            sender: Address {
                name: "A".into(),
                address: "a@tuta.com".into(),
            },
            recipient: None,
            is_unread: true,
            confidential: false,
            conversation: "c".into(),
            message_id: None,
            has_attachments: false,
            reply_type: 0,
            auth_status: Some(1),
            encryption_auth_status: Some(2),
            envelope_sender: Some("bounce@mailer.example".into()),
            is_draft: false,
            is_scheduled: false,
        }
    }

    /// A mail as the server hands it over, nothing set beyond what every
    /// mail has.
    fn mail() -> Mail {
        Mail {
            _id: Some(IdTupleGenerated::new(
                GeneratedId("l".into()),
                GeneratedId("m".into()),
            )),
            _permissions: GeneratedId("p".into()),
            _format: 0,
            _ownerEncSessionKey: None,
            subject: "s".into(),
            receivedDate: DateTime::from_millis(7),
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
            sender: MailAddress {
                _id: None,
                name: "A".into(),
                address: "a@tuta.com".into(),
                contact: None,
                _errors: Default::default(),
            },
            attachments: Vec::new(),
            conversationEntry: IdTupleGenerated::new(
                GeneratedId("c".into()),
                GeneratedId("e".into()),
            ),
            firstRecipient: None,
            mailDetails: None,
            mailDetailsDraft: None,
            bucketKey: None,
            sets: Vec::new(),
            clientSpamClassifierResult: None,
            _errors: Default::default(),
        }
    }

    #[test]
    fn a_header_is_a_draft_only_in_the_draft_state_with_a_draft_body() {
        assert!(!MailHeader::of(&mail(), None).unwrap().is_draft);
        let mut no_body = mail();
        no_body.state = MAIL_STATE_DRAFT;
        assert!(!MailHeader::of(&no_body, None).unwrap().is_draft);

        let body = || IdTupleGenerated::new(GeneratedId("dl".into()), GeneratedId("de".into()));
        let mut draft = mail();
        draft.state = MAIL_STATE_DRAFT;
        draft.mailDetailsDraft = Some(body());
        assert!(MailHeader::of(&draft, None).unwrap().is_draft);

        let mut sent = mail();
        sent.state = 2;
        sent.mailDetailsDraft = Some(body());
        assert!(!MailHeader::of(&sent, None).unwrap().is_draft);
    }

    #[test]
    fn a_header_is_scheduled_only_with_a_send_time() {
        assert!(!MailHeader::of(&mail(), None).unwrap().is_scheduled);
        let mut scheduled = mail();
        scheduled.sendAt = Some(DateTime::from_millis(1));
        assert!(MailHeader::of(&scheduled, None).unwrap().is_scheduled);
    }

    #[test]
    fn a_header_carries_what_tuta_found_out_about_the_sender() {
        let plain = MailHeader::of(&mail(), None).unwrap();
        assert_eq!(
            (
                plain.auth_status,
                plain.encryption_auth_status,
                plain.envelope_sender
            ),
            (None, None, None)
        );
        // A hard fail from outside, a TutaCrypt key that is not the
        // sender's, and another envelope sender: each reaches the caller.
        let mut suspect = mail();
        suspect.authStatus = Some(1);
        suspect.encryptionAuthStatus = Some(2);
        suspect.differentEnvelopeSender = Some("bounce@mailer.example".into());
        let header = MailHeader::of(&suspect, None).unwrap();
        assert_eq!(header.auth_status, Some(1));
        assert_eq!(header.encryption_auth_status, Some(2));
        assert_eq!(
            header.envelope_sender.as_deref(),
            Some("bounce@mailer.example")
        );
    }

    #[test]
    fn a_read_mail_takes_the_sender_check_from_its_details() {
        // Mail keeps the check in its details; a mail that still carries
        // its own keeps that one.
        let read = MailHeader::read(&mail(), None, 1).unwrap();
        assert_eq!(read.auth_status, Some(1));
        let mut own = mail();
        own.authStatus = Some(2);
        assert_eq!(
            MailHeader::read(&own, None, 0).unwrap().auth_status,
            Some(2)
        );
    }

    #[test]
    fn headers_serialize_as_the_protocol_names_them() {
        let listed = ListedMail {
            header: header(),
            labels: ids(&["x/y"]),
        };
        assert_eq!(
            serde_json::to_value(&listed).unwrap(),
            json!({"id": "l/m", "subject": "s", "date_ms": 7,
                "sender": {"name": "A", "address": "a@tuta.com"}, "recipient": null,
                "is_unread": true, "is_draft": false, "is_scheduled": false, "confidential": false, "conversation": "c",
                "message_id": null, "has_attachments": false, "reply_type": 0,
                "auth_status": 1, "encryption_auth_status": 2,
                "envelope_sender": "bounce@mailer.example", "labels": ["x/y"]})
        );
        let folder = Folder {
            id: Id::parse("f/1").unwrap(),
            role: FolderRole::Other,
            label: "Folder".into(),
            parent: None,
        };
        assert_eq!(
            serde_json::to_value(&folder).unwrap(),
            json!({"id": "f/1", "role": "other", "label": "Folder", "parent": ""})
        );
        let attachment = Attachment {
            name: "a.txt".into(),
            mime_type: None,
            cid: Some("c1".into()),
            data: b"hi".to_vec(),
        };
        assert_eq!(
            serde_json::to_value(&attachment).unwrap(),
            json!({"name": "a.txt", "mime_type": null, "cid": "c1", "data": "aGk="})
        );
        assert!(!format!("{attachment:?}").contains("hi\""));
    }

    #[test]
    fn message_reads_bcc_from_details_and_serializes_it() {
        use tutasdk::entities::generated::tutanota::{
            Body, EncryptedMailAddress, MailDetails, Recipients,
        };
        let address = |name: &str, addr: &str| MailAddress {
            _id: None,
            name: name.into(),
            address: addr.into(),
            contact: None,
            _errors: Default::default(),
        };
        let details = MailDetails {
            _id: None,
            sentDate: DateTime::from_millis(7),
            authStatus: 0,
            replyTos: vec![EncryptedMailAddress {
                _id: None,
                name: "Reply".into(),
                address: "reply@example.org".into(),
                _errors: Default::default(),
            }],
            recipients: Recipients {
                _id: None,
                toRecipients: vec![address("To", "to@example.org")],
                ccRecipients: vec![address("Cc", "cc@example.org")],
                bccRecipients: vec![address("Bcc", "bcc@example.org")],
            },
            headers: None,
            body: Body {
                _id: None,
                text: Some("<p>hi</p>".into()),
                compressedText: None,
                _errors: Default::default(),
            },
        };
        let message = Message::from_details(header(), details, Vec::new()).unwrap();
        assert_eq!(
            message.bcc,
            vec![Address {
                name: "Bcc".into(),
                address: "bcc@example.org".into(),
            }]
        );
        let wire = serde_json::to_value(&message).unwrap();
        assert_eq!(
            wire["bcc"],
            json!([{"name": "Bcc", "address": "bcc@example.org"}])
        );
    }
}

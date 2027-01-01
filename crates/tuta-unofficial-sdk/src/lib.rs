//! An unofficial, community-maintained Tuta (Tutanota) SDK for Rust.
//!
//! Not affiliated with or endorsed by Tuta GmbH. Tuta's API is undocumented
//! and third-party clients are unsupported; using this crate may conflict
//! with Tuta's terms of service, so check them before you do.
//!
//! All cryptography is the Tuta SDK's own (the `tuta-sdk` crate from
//! tutanota, pinned and prepared by tutabridge, plus a few small patches in
//! `sdk-patches/` that expose what the official client does). This crate
//! composes the official client's requests on top of it.
//!
//! # Overview
//!
//! ```no_run
//! use secrecy::SecretString;
//! use tuta_unofficial_sdk::{Client, Page};
//!
//! # async fn demo() -> tuta_unofficial_sdk::Result<()> {
//! let client = Client::new()?;
//! let password = SecretString::from("correct horse".to_string());
//! let session = client.login("ada@tuta.com", &password, None).await?;
//! for folder in session.folders().await? {
//!     println!("{} {:?} {}", folder.id, folder.role, folder.label);
//! }
//! let page = session.sync(None, Page::new(20, 0)?).await?;
//! if let Some(first) = page.messages.first() {
//!     let message = session.message(&first.header.id).await?;
//!     let mime: Vec<u8> = message.to_mime();
//!     println!("{} bytes", mime.len());
//! }
//! # Ok(())
//! # }
//! ```
//!
//! - Sessions: [`Client::login`], [`Client::sign_in`] and
//!   [`Client::complete_sign_in`] (a second factor),
//!   [`Client::cancel_sign_in`], [`Session::resume`], [`Session::saved`],
//!   [`Session::revoke`], [`Client::revoke`].
//! - Reading: [`Session::folders`], [`Session::labels`], [`Session::sync`],
//!   [`Session::message`] and [`Message::to_mime`] (an `.eml`).
//! - Searching: [`Session::search`], a bounded scan (see [`search`]: Tuta
//!   has no server-side search).
//! - Changing mail: [`Session::mark_read`], [`Session::move_mail`],
//!   [`Session::delete`], [`Session::empty_folder`],
//!   [`Session::apply_labels`].
//! - Folders and labels: [`Session::create_folder`],
//!   [`Session::rename_folder`], [`Session::delete_folder`],
//!   [`Session::create_label`], [`Session::update_label`],
//!   [`Session::delete_label`].
//! - Sending: [`Session::send`] and [`Session::send_within`]; drafts:
//!   [`drafts::save`], [`drafts::delete`]; contact passwords:
//!   [`contacts::passwords`], [`contacts::store_passwords`].
//! - The address book as vCards: [`Session::contacts`],
//!   [`Session::contact_changes`], [`Session::save_contact`],
//!   [`Session::delete_contacts`].
//! - Calendars as iCalendar, read-only: [`Session::calendars`],
//!   [`Session::events`], [`Session::event_changes`].
//! - Importing: [`Session::import`] with an [`ImportMessage`].
//! - Push: [`Session::watch`], a [`futures_core::Stream`] of
//!   [`WatchEvent`]s.
//! - Anything else: [`Session::sdk`], the Tuta SDK underneath.
//!
//! Every failure is an [`Error`] with a fixed code ([`Error::code`]); the
//! `tuta-helper` binary in this repository reports the same codes over its
//! JSON protocol.

mod address_book;
mod calendars;
mod changelog;
mod client;
pub mod contacts;
mod contentline;
mod delivery;
mod diag;
pub mod drafts;
mod error;
mod ical;
mod ids;
mod import;
mod mail;
mod mail_set_kind;
mod mailbox_ops;
#[cfg(test)]
mod malformed_replies;
mod mime;
pub mod search;
mod send;
#[cfg(test)]
mod testserver;
mod thread;
mod transport;
mod vcard;
mod watch;

/// The server rejects larger mail-mutation batches with Bad Request; both the
/// SDK and the bridge extensions chunk at this size.
pub const MAIL_BATCH_LIMIT: usize = 50;

pub use address_book::{
    ContactCard, ContactChanges, ContactCursor, ContactList, ContactRow, MAX_VCARD_BYTES,
};
pub use calendars::{
    Calendar, CalendarChanges, CalendarEvents, CalendarId, CalendarKind, EventCursor, EventRange,
    EventRow, MAX_EVENT_RANGE_MS,
};
pub use changelog::{Changes, LogPosition};
pub use client::{
    Client, PendingSession, SavedSession, Session, SignInError, DEFAULT_CLIENT_NAME,
    KEPT_SESSION_LIFETIME, TUTA_URL,
};
pub use delivery::{KeyProtocol, RecipientReport};
pub use error::{Error, Result};
pub use ids::Id;
pub use import::{ImportMessage, MAX_IMPORT_BYTES};
pub use mail::{
    Address, Attachment, Folder, FolderRole, IdOutcome, Label, ListedMail, MailHeader, Message,
    Outcome, Page, SyncPage, MAX_PAGE_LIMIT, MAX_PAGE_OFFSET,
};
pub use mailbox_ops::{
    Color, FolderDeletion, FolderEdit, LabelChanges, LabelEdit, MoveOutcome, Name,
    MAX_LABELS_PER_MAIL, MAX_NAME_CHARS,
};
pub use send::{OutgoingAttachment, Recipient, SendOutcome, SendRequest, MAX_BODY_BYTES};
pub use thread::{Action, Thread};
pub use watch::{Watch, WatchEvent};

/// The Tuta SDK and tutabridge's extensions to it, at the versions this crate
/// is built on, for callers of [`Session::sdk`].
pub use {tutabridge_tuta, tutasdk};

/// Entry points for the fuzz targets in `fuzz/` (built with `--cfg fuzzing`).
#[cfg(fuzzing)]
#[doc(hidden)]
pub use {ical::check_untrusted as fuzz_calendar_event, vcard::check_untrusted as fuzz_vcard};

/// Opt-in diagnostics on stderr: the stage an operation broke in and the
/// SDK's error, redacted (no addresses, ids, tokens, keys or content).
/// Also on when `TUTA_SDK_DEBUG=1` is set.
pub mod diagnostics {
    pub use crate::diag::{enable, enabled, redact};
}

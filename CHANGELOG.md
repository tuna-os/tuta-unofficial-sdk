# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (0.x: the API may still change).

## [Unreleased]

### Added

- The address book as vCards (#135): `contacts_sync` lists the account's
  contacts and then reports what changed from the event log; `contact_save`
  creates one or changes it with a PATCH of only what differs;
  `contact_delete`. In the library `Session::contacts`, `contact_changes`,
  `save_contact` and `delete_contacts`. SDK patch `09-change-contacts.patch`.
- Calendars as iCalendar, read-only (#135): `calendars`, and
  `calendar_events` for a range of time, with series, their changed
  occurrences and the user's reminders, and then for what changed. In the
  library `Session::calendars`, `events` and `event_changes`.
- `watch` with `"groupware": true` also reports `contacts_changed` and
  `calendar_changed` (`Session::watch_all`). Without it nothing changes.
- The Android library has all of these: `contactsSync`, `saveContact`,
  `deleteContacts`, `calendars`, `calendarEvents`, `calendarChanges` and
  `watch(session, groupware = true)`.
- The error codes `invalid_contact`, `contact_not_found`,
  `contact_too_large`, `event_too_large`, `content_invalid`,
  `calendar_not_found`, `calendar_unavailable` and `invalid_range`.
- Fuzz targets `vcard` and `calendar_event`.
- README notes on building `tuta-helper` offline from a vendored tag, with
  the build requirements and the licences of the bundled code; CI proves the
  build (#141).
- `scripts/vendor.sh` also works from a shallow checkout.

### Fixed

- `get_mime` / `Message::to_mime` folds long header lines, so a mail with many
  recipients, a long thread or a long subject no longer passes RFC 5322's
  998-character limit (#150). A display name too long for one line, and a
  subject that cannot be folded without changing it, are sent as RFC 2047
  encoded words.
- An inline tag such as `<b>`, `<span>` or `<a>` no longer puts a space into
  the text of an HTML body: a keyword search matches a word that is partly
  formatted, and an event's `DESCRIPTION` keeps its spacing (#151).
- A contact whose name is only a suffix no longer gets a vCard `FN` such as
  `, Jr.`: its nickname, company or first mail address is used, else the
  suffix alone (#152).
- A calendar event whose local time is past the year 9999 no longer panics
  the calendar read; it is reported as `content_invalid` (#147).
- A malformed reply from the server ends the operation with its error code.
  Many made the SDK panic, which ended the helper without a reply, or raised
  the panic in an app that uses the Android or JVM library.
- A `serve` line with an unknown field is refused as `invalid_request`, like
  any other request; the helper used to start serving (#144).

### Security

- A birthday or other date with a non-ASCII character in its month or day no
  longer panics. A vCard with such a date is refused as `invalid_contact`,
  and a contact that already stores one is listed without it (#146).

### Fixed

- Drafts carry names and body as the official client writes them, now that
  default values are encrypted: an empty name stays empty instead of becoming
  the address, and the body travels only compressed.

## [0.4.0] - 2026-12-22

### Added

- `.cargo/mutants.toml` and a gating CI `mutants` job run `cargo mutants` over
  the pure-logic modules of `tuta-unofficial-sdk` (#109). The job uploads the
  `mutants.out` report as an artifact. Config exclusions cover code that needs
  a live session or only prints to stderr, mutants that loop forever, and code
  compiled only for fuzzing.
- A CI `fuzz` job builds the `fuzz/` targets with nightly and a pinned
  `cargo-fuzz`, then runs each for 20 seconds (#131).
- `Session::watch` passes on the event bus's unread counters as
  `WatchEvent::UnreadCounts { unread }`, keyed by the element id of each
  folder or label; the helper's `watch` prints them as `unread_counts` lines
  (#101).
- `fuzz/`: standalone cargo-fuzz targets for `ImportMessage::parse` and the
  HTML body stripper (`html_text`), outside the workspace.
- `MailHeader` now has `is_draft` (Kotlin `isDraft`), so a client can confirm a
  saved ID still identifies a draft before preparing the next one (#98).
- `MailHeader` now has `is_scheduled` (Kotlin `isScheduled`), so a client can
  confirm a saved draft is unscheduled (#98).
- `Message` now exposes `bcc`, so a client can compare a saved draft's To, Cc and Bcc with what it intended.
- `serve`: a helper run that answers one request per line until stdin
  closes, reusing the session it last resumed for up to 10 minutes. A
  caller that syncs folders and opens mail one request at a time paid a
  2-7 s session resume, and the type model's download, on every one
  (tuna-os/gtk-office-suite#2535). `Client::keep_sessions` and
  `Client::forget_sessions` give a library client the same reuse.

### Changed

- Extended the `@Ignore`d Kotlin live test (`LiveTest`) to also cover
  `getMime`, `search`, and `cancelSignIn` (#7).

### Fixed

- `Session::sync`, `Session::message` and `Session::mark_read` keep the shared
  error codes (`session_revoked`, `client_outdated`, `rate_limited`,
  `timeout`, `transport_failed`) instead of collapsing them into
  `request_failed`, and log the failing stage (#118).
- Sending to recipients outside Tuta no longer fails with a 500 from
  `SendDraftService`: the SDK patch `08-encrypt-default-values.patch` encrypts
  values equal to their type's default (`false`, `0`, `""`) instead of
  writing a bare `""` (tutabridge#147, #100).
- A failed request now drops a kept session in `tuta_helper::respond`, not only in
  `serve`, so any front end that keeps sessions gets the rule.

### Security

- Contact passwords are read from and written to only contacts owned by the
  user's contact group (`07-own-contact-group.patch`).

## [0.3.2] - 2026-12-05

### Added

- `messages`: up to 50 mails on one sign-in, each as `message` returns it,
  or `{id, error}` for one that failed. Opening a conversation used to cost
  one `message` request, and so one 2-3 s session resume, per mail in it
  (tuna-os/gtk-office-suite#2535). (#72)

### Fixed

- `send`: before submitting, a send now checks that the files the server
  lists carry exactly the session keys it made for its own attachments, each
  once, and refuses anything else rather than sending it on. (#70)

## [0.3.1] - 2026-12-05

### Fixed

- `import`: a body that would pass the 25 MiB data cap is now refused with
  `import_too_large` while it is converted, not after. The change of a
  plain-text body to HTML writes up to 25 bytes for one byte, so a 25 MiB
  mail of quote marks used more than 1 GB of memory before the size check
  ran. (#65)
- `search`: an HTML body is now changed to text in time linear in its size.
  The scan for `style` and `script` blocks copied the rest of the body for
  each opening tag, so one crafted mail could stall a search. (#67)

### Added

- Sender checks on every mail header: `auth_status` (the server's SPF, DKIM
  and DMARC result), `encryption_auth_status` (who encrypted an end-to-end
  mail) and `envelope_sender` (SMTP's envelope sender when it differs from
  `sender`). `sync`, `search` and `message` return them, so a caller can
  warn about a sender Tuta could not confirm. Before, a mail that failed
  its checks read like any other (README, "Sender checks"; `MailHeader`;
  Kotlin `MailHeader.authStatus`, `encryptionAuthStatus`,
  `envelopeSender`). (#62)

### Changed

- The workspace `rust-version` is 1.88. The locked dependencies already
  needed it. (#39)

## [0.3.0] - 2026-11-07

### Added

- `search`: find mail by `keyword`, `subject`, `sender`, `recipient`,
  received date (`after_ms`, `before_ms`) and read state, in one folder or
  label or in every folder. Tuta has no server-side search on any plan, so
  this is a bounded, resumable scan: each call examines at most 500 mails,
  downloads at most 50 bodies (only for mails a header could not decide),
  stops after 30 seconds or `limit` matches, and returns `next_cursor` to go
  on from. Date bounds come from the entry ids, without loading mail
  outside them (`Session::search`, the `search` module; Kotlin
  `TutaClient.search`, `SearchQuery`, `SearchPage`). (#4)
- `get_mime`: a mail rebuilt as RFC 5322 MIME, base64 on the wire, for
  `.eml` export (Kotlin `TutaClient.getMime`). (#5)
- `cancel_sign_in`: give up a sign-in waiting for its second factor; Tuta
  drops the pending session instead of keeping it until it expires, and a
  session whose code already went through is revoked
  (`Client::cancel_sign_in`, Kotlin `TutaClient.cancelSignIn`).
  `06-cancel-second-factor.patch` adds `Sdk::cancel_second_factor`, the
  official client's unauthenticated `SecondFactorAuthService` DELETE. (#6)
- Golden `.eml` files pin the MIME output (`testdata/mime`).

### Changed

- `Message::to_mime` puts inline images (attachments with a Content-ID) in
  a `multipart/related` beside the HTML body, with `Content-Disposition:
  inline`, and only the other attachments in `multipart/mixed`, as Tuna
  Mail's own MIME builder did. The boundaries are now
  `=_tuta-unofficial-sdk-mixed` and `=_tuta-unofficial-sdk-related`.
- A smaller Android library (#8): `libtuta_ffi` exports only its own
  symbols (`-Wl,--exclude-libs,ALL` from `crates/tuta-ffi/build.rs`), so
  the Tuta SDK's unused uniffi bindings no longer keep its code alive, and
  the AAR builds with a new `android` profile (`opt-level = "z"`, one
  codegen unit, the cryptography crates at `opt-level = 3`). arm64-v8a
  stripped: 17.96 MB to 7.59 MB; the AAR: 12.3 MB to 7.1 MB. The table is
  in the README ("Library size"). The bindings are unchanged.

### Fixed

- The JVM tests rerun when the host library changes (it is a declared
  input of the test task now).

## [0.2.1] - 2026-11-07

### Fixed

- A sign-in with a second factor no longer opens a second session for the
  code. `login` without a code used to drop the session Tuta had opened, so
  the retry with the code started another sign-in, which Tuta throttles
  (seen as "could not reach the server"). The `second_factor_required` error
  now carries `pending_session`, and `login` with `pending_session` and
  `totp` completes that session (`Client::sign_in`,
  `Client::complete_sign_in`, `PendingSession`, `SignInError`; Kotlin
  `TutaException.pendingSession`, `TutaClient.login(..., pending)`). A
  refused or malformed code, an outage or throttling hands it back again.

### Added

- `rate_limited`: Tuta throttling (HTTP 429, or too many wrong
  second-factor codes), wherever it used to read as `transport_failed`,
  the watch included.
- `pending_session_expired`: a pending sign-in the server let go.

## [0.2.0] - 2026-11-07

### Added

- `tuta-sdk-android` (`org.tunaos.tuta:tuta-sdk-android`), the helper
  protocol in process for Android and the JVM: `crates/tuta-ffi` exposes it
  through uniffi as `libtuta_ffi` (`request`, `watch` with a listener and a
  stop handle, the error code list), and a Kotlin layer types it
  (`TutaClient`, `TutaSession`, data classes, `TutaException` by family with
  `TutaErrorCode`, `watch` as a `Flow`). The AAR carries arm64-v8a and
  x86_64 libraries built with cargo-ndk, minSdk 24; releases attach it and a
  zipped Maven repository.
- JVM tests of the Kotlin layer against a host-built library, and an
  ignored live test through it.
- `crates/tuta-ffi-bindgen`, `uniffi-bindgen` at the uniffi revision the
  SDK links.
- CI builds the AAR, runs the JVM tests, and attaches the Android assets to
  the release of a tag.
- `05-quiet-type-model-fetch.patch`: the SDK no longer prints to stdout.

### Changed

- `tuta-helper` is also a library: the protocol (`respond`, `watch::serve`)
  is shared by the binary and `tuta-ffi`, with no change on the wire.

## [0.1.0] - 2026-11-05

The first release, extracted from the `hylki-tuta` helper of the Hylki mail
client (`native/tuta` on Hylki's `feat/tuta-native` branch) with its
history.

### Added

- `tuta-unofficial-sdk`, a library with a typed async API: sign-in with
  TOTP, saved and resumed sessions, revoking; folders, labels, folder pages
  and decrypted messages (also as RFC 5322 MIME); read state, moves,
  labels, permanent deletes, emptying Trash and Spam; folder and label
  management; drafts; ordinary, confidential and password-protected
  sending with threading and the uncertain-versus-definite outcome rules
  (`Session::send_within` keeps them under a time limit); contact
  passwords; MIME import; the event bus as a `Stream`.
- `Error`, one enum carrying the helper protocol's fixed codes.
- `tuta-helper`, the JSON-over-stdio front end with hylki-tuta's protocol,
  answering as `hylki-tuta` when started under that name.
- The `read_mail` example, `#[ignore]`d live tests gated on `TUTA_LIVE=1`,
  and offline contract probes of the helper binary.
- CI (tests, clippy, rustfmt, cargo-deny, a current `cargo-sources.json`),
  `scripts/cargo-sources.sh` for Flatpak builds, and `scripts/vendor.sh`
  for the `vX.Y.Z-vendored` tags a Cargo git dependency builds from.

### Changed from hylki-tuta

The protocol is the same, and the replies are byte for byte the same for the
same server answers. Where the helper differs:

- Under its own name the binary is `tuta-helper`: sessions are named
  "tuta-helper" in the account's session list and diagnostics follow
  `TUTA_HELPER_DEBUG=1` with the `tuta-helper:` prefix. Under the name
  `hylki-tuta` both are as before ("Hylki", `HYLKI_TUTA_DEBUG=1`,
  `hylki-tuta:`). `TUTA_SDK_DEBUG=1` also turns diagnostics on.
- `send` and `save_draft` decode their attachments' base64 before the
  session is resumed, so a request with undecodable attachment data is
  `attachment_failed` without contacting the server. hylki-tuta resumed
  first (and for `save_draft` looked up the sender and the draft), so a
  request with a second, server-side fault could report that one instead.
- `sync` with a `folder` that is not a compound id is `folder_not_found`
  without loading the mailbox; hylki-tuta loaded it first and reported
  `request_failed` if that load failed.
- A `revoke` the server refuses also writes a diagnostic line (when
  diagnostics are on).
- `prepared/sdk/EXPECTED` lists our SDK patches as `unofficial-<name>`
  instead of `hylki-<name>`.

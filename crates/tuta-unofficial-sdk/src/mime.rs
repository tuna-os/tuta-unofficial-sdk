//! A decrypted [`Message`] as an RFC 5322 MIME message, so it reads through
//! the same parser as any other account's mail, and exports as `.eml`.
//!
//! Tuta keeps a mail's parts, not the message as it arrived, so the message
//! is rebuilt from them: the HTML body, inside `multipart/related` with the
//! inline images (attachments with a Content-ID), inside `multipart/mixed`
//! with the other attachments; each level only when it has parts to hold.
//! This is the layout Tuna Mail's `backend/tuta` built on its own before.
//!
//! The original Message-ID, In-Reply-To, References and List-Unsubscribe
//! headers are kept when the header block has them. Mail between Tuta
//! accounts has no header block, so its Message-ID is the one Tuta keeps for
//! it (the header's `message_id`): the id Tuta's own app answers it by. None
//! is ever made up. The output is deterministic: the same parts always give
//! the same bytes.

use crate::mail::{Address, Attachment, Message};
use base64::{engine::general_purpose::STANDARD, Engine};

// Fixed boundaries are safe: every body is base64, whose alphabet has
// neither `-` nor `_`, and neither boundary is a prefix of the other.
const MIXED_BOUNDARY: &str = "=_tuta-unofficial-sdk-mixed";
const RELATED_BOUNDARY: &str = "=_tuta-unofficial-sdk-related";

/// Header text with any line break flattened: message data never gets to
/// start a header of its own.
fn header_safe(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

/// The line length folding aims for, and the one RFC 5322 forbids passing.
const LINE_AIM: usize = 78;
const LINE_LIMIT: usize = 998;

/// Where the word of `text` that starts at `from` ends: the next place a
/// line may be folded. In an address header that is only a single space
/// outside quotes, because mail-parser does not read back a quoted string or
/// a run of whitespace as it was once it is folded.
fn word_end(text: &str, from: usize, address: bool) -> usize {
    let bytes = text.as_bytes();
    let is_space = |at: usize| matches!(bytes.get(at), Some(b' ' | b'\t'));
    let (mut quoted, mut escaped) = (false, false);
    for (at, &byte) in bytes.iter().enumerate().skip(from) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' if address => quoted = !quoted,
            b' ' | b'\t' if !address => return at,
            b' ' if !quoted && !is_space(at - 1) && !is_space(at + 1) => return at,
            _ => {}
        }
    }
    bytes.len()
}

/// The header line `name: items`, the items separated by spaces, folded
/// before whitespace. An item that fits a line is kept on one; a word is
/// never split, so one too long for [`LINE_AIM`] makes a longer line.
fn folded_header(name: &str, items: &[String]) -> String {
    let mut out = format!("{name}:");
    let mut column = out.len();
    let mut first_line = true;
    let address = matches!(name, "From" | "To" | "Cc" | "Reply-To");
    for (index, item) in items.iter().enumerate() {
        // Encoded words come already folded: those breaks stay.
        for (number, piece) in format!(" {item}").split("\r\n").enumerate() {
            let moves_down = index > 0
                && column + piece.len() > LINE_AIM
                && piece.len() <= LINE_AIM
                && !piece.trim().is_empty();
            if number > 0 || moves_down {
                out.push_str("\r\n");
                column = 0;
                first_line = false;
            }
            let mut rest = piece;
            while !rest.is_empty() {
                // Some whitespace and the word after it.
                let word = rest.len() - rest.trim_start_matches([' ', '\t']).len();
                let end = word_end(rest, word, address);
                let (segment, tail) = rest.split_at(end);
                // The first word stays beside the name unless it cannot.
                let limit = if first_line && column == name.len() + 1 {
                    LINE_LIMIT
                } else {
                    LINE_AIM
                };
                if column > 0 && word < segment.len() && column + segment.len() > limit {
                    out.push_str("\r\n");
                    column = 0;
                    first_line = false;
                }
                out.push_str(segment);
                column += segment.len();
                rest = tail;
            }
        }
    }
    out.push_str("\r\n");
    out
}

/// RFC 2047 encoded words for non-ASCII text, folded so no line runs long.
fn encode_words(text: &str) -> String {
    let text = header_safe(text);
    if text.is_ascii() {
        return text;
    }
    encoded_words(&text)
}

/// `text` as RFC 2047 encoded words, whatever it holds.
fn encoded_words(text: &str) -> String {
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in text.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            words.push(format!("=?utf-8?b?{}?=", STANDARD.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(format!("=?utf-8?b?{}?=", STANDARD.encode(&chunk)));
    }
    words.join("\r\n ")
}

/// The Subject value. ASCII text stays as it is, unless folding it would
/// change what is read back (a long one with tabs or runs of spaces) or it
/// has a word that no line can hold.
fn encode_subject(subject: &str) -> String {
    let text = header_safe(subject);
    let long = "Subject: ".len() + text.len() > LINE_AIM;
    // A continuation line is a space and the word.
    let unfoldable = text.split([' ', '\t']).any(|word| word.len() >= LINE_LIMIT);
    if unfoldable || (long && (text.contains("  ") || text.contains('\t'))) {
        encoded_words(&text)
    } else {
        encode_words(&text)
    }
}

/// A bare address, or `name <address>` with the name quoted or encoded.
fn format_address(address: &Address) -> String {
    let mailbox = header_safe(&address.address);
    let name = &address.name;
    if name.is_empty() {
        return mailbox;
    }
    let name = header_safe(name);
    let written = if name.contains(|c: char| "()<>@,:;.\"[]\\".contains(c)) {
        let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        name.clone()
    };
    // A name too long for a continuation line would have to be split, which
    // does not read back inside quotes; encoded words do.
    let name = if name.is_ascii() && written.len() < LINE_AIM {
        written
    } else {
        encoded_words(&name)
    };
    format!("{name} <{mailbox}>")
}

/// A MIME type token pair, or the octet-stream fallback.
fn mime_type(value: Option<&str>) -> String {
    let is_token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    match value.and_then(|t| t.split_once('/')) {
        Some((main, sub)) if is_token(main) && is_token(sub) => {
            format!("{}/{}", main.to_ascii_lowercase(), sub.to_ascii_lowercase())
        }
        _ => "application/octet-stream".into(),
    }
}

/// Base64 body lines of at most 76 characters.
fn base64_lines(data: &[u8]) -> String {
    let encoded = STANDARD.encode(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38 + 2);
    for line in encoded.as_bytes().chunks(76) {
        // Base64 output is ASCII.
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// A filename parameter, RFC 2231-encoded when it is not plain ASCII.
fn filename_parameter(name: &str) -> String {
    if name.is_ascii() && !name.contains(|c: char| c.is_ascii_control() || c == '"' || c == '\\') {
        return format!("filename=\"{name}\"");
    }
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("filename*=utf-8''{encoded}")
}

/// The first `name` header in an unparsed header block, unfolded.
fn header_value(block: &str, name: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in block.split('\n').map(|line| line.trim_end_matches('\r')) {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(value) = current.as_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if current.is_some() {
            return current;
        }
        if let Some((field, value)) = line.split_once(':') {
            if field.trim().eq_ignore_ascii_case(name) {
                current = Some(value.trim().to_string());
            }
        }
    }
    current
}

/// The days-since-epoch date as (year, month, day), proleptic Gregorian
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The Date header's form of milliseconds since the epoch, in UTC.
fn rfc2822_date(ms: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = ms / 1000;
    let days = (seconds / 86_400) as i64;
    let of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        DAYS[days.rem_euclid(7) as usize],
        day,
        MONTHS[month as usize - 1],
        year,
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60
    )
}

/// The Content-ID an attachment carries, bare, when it has one: what makes
/// it an inline part of the HTML body.
fn content_id(attachment: &Attachment) -> Option<String> {
    let cid = header_safe(attachment.cid.as_deref()?);
    let cid = cid.trim().trim_start_matches('<').trim_end_matches('>');
    (!cid.is_empty()).then(|| cid.to_string())
}

fn attachment_part(attachment: &Attachment, cid: Option<&str>) -> String {
    let filename = if attachment.name.is_empty() {
        "attachment"
    } else {
        attachment.name.as_str()
    };
    let disposition = if cid.is_some() {
        "inline"
    } else {
        "attachment"
    };
    let mut part = format!(
        "Content-Type: {}\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: {disposition}; {}\r\n",
        mime_type(attachment.mime_type.as_deref()),
        filename_parameter(&header_safe(filename)),
    );
    if let Some(cid) = cid {
        part.push_str(&format!("Content-ID: <{cid}>\r\n"));
    }
    part.push_str("\r\n");
    part.push_str(&base64_lines(&attachment.data));
    part
}

/// A multipart body: its Content-Type line with `parameters`, then each
/// part after a delimiter, then the close delimiter.
fn multipart(subtype: &str, boundary: &str, parameters: &str, parts: &[String]) -> String {
    let mut body =
        format!("Content-Type: multipart/{subtype}; boundary=\"{boundary}\"{parameters}\r\n\r\n");
    for part in parts {
        body.push_str(&format!("--{boundary}\r\n"));
        body.push_str(part);
    }
    body.push_str(&format!("--{boundary}--\r\n"));
    body
}

/// The Message-ID Tuta keeps for the mail, when it is one: printable ASCII
/// without spaces or brackets, which it hands back bare.
fn kept_message_id(message_id: Option<&str>) -> Option<&str> {
    message_id.filter(|id| {
        !id.is_empty()
            && id.len() <= 998
            && id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>')
    })
}

impl Message {
    /// The message as RFC 5322 MIME (an `.eml` file): the HTML body
    /// base64-encoded, the inline images beside it in `multipart/related`,
    /// the other attachments around both in `multipart/mixed`.
    ///
    /// Never writes a `Bcc:` header: `Message` does not distinguish drafts from
    /// sent or received mail, so received or exported mail must never gain one.
    pub fn to_mime(&self) -> Vec<u8> {
        let header = &self.header;
        let mut head = String::new();
        let mut put = |name: &str, items: &[String]| head.push_str(&folded_header(name, items));
        if !header.subject.is_empty() {
            put("Subject", &[encode_subject(&header.subject)]);
        }
        put("From", &[format_address(&header.sender)]);
        put("Date", &[rfc2822_date(header.date_ms)]);
        for (name, addresses) in [
            ("To", &self.to),
            ("Cc", &self.cc),
            ("Reply-To", &self.reply_to),
        ] {
            if !addresses.is_empty() {
                let mut formatted: Vec<String> = addresses.iter().map(format_address).collect();
                let last = formatted.len() - 1;
                for address in &mut formatted[..last] {
                    address.push(',');
                }
                put(name, &formatted);
            }
        }
        for name in [
            "Message-ID",
            "In-Reply-To",
            "References",
            "List-Unsubscribe",
            "List-Unsubscribe-Post",
        ] {
            if let Some(value) = header_value(&self.headers, name).filter(|v| !v.is_empty()) {
                let mut value = header_safe(&value);
                // Message-IDs written with nothing between them get the
                // space a long line is folded at.
                if matches!(name, "In-Reply-To" | "References")
                    && name.len() + 2 + value.len() > LINE_AIM
                {
                    value = value.replace("><", "> <");
                }
                put(name, &[value]);
            } else if name == "Message-ID" {
                if let Some(id) = kept_message_id(header.message_id.as_deref()) {
                    put(name, &[format!("<{id}>")]);
                }
            }
        }
        let mut body = format!(
            "Content-Type: text/html; charset=\"utf-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            base64_lines(self.html.as_bytes())
        );
        let mut inline = Vec::new();
        let mut attached = Vec::new();
        for attachment in &self.attachments {
            match content_id(attachment) {
                Some(cid) => inline.push(attachment_part(attachment, Some(&cid))),
                None => attached.push(attachment_part(attachment, None)),
            }
        }
        if !inline.is_empty() {
            inline.insert(0, body);
            body = multipart("related", RELATED_BOUNDARY, "; type=\"text/html\"", &inline);
        }
        if !attached.is_empty() {
            attached.insert(0, body);
            body = multipart("mixed", MIXED_BOUNDARY, "", &attached);
        }
        let mut raw = head;
        raw.push_str("MIME-Version: 1.0\r\n");
        raw.push_str(&body);
        raw.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mail::MailHeader, Id};
    use mail_parser::{MessageParser, MimeHeaders};

    fn address(name: &str, address: &str) -> Address {
        Address {
            name: name.into(),
            address: address.into(),
        }
    }

    fn message(headers: &str, message_id: Option<&str>, attachments: Vec<Attachment>) -> Message {
        Message {
            header: MailHeader {
                id: Id::parse("l/m").unwrap(),
                subject: "Grüße, Ada".into(),
                date_ms: 1_700_000_000_123,
                sender: address("Ada L.", "ada@tuta.com"),
                recipient: None,
                is_unread: false,
                confidential: true,
                conversation: "c".into(),
                message_id: message_id.map(str::to_string),
                has_attachments: !attachments.is_empty(),
                reply_type: 0,
                auth_status: None,
                encryption_auth_status: None,
                envelope_sender: None,
                is_draft: false,
                is_scheduled: false,
            },
            html: "<p>hi</p>".into(),
            headers: headers.into(),
            to: vec![address("", "bo@example.org")],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: vec![address("Ada", "ada+r@tuta.com")],
            attachments,
        }
    }

    #[test]
    fn dates_are_utc_rfc_2822() {
        assert_eq!(rfc2822_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            rfc2822_date(1_700_000_000_123),
            "Tue, 14 Nov 2023 22:13:20 +0000"
        );
        assert_eq!(
            rfc2822_date(951_782_400_000),
            "Tue, 29 Feb 2000 00:00:00 +0000"
        );
    }

    #[test]
    fn a_tuta_mail_reads_back_with_its_kept_message_id() {
        let raw = message("", Some("abc@tuta.com"), Vec::new()).to_mime();
        let parsed = MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.subject(), Some("Grüße, Ada"));
        assert_eq!(parsed.message_id(), Some("abc@tuta.com"));
        assert_eq!(
            parsed.from().unwrap().first().unwrap().address(),
            Some("ada@tuta.com")
        );
        assert_eq!(parsed.body_html(0).as_deref(), Some("<p>hi</p>"));
        assert_eq!(parsed.attachment_count(), 0);
    }

    #[test]
    fn original_threading_headers_win_and_attachments_are_parts() {
        let headers = "Message-ID: <orig@example.org>\r\nIn-Reply-To: <p@x>\r\nReferences: <r@x>\r\n <p@x>\r\nX-Other: 1\r\n";
        let attachments = vec![Attachment {
            name: "résumé.pdf".into(),
            mime_type: Some("Application/PDF".into()),
            cid: Some("<c1>".into()),
            data: vec![0, 1, 2, 3],
        }];
        let raw = message(headers, Some("kept@tuta.com"), attachments).to_mime();
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.contains("References: <r@x> <p@x>\r\n"));
        assert!(text.contains("Content-ID: <c1>\r\n"));
        assert!(text.contains("filename*=utf-8''r%C3%A9sum%C3%A9.pdf"));
        assert!(!text.contains("X-Other"));
        let parsed = MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.message_id(), Some("orig@example.org"));
        assert_eq!(parsed.attachment_count(), 1);
        let part = parsed.attachment(0).unwrap();
        assert_eq!(part.contents(), &[0, 1, 2, 3]);
    }

    #[test]
    fn header_injection_is_flattened() {
        let mut evil = message("", Some("bad id"), Vec::new());
        evil.header.subject = "x\r\nBcc: victim@example.org".into();
        let text = String::from_utf8(evil.to_mime()).unwrap();
        assert!(!text.contains("\r\nBcc:"));
        assert!(!text.contains("Message-ID"));
    }

    fn logo() -> Attachment {
        Attachment {
            name: "logo.png".into(),
            mime_type: Some("image/png".into()),
            cid: Some("logo@tuta".into()),
            data: b"\x89PNG\r\n\x1a\n".to_vec(),
        }
    }

    fn report() -> Attachment {
        Attachment {
            name: "Bericht ä.pdf".into(),
            mime_type: Some("application/pdf".into()),
            cid: None,
            data: b"%PDF-1.7\n".to_vec(),
        }
    }

    /// The three layouts, byte for byte, against the files in
    /// `testdata/mime`. `TUTA_UPDATE_GOLDEN=1 cargo test` rewrites them; a
    /// change to them is a change to every exported `.eml`, so review it.
    #[test]
    fn golden_messages() {
        let external = "Received: from x\r\nMessage-ID: <orig@example.org>\r\nIn-Reply-To: <parent@example.org>\r\nReferences: <root@example.org>\r\n\t<parent@example.org>\r\nList-Unsubscribe: <mailto:u@example.org>\r\nSubject: ignored\r\n";
        let mut related = message("", Some("kept@tuta.com"), vec![logo()]);
        related.html = "<p><img src=\"cid:logo@tuta\"></p>".into();
        let cases = [
            (
                "tuta-plain.eml",
                message("", Some("abc@tuta.com"), Vec::new()),
            ),
            ("inline-image.eml", related),
            (
                "external-mixed.eml",
                message(external, Some("kept@tuta.com"), vec![logo(), report()]),
            ),
        ];
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/mime");
        for (name, case) in cases {
            let raw = case.to_mime();
            let path = folder.join(name);
            if std::env::var_os("TUTA_UPDATE_GOLDEN").is_some() {
                std::fs::create_dir_all(&folder).unwrap();
                std::fs::write(&path, &raw).unwrap();
                continue;
            }
            let golden = std::fs::read(&path).unwrap();
            assert!(raw == golden, "{name} differs from its golden file");
            // Every golden message reads back.
            let parsed = MessageParser::default().parse(&raw).unwrap();
            assert_eq!(parsed.subject(), Some("Grüße, Ada"));
        }
    }

    #[test]
    fn inline_images_are_related_and_attachments_mixed() {
        let raw = message("", None, vec![report(), logo()]).to_mime();
        let parsed = MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.content_type().unwrap().subtype(), Some("mixed"));
        let text = String::from_utf8(raw.clone()).unwrap();
        let related = text.find("Content-Type: multipart/related").unwrap();
        let html = text.find("Content-Type: text/html").unwrap();
        let image = text.find("Content-Type: image/png").unwrap();
        let pdf = text.find("Content-Type: application/pdf").unwrap();
        // mixed[related[html, image], pdf], the PDF last although it came first.
        assert!(related < html && html < image && image < pdf);
        assert!(text.contains(
            "Content-Disposition: inline; filename=\"logo.png\"\r\nContent-ID: <logo@tuta>\r\n"
        ));
        assert!(text.contains(
            "Content-Disposition: attachment; filename*=utf-8''Bericht%20%C3%A4.pdf\r\n"
        ));
        assert_eq!(parsed.body_html(0).as_deref(), Some("<p>hi</p>"));
        let names: Vec<_> = parsed.attachments().map(|a| a.attachment_name()).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&Some("logo.png")) && names.contains(&Some("Bericht ä.pdf")));
    }

    #[test]
    fn a_blank_content_id_is_an_ordinary_attachment() {
        let mut blank = logo();
        blank.cid = Some(" <> ".into());
        let text = String::from_utf8(message("", None, vec![blank]).to_mime()).unwrap();
        assert!(!text.contains("multipart/related"));
        assert!(!text.contains("Content-ID"));
        assert!(text.contains("Content-Disposition: attachment;"));
    }

    /// The header lines of `raw`, none past `limit` or only whitespace.
    fn assert_folded(raw: &[u8], limit: usize) {
        let text = std::str::from_utf8(raw).unwrap();
        let head = text.split("\r\n\r\n").next().unwrap();
        for line in head.split("\r\n") {
            assert!(line.len() <= limit, "{} characters: {line}", line.len());
            assert!(!line.trim().is_empty());
        }
    }

    #[test]
    fn a_long_recipient_list_is_folded_between_addresses() {
        let mut msg = message("", None, Vec::new());
        msg.to = (0..60)
            .map(|i| address(&format!("Person {i}"), &format!("person{i}@example.org")))
            .collect();
        let raw = msg.to_mime();
        assert_folded(&raw, 78);
        let text = String::from_utf8(raw.clone()).unwrap();
        for i in 0..60 {
            assert!(text.contains(&format!("Person {i} <person{i}@example.org>")));
        }
        let parsed = MessageParser::default().parse(&raw).unwrap();
        let read: Vec<_> = parsed
            .to()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a.name().unwrap().to_string(),
                    a.address().unwrap().to_string(),
                )
            })
            .collect();
        let sent: Vec<_> = msg
            .to
            .iter()
            .map(|a| (a.name.clone(), a.address.clone()))
            .collect();
        assert_eq!(read, sent);
    }

    #[test]
    fn a_long_references_header_is_folded_between_ids() {
        let ids: Vec<String> = (0..40)
            .map(|i| format!("message-{i:02}-of-the-thread@example.org"))
            .collect();
        let block: String = ids.iter().map(|id| format!("\r\n <{id}>")).collect();
        // Adjacent ids, with no space between them, are separated too.
        for block in [block.clone(), block.replace("\r\n ", "")] {
            let headers = format!("References: {block}\r\n");
            let raw = message(&headers, None, Vec::new()).to_mime();
            assert_folded(&raw, 78);
            let parsed = MessageParser::default().parse(&raw).unwrap();
            assert_eq!(parsed.references().as_text_list().unwrap(), ids);
        }
    }

    #[test]
    fn long_ascii_values_are_folded_at_spaces_only() {
        let mut msg = message("", None, Vec::new());
        msg.header.subject = "word   and\tanother ".repeat(100);
        msg.header.sender = address("Long, Name ".repeat(100).trim(), "ada@tuta.com");
        let raw = msg.to_mime();
        // The first line of encoded words may pass 78 beside its name.
        assert_folded(&raw, 81);
        let parsed = MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.subject(), Some(msg.header.subject.as_str()));
        // With single spaces it stays readable text, folded at them.
        msg.header.subject = "word and another ".repeat(100);
        let raw = msg.to_mime();
        assert_folded(&raw, 78);
        let folded = String::from_utf8(raw).unwrap();
        let unfolded = folded.replace("\r\n ", " ");
        assert!(unfolded.contains(&format!("Subject: {}\r\n", msg.header.subject)));
        let from = parsed.from().unwrap().first().unwrap();
        assert_eq!(from.address(), Some("ada@tuta.com"));
        assert_eq!(from.name(), Some(msg.header.sender.name.as_str()));

        // A token too long for any line stays whole.
        let token = "x".repeat(990);
        msg.header.subject = token.clone();
        let raw = msg.to_mime();
        assert_folded(&raw, 998);
        assert!(String::from_utf8(raw).unwrap().contains(&token));
        // One that cannot fit even so is sent as encoded words.
        msg.header.subject = "x".repeat(2000);
        let raw = msg.to_mime();
        assert_folded(&raw, 998);
        let parsed = MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.subject(), Some(msg.header.subject.as_str()));
    }

    #[test]
    fn folding_does_not_change_a_display_name() {
        let mut names = vec![
            "Long, Name ".repeat(10).trim().to_string(),
            format!("{}, {} cc", "a".repeat(60), "b".repeat(20)),
            format!("{} \"{}\" cc", "a".repeat(60), "b".repeat(20)),
            "Long  Name\t".repeat(10).trim().to_string(),
            "x".repeat(2000),
        ];
        for n in 1..90 {
            let a = "a".repeat(n);
            names.push(format!("{a}, bb cc"));
            names.push(format!("{a} \"bb\" cc"));
            names.push(format!("{a} bb cc"));
            names.push(format!("{a}  bb\tcc"));
        }
        for name in names {
            for mailbox in ["ada@tuta.com".to_string(), "m".repeat(80) + "@tuta.com"] {
                let mut msg = message("", None, Vec::new());
                msg.header.sender = address(&name, &mailbox);
                msg.to = vec![msg.header.sender.clone(); 2];
                msg.cc = msg.to.clone();
                msg.reply_to = msg.to.clone();
                let raw = msg.to_mime();
                assert_folded(&raw, 998);
                let parsed = MessageParser::default().parse(&raw).unwrap();
                for header in [parsed.from(), parsed.to(), parsed.cc(), parsed.reply_to()] {
                    for read in header.unwrap().iter() {
                        assert_eq!(read.name(), Some(name.as_str()));
                        assert_eq!(read.address(), Some(mailbox.as_str()));
                    }
                }
            }
        }
    }

    #[test]
    fn an_empty_last_address_does_not_make_a_blank_line() {
        // Every column the comma before it can land on.
        for n in 1..100 {
            let mut msg = message("", None, Vec::new());
            msg.to = vec![address("", &"a".repeat(n)), address("", "")];
            assert_folded(&msg.to_mime(), 998);
        }
    }

    #[test]
    fn bcc_stays_out_of_mime_output() {
        for message_id in [Some("abc@tuta.com"), None] {
            let mut msg = message("", message_id, Vec::new());
            msg.bcc = vec![address("Hidden", "hidden@example.org")];
            let raw = msg.to_mime();
            let text = String::from_utf8(raw.clone()).unwrap();
            assert!(!text.contains("Bcc:"));
            assert!(!text.contains("hidden@example.org"));
            let parsed = MessageParser::default().parse(&raw).unwrap();
            assert!(parsed.bcc().is_none());
        }
    }
}

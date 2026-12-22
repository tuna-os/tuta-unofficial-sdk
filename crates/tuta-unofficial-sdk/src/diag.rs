//! Opt-in diagnostics on stderr, off unless `TUTA_SDK_DEBUG=1` is set or a
//! program turns them on with [`enable`]. Off, nothing is printed at all.
//! What is printed is the Debug form of an SDK error and the name of the
//! stage it broke, passed through [`redact`] first: addresses, ids, tokens
//! and key bytes never leave the process. Callers pass errors and stage
//! names only, never message content.

use std::{
    fmt::Debug,
    sync::{LazyLock, RwLock},
};

/// The line prefix when diagnostics are on through the environment.
const DEFAULT_PREFIX: &str = "tuta-sdk";

static FROM_ENV: LazyLock<bool> =
    LazyLock::new(|| asks_for_diagnostics(std::env::var_os("TUTA_SDK_DEBUG")));

/// The prefix of an explicit [`enable`]; None until one.
static ENABLED_AS: RwLock<Option<&'static str>> = RwLock::new(None);

fn explicit() -> Option<&'static str> {
    *ENABLED_AS
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Turn diagnostics on for this process, each line prefixed `prefix:`.
pub fn enable(prefix: &'static str) {
    *ENABLED_AS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(prefix);
}

/// Whether diagnostics are on for this process.
pub fn enabled() -> bool {
    explicit().is_some() || *FROM_ENV
}

/// Report that `stage` failed with `error`.
pub(crate) fn failed(stage: &str, error: &dyn Debug) {
    if enabled() {
        note(&format!("{stage} failed: {error:?}"));
    }
}

/// A `map_err` adapter: report the error against `stage`, then fail with
/// `code`, the only thing the caller ever sees.
pub(crate) fn fail<E: Debug>(
    stage: &'static str,
    code: crate::Error,
) -> impl FnOnce(E) -> crate::Error {
    move |error| {
        failed(stage, &error);
        code
    }
}

/// Print one redacted diagnostic line.
pub(crate) fn note(text: &str) {
    if enabled() {
        let prefix = explicit().unwrap_or(DEFAULT_PREFIX);
        eprintln!("{prefix}: {}", redact(text));
    }
}

/// Characters that make up one redaction unit: enough to keep an address,
/// a base64/base64url token or an id in one piece.
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | '+' | '=' | '/' | '%')
}

/// `text` with everything secret-shaped replaced. A word holding an `@` is an
/// address; a word of eight or more characters holding a digit is an id,
/// token or key; a bracketed list of four or more numbers is key or body
/// bytes. Plain words -- type names, error names, service paths -- stay.
pub fn redact(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '[' {
            if let Some(len) = byte_list_len(&chars[i..]) {
                out.push_str("[<bytes>]");
                i += len;
                continue;
            }
        }
        if !is_word(c) {
            out.push(c);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_word(chars[i]) {
            i += 1;
        }
        let word = &chars[start..i];
        if word.contains(&'@') {
            out.push_str("<address>");
        } else if word.len() >= 8 && word.iter().any(char::is_ascii_digit) {
            out.push_str("<redacted>");
        } else {
            out.extend(word);
        }
    }
    out
}

/// The length of a `[n, n, n, n, ...]` list at the start of `chars`, when it
/// holds at least four numbers and nothing else.
fn byte_list_len(chars: &[char]) -> Option<usize> {
    let end = chars.iter().position(|&c| c == ']')?;
    let inner = &chars[1..end];
    let is_numbers = inner
        .iter()
        .all(|c| c.is_ascii_digit() || matches!(c, ',' | ' '));
    let commas = inner.iter().filter(|&&c| c == ',').count();
    (is_numbers && commas >= 3).then_some(end + 1)
}

/// Whether the value of `TUTA_SDK_DEBUG` turns diagnostics on: only `1` does.
fn asks_for_diagnostics(value: Option<std::ffi::OsString>) -> bool {
    value.is_some_and(|v| v == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_value_one_asks_for_diagnostics() {
        assert!(asks_for_diagnostics(Some("1".into())));
        assert!(!asks_for_diagnostics(Some("0".into())));
        assert!(!asks_for_diagnostics(Some("".into())));
        assert!(!asks_for_diagnostics(None));
    }

    #[test]
    fn addresses_ids_and_key_bytes_are_redacted() {
        assert_eq!(
            redact("InternalSdkError { error_message: \"no group for ada.b+x@tuta.com\" }"),
            "InternalSdkError { error_message: \"no group for <address>\" }"
        );
        assert_eq!(
            redact("token Ab3dEf9hIjK_lm-n/op+q== left"),
            "token <redacted> left"
        );
        assert_eq!(
            redact("mail O1sd9dd----0/O1sd9e2--3-0 missing"),
            "mail <redacted> missing"
        );
        assert_eq!(redact("key [12, 200, 3, 44, 5]"), "key [<bytes>]");
    }

    #[test]
    fn a_byte_list_after_text_keeps_the_tail() {
        assert_eq!(redact("key [1, 2, 3, 4] tail"), "key [<bytes>] tail");
    }

    #[test]
    fn error_names_and_paths_survive() {
        let text = "POST /rest/tutanota/senddraftservice -> 412 ServerResponseError { \
                    source: PreconditionFailedError(None) } [1, 2]";
        assert_eq!(redact(text), text);
        assert_eq!(redact("Aes256 v2 115"), "Aes256 v2 115");
    }

    /// The thresholds are the whole policy of `redact`, so each is pinned on
    /// both sides: a change that widens or narrows one must fail here.
    #[test]
    fn redaction_thresholds_hold_at_their_edges() {
        // A word is a token from eight characters on, and only with a digit.
        assert_eq!(redact("abcdefg1"), "<redacted>");
        assert_eq!(redact("abcdef1"), "abcdef1");
        assert_eq!(redact("abcdefgh"), "abcdefgh");
        // A bracketed list is key bytes from four numbers on, and only when
        // it holds numbers alone.
        assert_eq!(redact("[1, 2, 3, 4]"), "[<bytes>]");
        assert_eq!(redact("[1, 2, 3]"), "[1, 2, 3]");
        assert_eq!(redact("[1, 2, 3, x]"), "[1, 2, 3, x]");
        assert_eq!(redact("[1, 2, 3, 4"), "[1, 2, 3, 4");
        // Every list in a line is replaced, and the text between stays.
        assert_eq!(
            redact("[1,2,3,4] then [5,6,7,8]"),
            "[<bytes>] then [<bytes>]"
        );
        // An address is replaced whatever surrounds it.
        assert_eq!(redact("to <a@b.c>, done"), "to <<address>>, done");
    }

    /// The only test that turns diagnostics on, so the order inside it is
    /// the order the process sees.
    #[test]
    fn enable_turns_diagnostics_on_with_its_prefix() {
        if !std::env::var_os("TUTA_SDK_DEBUG").is_some_and(|v| v == "1") {
            assert!(!enabled());
            assert_eq!(explicit(), None);
        }
        enable("probe");
        assert!(enabled());
        assert_eq!(explicit(), Some("probe"));
    }

    #[test]
    fn only_address_and_token_characters_make_a_word() {
        for c in ['a', 'Z', '7', 'é', '@', '.', '_', '-', '+', '=', '/', '%'] {
            assert!(is_word(c), "{c:?}");
        }
        for c in [' ', ',', ':', '<', '>', '[', ']', '"', '{', '}', '\n'] {
            assert!(!is_word(c), "{c:?}");
        }
    }

    #[test]
    fn a_byte_list_is_measured_to_its_closing_bracket() {
        let chars = |s: &str| s.chars().collect::<Vec<_>>();
        assert_eq!(byte_list_len(&chars("[1, 2, 3, 4] tail")), Some(12));
        assert_eq!(byte_list_len(&chars("[1,2,3,4]")), Some(9));
        assert_eq!(byte_list_len(&chars("[1, 2, 3]")), None);
        assert_eq!(byte_list_len(&chars("[1, 2, 3, a]")), None);
        assert_eq!(byte_list_len(&chars("[1, 2, 3, 4")), None);
        assert_eq!(byte_list_len(&chars("")), None);
    }

    #[test]
    fn words_are_replaced_only_when_secret_shaped() {
        assert_eq!(redact(""), "");
        assert_eq!(redact("a@b"), "<address>");
        assert_eq!(redact("x [1, 2] y"), "x [1, 2] y");
        assert_eq!(redact("12345678"), "<redacted>");
        assert_eq!(redact("1234567"), "1234567");
        assert_eq!(redact("é1234567"), "<redacted>");
    }
}

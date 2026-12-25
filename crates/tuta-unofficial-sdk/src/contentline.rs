//! The line format vCard (RFC 6350) and iCalendar (RFC 5545) share:
//! `[group.]NAME[;params]:value`, folded at 75 octets.

/// The most lines one vCard may hold.
const MAX_LINES: usize = 20_000;
/// Longer lines are folded.
const FOLD_AT: usize = 75;

/// One logical line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContentLine {
    /// Empty when the line has none.
    pub(crate) group: String,
    /// Upper case.
    pub(crate) name: String,
    /// Everything between the name and the colon, with its leading
    /// semicolon; empty when there is none.
    params: String,
    /// As written: still escaped.
    pub(crate) value: String,
}

impl ContentLine {
    pub(crate) fn new(name: &str, value: impl Into<String>) -> Self {
        ContentLine {
            group: String::new(),
            name: name.to_string(),
            params: String::new(),
            value: value.into(),
        }
    }

    /// Add a parameter; the value is quoted when it has to be. What a
    /// parameter cannot hold (quotes, control characters) is left out.
    pub(crate) fn param(mut self, name: &str, value: &str) -> Self {
        let value: String = value
            .chars()
            .filter(|c| *c != '"' && (!c.is_control() || *c == '\t'))
            .collect();
        let quote = if value.contains([';', ':', ',']) {
            "\""
        } else {
            ""
        };
        self.params
            .push_str(&format!(";{name}={quote}{value}{quote}"));
        self
    }

    pub(crate) fn group(mut self, group: &str) -> Self {
        self.group = group.to_string();
        self
    }

    /// Every value of the parameter `name`, unquoted and split at commas. A
    /// parameter without a name (`TEL;HOME:`, vCard 2.1) counts as a TYPE.
    pub(crate) fn param_values(&self, name: &str) -> Vec<String> {
        let mut values = Vec::new();
        for param in split_outside_quotes(self.params.strip_prefix(';').unwrap_or(""), ';') {
            let (key, value) = param.split_once('=').unwrap_or(("TYPE", param));
            if key.eq_ignore_ascii_case(name) {
                values.extend(
                    split_outside_quotes(value, ',')
                        .into_iter()
                        .map(|value| value.replace('"', ""))
                        .filter(|value| !value.is_empty()),
                );
            }
        }
        values
    }

    /// Append the line, folded, with its CRLF.
    pub(crate) fn write(&self, out: &mut String) {
        let mut text = String::new();
        if !self.group.is_empty() {
            text.push_str(&self.group);
            text.push('.');
        }
        text.push_str(&self.name);
        text.push_str(&self.params);
        text.push(':');
        text.push_str(&self.value);
        let mut rest = text.as_str();
        let mut limit = FOLD_AT;
        while rest.len() > limit {
            let mut cut = limit;
            while !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            out.push_str(&rest[..cut]);
            out.push_str("\r\n ");
            rest = &rest[cut..];
            // The fold's space counts.
            limit = FOLD_AT - 1;
        }
        out.push_str(rest);
        out.push_str("\r\n");
    }
}

fn split_outside_quotes(text: &str, separator: char) -> Vec<&str> {
    let (mut parts, mut start, mut quoted) = (Vec::new(), 0, false);
    for (at, c) in text.char_indices() {
        if c == '"' {
            quoted = !quoted;
        } else if c == separator && !quoted {
            parts.push(&text[start..at]);
            start = at + c.len_utf8();
        }
    }
    parts.push(&text[start..]);
    parts
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_line(text: &str) -> Option<ContentLine> {
    let text: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect();
    let end = text.find([';', ':'])?;
    let (group, name) = text[..end].rsplit_once('.').unwrap_or(("", &text[..end]));
    if !is_token(name) || !(group.is_empty() || is_token(group)) {
        return None;
    }
    let mut quoted = false;
    let colon = text[end..].char_indices().find_map(|(at, c)| {
        if c == '"' {
            quoted = !quoted;
        }
        (c == ':' && !quoted).then_some(end + at)
    })?;
    Some(ContentLine {
        group: group.to_ascii_uppercase(),
        name: name.to_ascii_uppercase(),
        params: text[end..colon].to_string(),
        value: text[colon + 1..].to_string(),
    })
}

/// Unfold `text` and split its lines; None when a line is not one, or there
/// are too many.
pub(crate) fn parse(text: &str) -> Option<Vec<ContentLine>> {
    let mut logical: Vec<String> = Vec::new();
    for physical in text.split('\n') {
        let physical = physical.strip_suffix('\r').unwrap_or(physical);
        match (physical.strip_prefix([' ', '\t']), logical.last_mut()) {
            (Some(folded), Some(line)) => line.push_str(folded),
            _ if physical.trim().is_empty() => {}
            _ => {
                if logical.len() == MAX_LINES {
                    return None;
                }
                logical.push(physical.to_string());
            }
        }
    }
    logical.iter().map(|line| parse_line(line)).collect()
}

/// Escape a text value; line breaks become `\n`, other control characters
/// are left out.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut previous = '\0';
    for c in text.chars() {
        match c {
            '\\' | ';' | ',' => out.extend(['\\', c]),
            '\r' => out.push_str("\\n"),
            '\n' if previous == '\r' => {}
            '\n' => out.push_str("\\n"),
            c if c.is_control() && c != '\t' => {}
            c => out.push(c),
        }
        previous = c;
    }
    out
}

/// A text value without its escapes.
pub(crate) fn unescape(value: &str) -> String {
    components(value, None).swap_remove(0)
}

/// A structured value's components, split at each unescaped `separator`,
/// without their escapes. Never empty.
pub(crate) fn components(value: &str, separator: Option<char>) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if Some(c) == separator {
            parts.push(String::new());
            continue;
        }
        let plain = match c {
            '\\' => match chars.next() {
                Some('n' | 'N') => '\n',
                Some(escaped) => escaped,
                None => '\\',
            },
            c => c,
        };
        if let Some(part) = parts.last_mut() {
            part.push(plain);
        }
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_unfolded_and_split() {
        let lines =
            parse("item1.EMAIL;TYPE=\"home,work\";X=\"a:b;c\":ada@exam\r\n ple.org\n\nNOTE:a:b\n")
                .unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].group, "ITEM1");
        assert_eq!(lines[0].name, "EMAIL");
        assert_eq!(lines[0].value, "ada@example.org");
        assert_eq!(lines[0].param_values("X"), ["a:b;c"]);
        assert_eq!(lines[1].value, "a:b");
        assert_eq!(
            parse("TEL;HOME;TYPE=cell,fax:1").unwrap()[0].param_values("type"),
            ["HOME", "cell", "fax"]
        );
        for bad in ["no colon", ":x", "A B:x", "A;P=\"x:y", "a..b:x"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(parse(&"A:b\n".repeat(MAX_LINES + 1)), None);
    }

    #[test]
    fn long_lines_are_folded_between_characters() {
        let value = "é".repeat(200);
        let mut out = String::new();
        ContentLine::new("NOTE", value.clone())
            .group("item1")
            .write(&mut out);
        assert!(out.split("\r\n").all(|line| line.len() <= FOLD_AT));
        assert_eq!(parse(&out).unwrap()[0].value, value);
    }

    #[test]
    fn text_is_escaped_and_back() {
        let text = "a;b,c\\d\ne\tf";
        assert_eq!(escape(text), "a\\;b\\,c\\\\d\\ne\tf");
        assert_eq!(unescape(&escape(text)), text);
        assert_eq!(escape("a\r\nb\rc\u{0}"), "a\\nb\\nc");
        assert_eq!(components("a\\;b;;c", Some(';')), ["a;b", "", "c"]);
        assert_eq!(unescape("x\\"), "x\\");
    }

    #[test]
    fn a_parameter_cannot_leave_its_quotes() {
        let mut out = String::new();
        ContentLine::new("ATTENDEE", "mailto:a@b")
            .param("CN", "x\";ROLE=CHAIR:evil\r\nX:y")
            .write(&mut out);
        assert_eq!(out, "ATTENDEE;CN=\"x;ROLE=CHAIR:evilX:y\":mailto:a@b\r\n");
    }
}

use regex::Regex;
use std::collections::BTreeSet;

/// Known-value redactor: replaces known secrets and captured values with `***`,
/// longest value first, skipping empty values.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    matchers: Vec<Regex>,
}

impl Redactor {
    pub fn new(values: impl IntoIterator<Item = String>) -> Self {
        let unique: BTreeSet<String> = values
            .into_iter()
            .filter(|v| !v.is_empty())
            .collect();
        let matchers = unique
            .into_iter()
            .map(|v| Regex::new(&format!("^(?:{})", value_pattern(&v))).expect("valid redaction pattern"))
            .collect();
        Self { matchers }
    }

    pub fn redact(&self, input: &str) -> String {
        if self.matchers.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut out = String::with_capacity(input.len());
        let mut pos = 0;
        while pos < input.len() {
            let rest = &input[pos..];
            let mut matched = 0;
            for matcher in &self.matchers {
                if let Some(found) = matcher.find(rest) {
                    matched = matched.max(found.end());
                }
            }
            if matched > 0 {
                out.push_str("***");
                pos += matched;
            } else {
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                pos += ch.len_utf8();
            }
        }
        out
    }
}

fn push_hex_digit_pattern(out: &mut String, nibble: u8) {
    match nibble {
        0..=9 => out.push((b'0' + nibble) as char),
        10..=15 => {
            out.push('[');
            out.push((b'a' + nibble - 10) as char);
            out.push((b'A' + nibble - 10) as char);
            out.push(']');
        }
        _ => unreachable!(),
    }
}

fn percent_pattern(ch: char) -> String {
    let mut buf = [0u8; 4];
    let mut out = String::new();
    for &byte in ch.encode_utf8(&mut buf).as_bytes() {
        out.push('%');
        push_hex_digit_pattern(&mut out, byte >> 4);
        push_hex_digit_pattern(&mut out, byte & 0x0f);
    }
    out
}

fn unicode_escape_pattern(unit: u16) -> String {
    let mut out = String::from("\\\\u");
    for shift in [12, 8, 4, 0] {
        push_hex_digit_pattern(&mut out, ((unit >> shift) & 0x0f) as u8);
    }
    out
}

/// Build a regex matching one known value in raw, URL-percent-encoded (any percent
/// char set or hex case), or JSON-string-escaped (any per-character escape subset
/// or hex case) form, including mixes such as percent-encoded strings in JSON.
fn value_pattern(value: &str) -> String {
    let mut parts = Vec::with_capacity(value.chars().count());
    for ch in value.chars() {
        let mut alternatives = BTreeSet::new();
        alternatives.insert(regex::escape(&ch.to_string()));
        alternatives.insert(percent_pattern(ch));
        if ch == '\\' {
            // URL path handling treats a backslash as a path delimiter.
            alternatives.insert("/".to_string());
        }

        let mut buf = [0u16; 2];
        let mut escaped_units = String::new();
        for unit in ch.encode_utf16(&mut buf) {
            escaped_units.push_str(&unicode_escape_pattern(*unit));
        }
        alternatives.insert(escaped_units);

        if let Some(short) = match ch {
            '"' => Some("\\\""),
            '\\' => Some("\\\\"),
            '/' => Some("\\/"),
            '\u{08}' => Some("\\b"),
            '\u{0c}' => Some("\\f"),
            '\n' => Some("\\n"),
            '\r' => Some("\\r"),
            '\t' => Some("\\t"),
            _ => None,
        } {
            alternatives.insert(regex::escape(short));
        }

        parts.push(format!(
            "(?:{})",
            alternatives.into_iter().collect::<Vec<_>>().join("|")
        ));
    }
    parts.join("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_longest_first_and_skips_empty() {
        let r = Redactor::new(vec![
            "tok".to_string(),
            "tok123".to_string(),
            String::new(),
            "supersecret".to_string(),
        ]);
        assert_eq!(r.redact("tok123 and tok"), "*** and ***");
        assert_eq!(r.redact("Bearer supersecret and tok123"), "Bearer *** and ***");
        assert_eq!(r.redact("plain"), "plain");
        let empty = Redactor::new(vec![String::new()]);
        assert_eq!(empty.redact("anything"), "anything");
    }

    #[test]
    fn redacts_in_url_header_body_error_strings() {
        let r = Redactor::new(vec!["s3cr3t".to_string(), "cap_val".to_string()]);
        assert_eq!(r.redact("https://x/?token=s3cr3t"), "https://x/?token=***");
        assert_eq!(r.redact("Authorization: Bearer s3cr3t"), "Authorization: Bearer ***");
        assert_eq!(r.redact("{\"v\":\"cap_val\"}"), "{\"v\":\"***\"}");
        assert_eq!(r.redact("error: cap_val failed"), "error: *** failed");
    }

    #[test]
    fn redacts_percent_encoded_and_json_escaped_variants() {
        let secret = "pa ss\"q\\w";
        let r = Redactor::new(vec![secret.to_string()]);
        assert_eq!(r.redact("?t=pa%20ss%22q\\w"), "?t=***");
        assert_eq!(r.redact("?t=pa+ss"), "?t=pa+ss");
        assert_eq!(r.redact("{\"seen\":\"pa ss\\\"q\\\\w\"}"), "{\"seen\":\"***\"}");
        assert_eq!(r.redact("{\"seen\":\"pa%20ss%22q\\w\"}"), "{\"seen\":\"***\"}");
        assert_eq!(r.redact("https://x/pa%20ss%22q%5Cw"), "https://x/***");
        assert_eq!(r.redact("https://x/p/pa%20ss%22q/w"), "https://x/p/***");
        let apostrophe = Redactor::new(vec!["pass word's".to_string()]);
        assert_eq!(apostrophe.redact("https://x/p/pass%20word's"), "https://x/p/***");
        assert_eq!(apostrophe.redact("https://x/?q=pass%20word%27s"), "https://x/?q=***");
    }

    #[test]
    fn redacts_alternate_json_escapes_and_lowercase_percent_escapes() {
        let r = Redactor::new(vec![
            "abc/def".to_string(),
            "päss".to_string(),
            "a<b&c".to_string(),
            "a+b".to_string(),
            "x=y'z".to_string(),
        ]);
        assert_eq!(r.redact("{\"t\":\"abc\\/def\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"p\\u00e4ss\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"p\\u00E4ss\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"a\\u003cb\\u0026c\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"a\\u002Bb\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"x\\u003dy\\u0027z\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("?t=abc%2fdef"), "?t=***");
        assert_eq!(r.redact("?t=p%c3%a4ss"), "?t=***");
    }

    #[test]
    fn redacts_per_character_json_escape_subsets_and_component_percent_forms() {
        let r = Redactor::new(vec![
            "pa ss\"q\\w".to_string(),
            "a`b".to_string(),
            "a=b'c".to_string(),
            "a=b<c".to_string(),
            "a=b&c".to_string(),
            "pa ss@!w".to_string(),
        ]);
        assert_eq!(r.redact("{\"x\":\"pa ss\\u0022q\\\\w\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a\\u0060b\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u0027c\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u003cc\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u003Cc\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u0026c\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("?q=pa%20ss%40!w"), "?q=***");
    }

    #[test]
    fn replacement_marker_is_not_reprocessed_and_unicode_ok() {
        let r = Redactor::new(vec!["*".to_string(), "é".to_string()]);
        assert_eq!(r.redact("a*é"), "a******");
    }
}

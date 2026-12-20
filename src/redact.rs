use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Known-value redactor: replaces known secrets and captured values with `***`,
/// longest value first, skipping empty values.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    values: Vec<String>,
}

impl Redactor {
    pub fn new(values: impl IntoIterator<Item = String>) -> Self {
        let unique: BTreeSet<String> = values
            .into_iter()
            .flat_map(|v| redaction_variants(&v))
            .filter(|v| !v.is_empty())
            .collect();
        let mut values: Vec<String> = unique.into_iter().collect();
        values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        Self { values }
    }

    pub fn redact(&self, input: &str) -> String {
        if self.values.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while !rest.is_empty() {
            if let Some(v) = self.values.iter().find(|v| rest.starts_with(v.as_str())) {
                out.push_str("***");
                rest = &rest[v.len()..];
            } else {
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                rest = &rest[ch.len_utf8()..];
            }
        }
        out
    }
}

enum PercentMode {
    /// Percent-encode everything outside RFC 3986 unreserved characters.
    Full,
    /// Characters the URL parser percent-encodes in a special-scheme query.
    Query,
    /// Characters the URL parser percent-encodes in a special-scheme path;
    /// a backslash is treated as a path delimiter and normalizes to `/`.
    Path,
}

fn add_variant(out: &mut BTreeSet<String>, value: String) {
    if !value.is_empty() {
        out.insert(value);
    }
}

fn push_unicode_escape(out: &mut String, unit: u32, uppercase: bool) {
    if uppercase {
        let _ = write!(out, "\\u{:04X}", unit);
    } else {
        let _ = write!(out, "\\u{:04x}", unit);
    }
}

fn json_escape_variant(
    value: &str,
    escape_slash: bool,
    escape_non_ascii: bool,
    escape_tags: bool,
    uppercase_hex: bool,
) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '/' if escape_slash => out.push_str("\\/"),
            '<' | '>' | '&' | '\'' | '=' | '+' if escape_tags => {
                push_unicode_escape(&mut out, ch as u32, uppercase_hex);
            }
            '\u{2028}' | '\u{2029}' if escape_tags => {
                push_unicode_escape(&mut out, ch as u32, uppercase_hex);
            }
            c if (c as u32) < 0x20 => {
                push_unicode_escape(&mut out, c as u32, uppercase_hex);
            }
            c if escape_non_ascii && !c.is_ascii() => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    push_unicode_escape(&mut out, *unit as u32, uppercase_hex);
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn json_variants(value: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for escape_slash in [false, true] {
        for escape_non_ascii in [false, true] {
            for escape_tags in [false, true] {
                for uppercase_hex in [false, true] {
                    out.insert(json_escape_variant(
                        value,
                        escape_slash,
                        escape_non_ascii,
                        escape_tags,
                        uppercase_hex,
                    ));
                }
            }
        }
    }
    out
}

fn percent_encode(value: &str, mode: PercentMode) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if matches!(mode, PercentMode::Path) && byte == b'\\' {
            out.push('/');
            continue;
        }
        let encode = match mode {
            PercentMode::Full => {
                !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
            }
            PercentMode::Query => {
                byte <= 0x20
                    || byte >= 0x7F
                    || matches!(byte, b'"' | b'\'' | b'#' | b'<' | b'>')
            }
            PercentMode::Path => {
                byte <= 0x20
                    || byte >= 0x7F
                    || matches!(byte, b'"' | b'#' | b'<' | b'>' | b'?' | b'^' | b'`' | b'{' | b'}')
            }
        };
        if encode {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        } else {
            out.push(byte as char);
        }
    }
    out
}

fn lowercase_percent(encoded: &str) -> String {
    debug_assert!(encoded.is_ascii());
    let bytes = encoded.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push(bytes[i + 1].to_ascii_lowercase() as char);
            out.push(bytes[i + 2].to_ascii_lowercase() as char);
            i += 3;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Raw value, URL-percent-encoded forms (either hex case), JSON-string-escaped forms
/// (including alternate encoder escapes), and combinations, so a known value is caught
/// however a URL, JSON body, or error echoes it.
fn redaction_variants(value: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut sources = json_variants(value);
    sources.insert(value.to_string());
    for source in &sources {
        add_variant(&mut out, source.clone());
        for mode in [PercentMode::Full, PercentMode::Query, PercentMode::Path] {
            let encoded = percent_encode(source, mode);
            if encoded == source.as_str() {
                continue;
            }
            let lower = lowercase_percent(&encoded);
            let forms = if lower == encoded {
                vec![encoded]
            } else {
                vec![encoded, lower]
            };
            for form in forms {
                add_variant(&mut out, form.clone());
                for json in json_variants(&form) {
                    add_variant(&mut out, json);
                }
            }
        }
    }
    out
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
    fn replacement_marker_is_not_reprocessed_and_unicode_ok() {
        let r = Redactor::new(vec!["*".to_string(), "é".to_string()]);
        assert_eq!(r.redact("a*é"), "a******");
    }
}

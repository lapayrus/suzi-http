use std::collections::BTreeSet;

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

fn add_variant(out: &mut Vec<String>, value: String) {
    if !value.is_empty() && !out.contains(&value) {
        out.push(value);
    }
}

fn json_escaped(value: &str) -> String {
    serde_json::to_string(value)
        .ok()
        .and_then(|quoted| {
            quoted
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .map(str::to_string)
        })
        .unwrap_or_else(|| value.to_string())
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

/// Raw value, URL-percent-encoded forms, JSON-string-escaped forms, and combinations,
/// so a known value is caught however a URL, JSON body, or error echoes it.
fn redaction_variants(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    add_variant(&mut out, value.to_string());
    let json = json_escaped(value);
    add_variant(&mut out, json.clone());
    for source in [value.to_string(), json] {
        for mode in [PercentMode::Full, PercentMode::Query, PercentMode::Path] {
            let encoded = percent_encode(&source, mode);
            if encoded == source {
                continue;
            }
            add_variant(&mut out, encoded.clone());
            add_variant(&mut out, json_escaped(&encoded));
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
    fn replacement_marker_is_not_reprocessed_and_unicode_ok() {
        let r = Redactor::new(vec!["*".to_string(), "é".to_string()]);
        assert_eq!(r.redact("a*é"), "a******");
    }
}

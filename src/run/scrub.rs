//! Placeholders that stand in for known secrets and captured values in recorded fixtures.

use std::collections::{BTreeMap, BTreeSet};

use encoding_rs::WINDOWS_1252;
use serde_json::Value;

use super::assertions::render_json_value;
use super::charset::rewrite_encoded;
use crate::redact::{Redactor, is_canonical_uuid, percent_decode};

/// Shorter values are only replaced when they are secrets: a captured `1` or `true` is everywhere.
pub(super) const MIN_LEARNED_CHARS: usize = 6;
/// Attempts to find a placeholder that does not itself contain a known value.
const MAX_CANDIDATES: usize = 100;
/// Replacing one value can bring the parts of another together.
const MAX_PASSES: usize = 3;
const COOKIE_ATTRIBUTES: &[&str] = &[
    "domain",
    "expires",
    "httponly",
    "max-age",
    "partitioned",
    "path",
    "priority",
    "samesite",
    "secure",
];

/// Replaces known values, giving each one the same placeholder everywhere.
///
/// Placeholders are numbered in the order values are first met, so they say nothing about the
/// value except its length and, for numbers, UUIDs, URLs, and JWTs, its kind.
pub(super) struct Scrubber {
    values: Vec<String>,
    /// What each value is a spelling of; values with the same key share a placeholder.
    keys: Vec<String>,
    trimmed: Vec<String>,
    reserved: BTreeSet<String>,
    redactor: Redactor,
    placeholders: BTreeMap<String, String>,
    next: usize,
}

impl Scrubber {
    /// `secrets` are replaced whatever their length, `learned` values from six characters on.
    pub(super) fn new(learned: &BTreeSet<String>, secrets: &BTreeSet<String>) -> Self {
        let mut values: BTreeSet<String> = secrets.clone();
        for value in learned.iter().chain(secrets) {
            match json_container(value) {
                // Replacing a captured object as a whole would break the JSON around it.
                Some(container) => collect_leaves(&container, &mut values),
                None => insert_learned(value, &mut values),
            }
        }
        values.retain(|value| !value.trim().is_empty());
        let values: Vec<String> = values
            .iter()
            .filter(|value| !is_wrapper(value, &values))
            .cloned()
            .collect();
        // Host names are also known in lowercase.
        let originals: BTreeMap<String, &String> = values
            .iter()
            .map(|value| (value.to_lowercase(), value))
            .filter(|(lower, value)| lower != *value)
            .collect();
        let keys: Vec<String> = values
            .iter()
            .map(|value| {
                let original = originals.get(value).copied().unwrap_or(value).trim();
                percent_decode(original).unwrap_or_else(|| original.to_string())
            })
            .collect();
        let trimmed = values
            .iter()
            .map(|value| value.trim().to_string())
            .collect();
        Self {
            redactor: Redactor::new(values.iter().cloned()),
            values,
            keys,
            trimmed,
            reserved: BTreeSet::new(),
            placeholders: BTreeMap::new(),
            next: 1,
        }
    }

    /// The redactor for the values this replaces.
    pub(super) fn into_redactor(self) -> Redactor {
        self.redactor
    }

    pub(super) fn set_reserved(&mut self, reserved: BTreeSet<String>) {
        self.reserved = reserved;
    }

    /// A placeholder for a contextual field value, keeping its JSON kind and length.
    pub(super) fn contextual_placeholder(
        &mut self,
        value: &str,
        used: &mut BTreeSet<String>,
    ) -> String {
        let trimmed = value.trim();
        let key = percent_decode(trimmed).unwrap_or_else(|| trimmed.to_string());
        if let Some(placeholder) = self.placeholders.get(&key).cloned()
            && !self.reserved.contains(placeholder.as_str())
        {
            used.insert(placeholder.clone());
            return placeholder;
        }
        let numbered = (self.next..self.next + MAX_CANDIDATES)
            .map(|number| (number, placeholder_like(&key, number)))
            .find(|(_, candidate)| {
                self.redactor.redact(candidate) == *candidate
                    && !used.contains(candidate)
                    && !self.reserved.contains(candidate.as_str())
                    && candidate != &key
                    && candidate != trimmed
            });
        let placeholder = match numbered {
            Some((number, candidate)) => {
                self.next = number + 1;
                candidate
            }
            None => "***".to_string(),
        };
        self.placeholders.insert(key, placeholder.clone());
        used.insert(placeholder.clone());
        placeholder
    }

    /// Replace every known value in `text`, adding what was written instead to `used`.
    pub(super) fn text(&mut self, text: &str, used: &mut BTreeSet<String>) -> String {
        let mut out = self.pass(text, used);
        for _ in 1..MAX_PASSES {
            if self.is_clean(&out) {
                break;
            }
            out = self.pass(&out, used);
        }
        out
    }

    /// Replace every known value in a body, keeping its encoding. `None` means that the body is
    /// binary, where a compressed or encoded value cannot be ruled out.
    pub(super) fn body(
        &mut self,
        raw: &[u8],
        headers: &BTreeMap<String, String>,
        used: &mut BTreeSet<String>,
    ) -> Option<Vec<u8>> {
        let values = std::mem::take(&mut self.values);
        let mut binary = false;
        let encoded = rewrite_encoded(raw, headers, &values, |text| {
            binary = has_binary_characters(text);
            self.text(text, used)
        });
        self.values = values;
        if let Some(out) = encoded {
            let clean = !binary && self.is_clean(&String::from_utf8_lossy(&out));
            return clean.then_some(out);
        }
        if let Ok(text) = std::str::from_utf8(raw) {
            return Some(self.text(text, used).into_bytes());
        }
        let compressed = headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-encoding")
                && !value.trim().eq_ignore_ascii_case("identity")
        });
        if compressed || has_binary_characters(&String::from_utf8_lossy(raw)) {
            return None;
        }
        // Text with stray bytes: look at its UTF-8 parts, then at every byte as one character.
        let mut out = Vec::with_capacity(raw.len());
        for chunk in raw.utf8_chunks() {
            out.extend_from_slice(self.text(chunk.valid(), used).as_bytes());
            out.extend_from_slice(chunk.invalid());
        }
        let (text, _) = WINDOWS_1252.decode_without_bom_handling(&out);
        let text = self.text(&text, used);
        Some(WINDOWS_1252.encode(&text).0.into_owned())
    }

    /// Replace known values in a URL so that it stays a URL.
    pub(super) fn url(&mut self, url: &str, used: &mut BTreeSet<String>) -> String {
        let out = self.text(url, used);
        if url::Url::parse(&out).is_ok() {
            return out;
        }
        match url::Url::parse(url) {
            Ok(parsed) => {
                let target = self.text(&parsed[url::Position::BeforePath..], used);
                format!("http://redacted.invalid/{}", target.trim_start_matches('/'))
            }
            Err(_) => out,
        }
    }

    fn is_clean(&self, text: &str) -> bool {
        self.redactor.redact(text) == text
    }

    fn pass(&mut self, text: &str, used: &mut BTreeSet<String>) -> String {
        let redactor = std::mem::take(&mut self.redactor);
        let out = redactor.replace(text, |found| {
            let written = found.encode(&self.placeholder(found.source, &redactor));
            used.insert(written.clone());
            written
        });
        self.redactor = redactor;
        out
    }

    fn placeholder(&mut self, source: usize, redactor: &Redactor) -> String {
        let key = &self.keys[source];
        let original = &self.trimmed[source];
        if let Some(placeholder) = self.placeholders.get(key).cloned()
            && !self.reserved.contains(placeholder.as_str())
        {
            return placeholder;
        }
        let numbered = (self.next..self.next + MAX_CANDIDATES)
            .map(|number| (number, placeholder_like(key, number)))
            .find(|(_, candidate)| {
                redactor.redact(candidate) == *candidate
                    && !self.reserved.contains(candidate.as_str())
                    && candidate.as_str() != key.as_str()
                    && candidate.as_str() != original.as_str()
            });
        let placeholder = match numbered {
            Some((number, candidate)) => {
                self.next = number + 1;
                candidate
            }
            // A one-letter secret can be part of every placeholder.
            None => "***".to_string(),
        };
        self.placeholders.insert(key.clone(), placeholder.clone());
        placeholder
    }
}

fn insert_learned(value: &str, values: &mut BTreeSet<String>) {
    if value.chars().count() >= MIN_LEARNED_CHARS && value.chars().any(char::is_alphanumeric) {
        values.insert(value.to_string());
    }
}

fn json_container(value: &str) -> Option<Value> {
    if !value.trim_start().starts_with(['{', '[']) {
        return None;
    }
    serde_json::from_str(value).ok()
}

fn collect_leaves(value: &Value, values: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => fields
            .values()
            .for_each(|item| collect_leaves(item, values)),
        Value::Array(items) => items.iter().for_each(|item| collect_leaves(item, values)),
        scalar => insert_learned(&render_json_value(scalar), values),
    }
}

/// Whether `value` only adds punctuation or fixed words to another known value, which is then
/// replaced inside it: `Bearer <token>`, a quoted cookie, or a whole `Set-Cookie` header.
fn is_wrapper(value: &str, values: &BTreeSet<String>) -> bool {
    let trimmed = value.trim();
    let unquoted = trimmed.trim_matches('"');
    if unquoted != trimmed && values.contains(unquoted) {
        return true;
    }
    if let Some((scheme, token)) = trimmed.split_once(' ')
        && ["basic", "bearer", "token", "apikey"].contains(&scheme.to_ascii_lowercase().as_str())
        && values.contains(token.trim())
    {
        return true;
    }
    let mut parts = trimmed.split(';');
    let cookie = parts.next().and_then(|pair| pair.split_once('='));
    let Some((_, cookie)) = cookie.filter(|_| trimmed.contains(';')) else {
        return false;
    };
    values.contains(cookie.trim())
        && parts.all(|part| {
            let name = part.split('=').next().unwrap_or_default().trim();
            COOKIE_ATTRIBUTES.contains(&name.to_ascii_lowercase().as_str())
        })
}

/// Control characters that text does not use; NUL alone marks nearly every binary format.
fn has_binary_characters(text: &str) -> bool {
    text.chars()
        .any(|ch| ch < ' ' && !matches!(ch, '\t' | '\n' | '\r' | '\x0c' | '\x1b'))
}

/// An obviously fake value of the same kind, and of the same length when that is long enough.
fn placeholder_like(value: &str, number: usize) -> String {
    let count = value.chars().count();
    let is_number = value.bytes().all(|byte| byte.is_ascii_digit())
        || serde_json::from_str::<Value>(value).is_ok_and(|value| value.is_number());
    if is_number {
        return number_like(value, number);
    }
    if is_canonical_uuid(value) {
        return format!("00000000-0000-4000-8000-{number:012}");
    }
    for scheme in ["https://", "http://"] {
        if value.starts_with(scheme) {
            let slash = if value.ends_with('/') { "/" } else { "" };
            return format!("{scheme}redacted{number}.invalid{slash}");
        }
    }
    let parts: Vec<&str> = value.split('.').collect();
    if value.starts_with("eyJ") && parts.len() == 3 {
        let filler = |part: &str| "x".repeat(part.chars().count());
        let head = format!("eyJREDACTED{number}");
        let width = parts[0].chars().count();
        return format!("{head:x<width$}.{}.{}", filler(parts[1]), filler(parts[2]));
    }
    let head = format!("REDACTED{number}");
    format!("{head:x<count$}")
}

/// Keep the sign, point, and exponent mark of a number and replace its digits: `1000…<number>`.
fn number_like(value: &str, number: usize) -> String {
    let count = value.bytes().filter(u8::is_ascii_digit).count();
    let digits = format!("1{number:0width$}", width = count.saturating_sub(1));
    // Digits that do not fit go in front.
    let (surplus, digits) = digits.split_at(digits.len() - count);
    let mut digits = digits.chars();
    let mut out = String::new();
    for ch in value.chars() {
        if !ch.is_ascii_digit() {
            out.push(ch);
            continue;
        }
        if digits.as_str().len() == count {
            out.push_str(surplus);
        }
        out.extend(digits.next());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn scrubber(learned: &[&str], secrets: &[&str]) -> Scrubber {
        Scrubber::new(&set(learned), &set(secrets))
    }

    fn scrub(scrubber: &mut Scrubber, text: &str) -> String {
        scrubber.text(text, &mut BTreeSet::new())
    }

    #[test]
    fn placeholders_never_repeat_the_original_value() {
        let mut state = scrubber(&[], &[]);
        let used = &mut BTreeSet::new();
        let placeholder = state.contextual_placeholder("1001", used);
        assert_eq!(placeholder, "1002");
        assert_ne!(placeholder, "1001");
        let mut state = scrubber(&[], &[]);
        state.set_reserved(BTreeSet::from(["1002".to_string()]));
        let placeholder = state.contextual_placeholder("1001", used);
        assert_ne!(placeholder, "1002");
        assert_eq!(placeholder, "1003");

        let mut state = scrubber(&[], &["%31%30%30%31"]);
        let redactor = Redactor::new(state.values.iter().cloned());
        let placeholder = state.placeholder(0, &redactor);
        assert_ne!(placeholder, "1001");
    }

    #[test]
    fn placeholders_keep_kind_and_length_and_never_depend_on_the_value() {
        for (value, expected) in [
            ("hunter2-hunter2", "REDACTED7xxxxxx"),
            ("pw", "REDACTED7"),
            ("123456", "100007"),
            ("007", "107"),
            ("5", "17"),
            ("-1234.50", "-1000.07"),
            (
                "123e4567-e89b-12d3-a456-426614174000",
                "00000000-0000-4000-8000-000000000007",
            ),
            ("https://hooks.example/T0/B0", "https://redacted7.invalid"),
            ("eyJhbGciOiJIUzI1.abcde.fgh", "eyJREDACTED7xxxx.xxxxx.xxx"),
        ] {
            assert_eq!(placeholder_like(value, 7), expected);
            let other: String = value
                .chars()
                .map(|ch| if ch == '2' { '3' } else { ch })
                .collect();
            assert_eq!(placeholder_like(&other, 7), expected);
        }
        // Numbers that do not fit stay distinct and stay numbers.
        assert_eq!(number_like("12", 345), "1345");
        assert_eq!(number_like("-1.2", 345), "-134.5");
    }

    #[test]
    fn one_value_has_one_placeholder_in_every_spelling() {
        let mut scrubber = scrubber(&["tok/en+value=1", "tok%2Fen%2Bvalue%3D1"], &[]);
        let placeholder = "REDACTED1xxxxx";
        for (text, expected) in [
            ("a=tok/en+value=1;", format!("a={placeholder};")),
            ("a=tok%2Fen%2Bvalue%3D1&b", format!("a={placeholder}&b")),
            (r#""tok\/en+value=1""#, format!("\"{placeholder}\"")),
            (
                "<dG9rL2VuK3ZhbHVlPTE=>",
                "<UkVEQUNURUQxeHh4eHg=>".to_string(),
            ),
            (
                "<746f6b2f656e2b76616c75653d31>",
                "<52454441435445443178787878 78>".replace(' ', ""),
            ),
        ] {
            assert_eq!(scrub(&mut scrubber, text), expected, "{text}");
        }
    }

    #[test]
    fn values_inside_base64_leave_a_decodable_payload() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        for user in ["a", "ab", "abc", "abcd"] {
            for password in ["hunter2-pass", "hunter2-passw", "hunter2-passwo"] {
                let mut scrubber = scrubber(&[], &[password]);
                let payload = STANDARD.encode(format!("{user}:{password}"));
                let out = scrub(&mut scrubber, &payload);
                assert_eq!(out.len(), payload.len());
                let decoded = STANDARD.decode(&out).unwrap();
                assert!(!String::from_utf8_lossy(&decoded).contains("hunter2"));
            }
        }
    }

    #[test]
    fn short_learned_values_stay_and_short_secrets_do_not() {
        let mut scrubber = scrubber(&["1", "true", "user", "482913"], &["9x7"]);
        assert_eq!(
            scrub(
                &mut scrubber,
                r#"{"user":true,"n":1,"otp":482913,"cvv":"9x7"}"#
            ),
            r#"{"user":true,"n":1,"otp":100001,"cvv":"REDACTED2"}"#
        );
        // No placeholder can avoid this value, and the marker must not contain it either.
        let mut scrubber = self::scrubber(&[], &["E"]);
        assert_eq!(scrub(&mut scrubber, "xEx"), "x***x");
    }

    #[test]
    fn captured_objects_and_wrapped_tokens_keep_their_structure() {
        let object = r#"{"id":1234567,"name":"Dummy Name","on":true}"#;
        let mut scrubber = scrubber(
            &[
                object,
                "token-value-1",
                "Bearer token-value-1",
                "sid=token-value-1; Path=/; HttpOnly",
            ],
            &[],
        );
        assert_eq!(
            scrub(&mut scrubber, &format!(r#"{{"user":{object}}}"#)),
            r#"{"user":{"id":1000001,"name":"REDACTED2x","on":true}}"#
        );
        assert_eq!(
            scrub(
                &mut scrubber,
                "Bearer token-value-1 sid=token-value-1; Path=/; HttpOnly"
            ),
            "Bearer REDACTED3xxxx sid=REDACTED3xxxx; Path=/; HttpOnly"
        );
        // Another cookie in the same value is not a fixed word.
        assert!(!is_wrapper(
            "sid=token-value-1; other=secret",
            &set(&["token-value-1"])
        ));
    }

    #[test]
    fn urls_stay_urls() {
        let mut used = BTreeSet::new();
        let mut scrubber = scrubber(&[], &["https://api.example/base/", "tps://ot"]);
        assert_eq!(
            scrubber.url("https://api.example/base/v1?x=1", &mut used),
            "https://redacted1.invalid/v1?x=1"
        );
        assert_eq!(
            scrubber.url("https://other.example/v1?x=1", &mut used),
            "http://redacted.invalid/v1?x=1"
        );
    }

    #[test]
    fn bodies_keep_their_encoding_and_binary_is_refused() {
        let mut used = BTreeSet::new();
        let mut scrubber = scrubber(&[], &["pässword-1"]);
        let none = BTreeMap::new();
        for (raw, expected) in [
            (
                "é pässword-1".as_bytes().to_vec(),
                Some("é REDACTED1x".as_bytes().to_vec()),
            ),
            (
                b"\xe9 p\xe4ssword-1".to_vec(),
                Some(b"\xe9 REDACTED1x".to_vec()),
            ),
            (
                [b"\xe9 ", "pässword-1".as_bytes()].concat(),
                Some(b"\xe9 REDACTED1x".to_vec()),
            ),
            (b"\x1f\x8b\x08\x00\xff".to_vec(), None),
        ] {
            assert_eq!(scrubber.body(&raw, &none, &mut used), expected);
        }
        let headers =
            BTreeMap::from([("content-type".into(), "text/plain; charset=latin1".into())]);
        assert_eq!(
            scrubber.body(b"\x1f\x8b\x08\x00\xff", &headers, &mut used),
            None
        );
        let headers = BTreeMap::from([("content-encoding".into(), "zstd".into())]);
        assert_eq!(scrubber.body(b"\xe9 abc", &headers, &mut used), None);
    }
}

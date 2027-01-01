//! Redirect policy helpers for requests that carry credentials or captured values.

use std::collections::BTreeSet;

use crate::session::SessionCookieJar;
use reqwest::blocking::Response;
use url::Url;

pub(super) fn same_origin(left: &Url, right: &Url) -> bool {
    left.origin() == right.origin()
}

pub(super) fn followed_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

pub(super) fn redirect_target(response: &Response) -> Option<Url> {
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)?
        .to_str()
        .ok()?;
    response.url().join(location).ok()
}

fn remove_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(header, _)| !header.eq_ignore_ascii_case(name));
}

fn drop_payload_headers(headers: &mut Vec<(String, String)>) {
    for header in [
        "content-type",
        "content-length",
        "content-encoding",
        "transfer-encoding",
    ] {
        remove_header(headers, header);
    }
}

/// Update `method`, `headers`, and `body` for a redirect from `previous` to `next`, as a browser
/// and reqwest do: 301/302 turn POST into GET, 303 turns anything but HEAD into GET, and
/// cross-origin redirects drop authentication and cookie headers.
pub(super) fn apply_redirect(
    status: u16,
    previous: &Url,
    next: &Url,
    method: &mut String,
    headers: &mut Vec<(String, String)>,
    body: &mut Option<Vec<u8>>,
) {
    match status {
        301 | 302 if method.eq_ignore_ascii_case("POST") => {
            *method = "GET".to_string();
            *body = None;
            drop_payload_headers(headers);
        }
        303 => {
            if !method.eq_ignore_ascii_case("HEAD") {
                *method = "GET".to_string();
            }
            *body = None;
            drop_payload_headers(headers);
        }
        _ => {}
    }
    if !same_origin(previous, next) {
        for header in [
            "authorization",
            "cookie",
            "cookie2",
            "proxy-authorization",
            "www-authenticate",
        ] {
            remove_header(headers, header);
        }
    }
}

/// True when a stored cookie would be attached to the request or its redirect target.
pub(super) fn redirect_carries_cookies(
    cookie_jar: &SessionCookieJar,
    previous: &Url,
    next: &Url,
) -> bool {
    cookie_jar.has_cookies_for(previous) || cookie_jar.has_cookies_for(next)
}

#[cfg(test)]
fn origin_label(url: &Url) -> String {
    crate::policy::origin_label(url)
}

const MIN_BOUNDED_LITERAL_LEN: usize = 6;

fn push_needles_with_percent_decoding(needles: &mut Vec<String>, value: &str) {
    if value.is_empty() || value.chars().all(|ch| ch == '*') {
        return;
    }
    let mut current = value.to_string();
    for _ in 0..3 {
        let lower = current.to_ascii_lowercase();
        if !lower.is_empty() {
            needles.push(lower);
        }
        let Some(decoded) = crate::redact::percent_decode(&current) else {
            break;
        };
        if decoded == current {
            break;
        }
        current = decoded;
    }
}

/// Redact known values from rendered text, matching case-insensitively without adding short
/// lowercase strings to the run's global known values. Host parsing lowercases hostnames.
pub(super) fn redact_known_case_insensitive(text: &str, known_values: &BTreeSet<String>) -> String {
    let mut needles = Vec::new();
    for value in known_values {
        push_needles_with_percent_decoding(&mut needles, value);
    }
    needles.sort_by_key(|needle| std::cmp::Reverse(needle.len()));
    needles.dedup();
    let mut redacted = text.to_string();
    for needle in &needles {
        redacted = if needle.len() < MIN_BOUNDED_LITERAL_LEN {
            replace_case_insensitive_bounded(&redacted, needle)
        } else {
            replace_case_insensitive(&redacted, needle)
        };
    }
    redacted
}

/// Redact only the attacker-controlled blocked-redirect origin, leaving the static hint prose intact.
pub(super) fn redact_blocked_error_message(
    error: &str,
    known_values: &BTreeSet<String>,
    literals: &BTreeSet<String>,
) -> String {
    const PREFIX: &str = "blocked redirect to `";
    let Some(start) = error.find(PREFIX) else {
        return error.to_string();
    };
    let origin_start = start + PREFIX.len();
    let Some(relative_end) = error[origin_start..].find("` because ") else {
        return error.to_string();
    };
    let origin_end = origin_start + relative_end;
    let redacted = redact_blocked_origin(&error[origin_start..origin_end], known_values, literals);
    let mut out = String::with_capacity(error.len());
    out.push_str(&error[..origin_start]);
    out.push_str(&redacted);
    out.push_str(&error[origin_end..]);
    out
}

/// Redact literal sensitive values from blocked-redirect origins, allowing over-redaction inside
/// the attacker-controlled origin label so embedded short values are still hidden.
pub(super) fn redact_blocked_origin(
    text: &str,
    known_values: &BTreeSet<String>,
    literals: &BTreeSet<String>,
) -> String {
    let mut needles = Vec::new();
    for value in known_values.iter().chain(literals.iter()) {
        push_needles_with_percent_decoding(&mut needles, value);
    }
    needles.sort_by_key(|needle| std::cmp::Reverse(needle.len()));
    needles.dedup();
    let mut result = text.to_string();
    for needle in &needles {
        result = replace_case_insensitive(&result, needle);
    }
    result
}

/// Redact a policy refusal by redacting only its quoted origin, like blocked redirects.
pub(super) fn redact_refused_error_message(
    error: &str,
    known_values: &BTreeSet<String>,
    literals: &BTreeSet<String>,
) -> String {
    if let Some(marker) = error.find(" to `") {
        let origin_start = marker + 5;
        if let Some(relative_end) = error[origin_start..].find("`: ") {
            let origin_end = origin_start + relative_end;
            let redacted =
                redact_blocked_origin(&error[origin_start..origin_end], known_values, literals);
            let mut out = String::with_capacity(error.len());
            out.push_str(&error[..origin_start]);
            out.push_str(&redacted);
            out.push_str(&error[origin_end..]);
            return out;
        }
    }
    redact_origin_with_literals(error, known_values, literals)
}

/// Redact literal sensitive values from attacker-controlled origins or URLs, using boundaries for
/// short values so single characters do not rewrite unrelated text.
pub(super) fn redact_origin_with_literals(
    text: &str,
    known_values: &BTreeSet<String>,
    literals: &BTreeSet<String>,
) -> String {
    let redacted = redact_known_case_insensitive(text, known_values);
    let mut needles = Vec::new();
    for value in literals {
        push_needles_with_percent_decoding(&mut needles, value);
    }
    needles.sort_by_key(|needle| std::cmp::Reverse(needle.len()));
    needles.dedup();
    let mut result = redacted;
    for needle in &needles {
        result = replace_case_insensitive_bounded(&result, needle);
    }
    result
}

fn replace_case_insensitive_bounded(haystack: &str, needle_lower: &str) -> String {
    let lower = haystack.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut last = 0;
    let mut pos = 0;
    while let Some(offset) = lower[pos..].find(needle_lower) {
        let start = pos + offset;
        let end = start + needle_lower.len();
        let boundary_before = start == 0 || !lower.as_bytes()[start - 1].is_ascii_alphanumeric();
        let boundary_after = end == lower.len() || !lower.as_bytes()[end].is_ascii_alphanumeric();
        if boundary_before && boundary_after {
            out.push_str(&haystack[last..start]);
            out.push_str("***");
            last = end;
            pos = end;
        } else {
            pos = start + needle_lower.len().min(1);
        }
    }
    if last == 0 {
        return haystack.to_string();
    }
    out.push_str(&haystack[last..]);
    out
}

fn replace_case_insensitive(haystack: &str, needle_lower: &str) -> String {
    let lower = haystack.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut last = 0;
    let mut pos = 0;
    while let Some(offset) = lower[pos..].find(needle_lower) {
        let start = pos + offset;
        out.push_str(&haystack[last..start]);
        out.push_str("***");
        last = start + needle_lower.len();
        pos = last;
    }
    if last == 0 {
        return haystack.to_string();
    }
    out.push_str(&haystack[last..]);
    out
}

pub(super) fn blocked_redirect_message(origin: &str) -> String {
    format!(
        "blocked redirect to `{origin}` because this request carries sensitive values or transport credentials (such as session cookies or a client certificate identity); review the request's secrets, captures, session, and client-certificate settings, or send it directly to the trusted origin"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_comparison_includes_scheme_host_and_port() {
        let base = Url::parse("https://api.example.test:8443/path?token=hidden").unwrap();
        assert!(same_origin(
            &base,
            &Url::parse("https://api.example.test:8443/next").unwrap()
        ));
        for other in [
            "http://api.example.test:8443/next",
            "https://other.example.test:8443/next",
            "https://api.example.test:9443/next",
        ] {
            assert!(!same_origin(&base, &Url::parse(other).unwrap()), "{other}");
        }
    }

    #[test]
    fn blocked_redirect_message_explains_transport_credentials() {
        let message = blocked_redirect_message("https://attacker.example:9443");
        assert!(message.contains("sensitive values or transport credentials"));
        assert!(message.contains("session cookies"));
        assert!(message.contains("client certificate identity"));
    }

    #[test]
    fn only_followed_redirect_statuses_are_blocked() {
        for status in [301, 302, 303, 307, 308] {
            assert!(followed_redirect_status(status), "{status}");
        }
        for status in [300, 304, 305, 306] {
            assert!(!followed_redirect_status(status), "{status}");
        }
    }

    #[test]
    fn origin_label_redacts_short_known_values_case_insensitively() {
        let known = BTreeSet::from(["AbC".to_string()]);
        assert_eq!(
            redact_known_case_insensitive("http://abc.attacker.invalid:9999", &known),
            "http://***.attacker.invalid:9999"
        );
    }

    #[test]
    fn origin_label_never_contains_redirect_path_or_query() {
        let url =
            Url::parse("https://user:pass@attacker.example:9443/collect?token=hidden#fragment")
                .unwrap();
        assert_eq!(origin_label(&url), "https://attacker.example:9443");
    }

    #[test]
    fn refused_and_blocked_errors_redact_percent_decoded_origins() {
        let known = BTreeSet::from(["secret%2Dvalue-71".to_string()]);
        let literals = BTreeSet::new();
        let blocked = blocked_redirect_message("http://xsecret-value-71.evil.example:9999");
        let redacted = redact_blocked_error_message(&blocked, &known, &literals);
        assert!(!redacted.contains("secret-value-71"), "{redacted}");
        assert!(redacted.contains("x***.evil.example:9999"), "{redacted}");
        let refused = "refused GET to `https://xsecret-value-71.evil.example`: secret `api` is not bound to this host; add it under [secrets.hosts] api in suzi.toml";
        let redacted = redact_refused_error_message(refused, &known, &literals);
        assert!(!redacted.contains("secret-value-71"), "{redacted}");
        assert!(redacted.contains("x***.evil.example"), "{redacted}");
    }

    #[test]
    fn refused_and_blocked_errors_redact_origins_containing_backticks() {
        let known = BTreeSet::from(["AbC".to_string()]);
        let literals = BTreeSet::new();
        let blocked = blocked_redirect_message("http://x`AbC.attacker.invalid:9999");
        let redacted = redact_blocked_error_message(&blocked, &known, &literals);
        assert!(!redacted.to_ascii_lowercase().contains("abc"), "{redacted}");
        assert!(
            redacted.contains("x`***.attacker.invalid:9999"),
            "{redacted}"
        );
        let refused = "refused POST to `http://x`AbC.attacker.invalid:9999`: secret `api` is not bound to this host; add it under [secrets.hosts] api in suzi.toml";
        let redacted = redact_refused_error_message(refused, &known, &literals);
        assert!(!redacted.to_ascii_lowercase().contains("abc"), "{redacted}");
        assert!(
            redacted.contains("x`***.attacker.invalid:9999"),
            "{redacted}"
        );
    }
}

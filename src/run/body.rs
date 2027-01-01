//! Request resolution: headers, bodies, and multipart forms.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::Value;

use super::assertions::resolve_assertions;
use super::transport::add_cookie_request_values;
use crate::parser::{
    AuthDirective, FormPart, GRPC, Request, confined_file_metadata, read_confined_file,
};
use crate::redact::{Findings, Redactor};
use crate::vars::{ResolvedValue, Vars};

pub(super) struct ResolvedRequest {
    pub(super) url: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Option<Vec<u8>>,
    pub(super) dry_body: Option<String>,
    pub(super) auth_values: Vec<String>,
    /// Names of `{{secret:NAME}}` references resolved into this request.
    pub(super) secrets: BTreeSet<String>,
    /// True when a secret, capture, or credential is sent in this request.
    pub(super) sensitive: bool,
    /// True when a non-secret sensitive value (capture, literal credential, file body, ...) is
    /// sent in this request.
    pub(super) other_sensitive: bool,
    /// Literal sensitive values for blocked-origin redaction, including values shorter than the
    /// generic-secret minimum.
    pub(super) sensitive_literals: BTreeSet<String>,
    /// The method a `GRPC` request calls; its `body` is the protobuf message.
    pub(super) grpc: Option<prost_reflect::MethodDescriptor>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyMode {
    Live,
    DryRun,
    Replay,
}

enum ResolvedFormPart {
    Field {
        name: String,
        value: String,
    },
    File {
        name: String,
        path: String,
        filename: String,
        bytes: Option<Vec<u8>>,
        size: u64,
    },
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(header, _)| header.eq_ignore_ascii_case(name))
}

fn normalize_url_escapes(value: &str) -> String {
    value
        .replace("\\/", "/")
        .replace("\\u002f", "/")
        .replace("\\u002F", "/")
        .replace("\\u003a", ":")
        .replace("\\u003A", ":")
        .replace("\\u0040", "@")
}

fn url_candidate(token: &str) -> Option<&str> {
    let token = token.trim_end_matches(['.', ':']);
    let token = token
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(token);
    let scheme_end = token.find("://")?;
    let mut start = scheme_end;
    for (index, ch) in token[..scheme_end].char_indices().rev() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.') {
            start = index;
        } else {
            break;
        }
    }
    (start < scheme_end).then_some(&token[start..])
}

fn detects_url_userinfo(
    known: &mut Findings,
    value: &str,
    literals: &mut BTreeSet<String>,
) -> bool {
    let normalized = normalize_url_escapes(value);
    let mut matched = false;
    for token in normalized.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | ';'
            )
    }) {
        if let Some(candidate) = url_candidate(token) {
            matched |=
                crate::redact::request_has_credentials(candidate, &[], None, known, literals);
        }
    }
    matched
}

const URL_PLACEHOLDER_HOST: &str = "placeholder.invalid";

fn mark_template_url_userinfo(
    raw: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let ranges = crate::parser::template_ranges(raw);
    let mut probe = String::with_capacity(raw.len() + URL_PLACEHOLDER_HOST.len() * ranges.len());
    let mut last = 0;
    for (start, end) in ranges {
        probe.push_str(&raw[last..start]);
        probe.push_str(URL_PLACEHOLDER_HOST);
        last = end;
    }
    probe.push_str(&raw[last..]);
    let probe = normalize_url_escapes(&probe);
    let mut matched = false;
    for token in probe.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | ';'
            )
    }) {
        let Some(candidate) = url_candidate(token) else {
            continue;
        };
        let Ok(url) = url::Url::parse(candidate) else {
            continue;
        };
        for part in [url.username(), url.password().unwrap_or("")] {
            for piece in part.split(URL_PLACEHOLDER_HOST) {
                if !piece.is_empty() && piece.chars().any(|ch| ch.is_ascii_alphanumeric()) {
                    record_url_piece(piece.to_string(), known, literals);
                    matched = true;
                }
            }
        }
    }
    matched
}

fn mark_literal_url_userinfo(
    raw_url: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let Some((_, after_scheme)) = raw_url.split_once("://") else {
        return false;
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let Some((userinfo, _)) = authority.split_once('@') else {
        return false;
    };
    if userinfo.is_empty() {
        return false;
    }
    let ranges = crate::parser::template_ranges(userinfo);
    let mut last = 0;
    let mut matched = false;
    for (start, end) in ranges {
        matched |= mark_userinfo_chunk(&userinfo[last..start], known, literals);
        last = end;
    }
    matched |= mark_userinfo_chunk(&userinfo[last..], known, literals);
    matched
}

fn mark_userinfo_chunk(chunk: &str, known: &mut Findings, literals: &mut BTreeSet<String>) -> bool {
    let mut matched = false;
    for part in chunk.split(':') {
        let part = part.trim();
        if !part.is_empty() && part.chars().any(|ch| ch.is_ascii_alphanumeric()) {
            record_url_piece(part.to_string(), known, literals);
            matched = true;
        }
    }
    matched
}

fn detects_credentials(
    known: &Findings,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    literals: &mut BTreeSet<String>,
) -> bool {
    let mut scratch = known.same_rules();
    crate::redact::request_has_credentials(url, headers, body, &mut scratch, literals)
}

/// Record host labels and path segments from a URL-shaped literal remainder.
fn record_url_literal_pieces(value: &str, literals: &mut BTreeSet<String>) {
    for token in value.split_whitespace() {
        let Some((_, rest)) = token.split_once("://") else {
            literals.insert(token.to_string());
            continue;
        };
        let rest = rest.split(['?', '#']).next().unwrap_or(rest);
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        let host = host
            .rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()))
            .map_or(host, |(host, _)| host);
        for label in host.split('.') {
            if !label.is_empty() && !label.chars().all(|ch| ch.is_ascii_digit()) {
                literals.insert(label.to_string());
            }
        }
        for segment in path.split('/') {
            if !segment.is_empty() && !segment.chars().all(|ch| ch.is_ascii_digit()) {
                literals.insert(segment.to_string());
            }
        }
    }
}

/// Scan the non-secret remainder of a template as a credential field and record its literal values
/// for refusal-origin redaction.
const TEMPLATE_SENTINEL: &str = "zzsuzitemplatezz";
const PLAIN_TEMPLATE_SENTINEL: &str = "zzsuziplainzz";

fn record_url_piece(piece: String, known: &mut Findings, literals: &mut BTreeSet<String>) {
    if piece.len() < 2 || piece.chars().all(|ch| ch.is_ascii_digit()) {
        return;
    }
    if piece.len() >= 6 {
        known.insert(piece.clone());
    }
    known.add_url_literal(piece.clone());
    literals.insert(piece);
}

fn record_mixed_segments(value: &str, known: &mut Findings, literals: &mut BTreeSet<String>) {
    if !value.contains(TEMPLATE_SENTINEL) {
        return;
    }
    let normalized = value.replace(PLAIN_TEMPLATE_SENTINEL, TEMPLATE_SENTINEL);
    for piece in normalized.split(TEMPLATE_SENTINEL) {
        if !piece.is_empty() {
            record_url_piece(piece.to_string(), known, literals);
        }
    }
}

fn record_adjacent_left_piece(chunk: &str, known: &mut Findings, literals: &mut BTreeSet<String>) {
    let piece = chunk
        .rsplit(|ch: char| {
            matches!(
                ch,
                '/' | '?'
                    | '&'
                    | '#'
                    | ';'
                    | ','
                    | '='
                    | ':'
                    | '.'
                    | '@'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
            )
        })
        .next()
        .unwrap_or("");
    if !piece.is_empty() {
        record_url_piece(piece.to_string(), known, literals);
    }
}

fn record_adjacent_right_piece(chunk: &str, known: &mut Findings, literals: &mut BTreeSet<String>) {
    let piece = chunk
        .split(|ch: char| {
            matches!(
                ch,
                '/' | '?'
                    | '&'
                    | '#'
                    | ';'
                    | ','
                    | '='
                    | ':'
                    | '.'
                    | '@'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
            )
        })
        .next()
        .unwrap_or("");
    if !piece.is_empty() {
        record_url_piece(piece.to_string(), known, literals);
    }
}

fn record_raw_mixed_url_pieces(
    raw: &str,
    ranges: &[(usize, usize)],
    secret_ranges: &[(usize, usize)],
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) {
    for (index, (start, end)) in ranges.iter().enumerate() {
        if !secret_ranges.contains(&(*start, *end)) {
            continue;
        }
        let left_start = if index == 0 { 0 } else { ranges[index - 1].1 };
        let right_end = if index + 1 < ranges.len() {
            ranges[index + 1].0
        } else {
            raw.len()
        };
        let left = &raw[left_start..*start];
        let right = &raw[*end..right_end];
        record_adjacent_left_piece(left, known, literals);
        record_adjacent_right_piece(right, known, literals);
        let query_key_slot = left
            .trim_end()
            .chars()
            .next_back()
            .is_some_and(|previous| matches!(previous, '?' | '&' | ';' | ','));
        if query_key_slot && let Some((_, value)) = right.split_once('=') {
            let value = value.split(['&', ';', ',', '#']).next().unwrap_or(value);
            if !value.is_empty() {
                record_url_piece(value.to_string(), known, literals);
            }
        }
    }
}

fn record_mixed_url_literal_pieces(
    raw: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) {
    let ranges = crate::parser::template_ranges(raw);
    if ranges.is_empty() {
        return;
    }
    let mut probe = String::with_capacity(raw.len() + TEMPLATE_SENTINEL.len() * ranges.len());
    let mut secret_ranges = Vec::new();
    for (start, end) in &ranges {
        if crate::vars::template_refs(&raw[*start..*end])
            .into_iter()
            .any(|(_, secret)| secret)
        {
            secret_ranges.push((*start, *end));
        }
    }
    let mut last = 0;
    for (start, end) in &ranges {
        probe.push_str(&raw[last..*start]);
        if secret_ranges.contains(&(*start, *end)) {
            probe.push_str(TEMPLATE_SENTINEL);
        } else {
            probe.push_str(PLAIN_TEMPLATE_SENTINEL);
        }
        last = *end;
    }
    probe.push_str(&raw[last..]);
    let trimmed = probe.trim();
    let prefixed = format!("https://placeholder.invalid/{trimmed}");
    let port_fixed = trimmed.replace(&format!(":{PLAIN_TEMPLATE_SENTINEL}"), ":1");
    let ipv6_fixed = trimmed.replace(&format!("[{PLAIN_TEMPLATE_SENTINEL}]"), "[::1]");
    let parsed = [
        url::Url::parse(trimmed),
        url::Url::parse(&prefixed),
        url::Url::parse(&port_fixed),
        url::Url::parse(&ipv6_fixed),
    ]
    .into_iter()
    .find_map(Result::ok);
    let Some(url) = parsed else {
        record_raw_mixed_url_pieces(raw, &ranges, &secret_ranges, known, literals);
        return;
    };
    record_mixed_segments(url.scheme(), known, literals);
    record_mixed_segments(url.username(), known, literals);
    if let Some(password) = url.password() {
        record_mixed_segments(password, known, literals);
    }
    if let Some(host) = url.host_str() {
        for label in host.split('.') {
            record_mixed_segments(label, known, literals);
        }
    }
    for segment in url.path_segments().into_iter().flatten() {
        record_mixed_segments(segment, known, literals);
    }
    if let Some(query) = url.query() {
        for pair in crate::redact::query_pairs(query) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let key_has_secret = key.contains(TEMPLATE_SENTINEL);
            let value_has_secret = value.contains(TEMPLATE_SENTINEL);
            if key_has_secret {
                record_mixed_segments(key, known, literals);
                if !value_has_secret {
                    for piece in value.split(PLAIN_TEMPLATE_SENTINEL) {
                        if !piece.is_empty() {
                            record_url_piece(piece.to_string(), known, literals);
                        }
                    }
                }
            }
            if value_has_secret {
                record_mixed_segments(value, known, literals);
            }
        }
    }
    if let Some(fragment) = url.fragment() {
        record_mixed_segments(fragment, known, literals);
    }
}

pub(super) fn record_masked_literal(
    field: &str,
    raw: &str,
    vars: &Vars<'_>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> Result<bool, String> {
    if !crate::vars::template_refs(raw)
        .into_iter()
        .any(|(_, secret)| secret)
    {
        return Ok(false);
    }
    let mut scratch = known.same_rules();
    let masked = vars.resolve_without_secrets(raw, &mut scratch)?;
    let trimmed = masked.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("Bearer")
        || trimmed.eq_ignore_ascii_case("Basic")
    {
        return Ok(false);
    }
    let _ = crate::redact::request_has_credentials(
        &masked,
        &[],
        Some(&format!("{field}={masked}")),
        &mut scratch,
        literals,
    );
    if masked.contains("://") {
        if matches!(
            field,
            "token_url" | "authorize_url" | "redirect_uri" | "value"
        ) {
            record_mixed_url_literal_pieces(raw, known, literals);
        } else {
            record_url_literal_pieces(&masked, literals);
        }
    } else {
        literals.insert(trimmed.to_string());
    }
    Ok(true)
}

/// Resolve `@auth basic` fields and register their literal credentials for `--dry-run` refusals.
pub(super) fn scan_auth_credentials(
    auth: &AuthDirective,
    vars: &Vars<'_>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) {
    let mut scratch = known.same_rules();
    let user = vars.resolve_inner(&auth.user, known).ok();
    let password = vars.resolve_inner(&auth.password, known).ok();
    for (field, raw, resolved) in [
        ("user", auth.user.as_str(), user.as_ref()),
        ("password", auth.password.as_str(), password.as_ref()),
    ] {
        if let Some(ResolvedValue { value, .. }) = resolved
            && !value.is_empty()
        {
            known.insert(value.clone());
            literals.insert(value.clone());
            let _ = crate::redact::request_has_credentials(
                value,
                &[],
                Some(&format!("{field}={value}")),
                &mut scratch,
                literals,
            );
        }
        let _ = record_masked_literal(field, raw, vars, known, literals);
    }
    if let (Some(user), Some(password)) = (&user, &password) {
        let token = STANDARD.encode(format!("{}:{}", user.value, password.value));
        known.insert(token.clone());
        literals.insert(token);
    }
}

fn multipart_name_ranges(input: &str) -> Vec<(usize, usize)> {
    const HEADER: &str = "content-disposition:";
    let mut ranges = Vec::new();
    let mut line_offset = 0usize;
    for line in input.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        let trimmed = content.trim_start();
        let leading = content.len() - trimmed.len();
        if trimmed.len() < HEADER.len()
            || !trimmed.as_bytes()[..HEADER.len()].eq_ignore_ascii_case(HEADER.as_bytes())
        {
            line_offset += line.len();
            continue;
        }
        let rest = &trimmed[HEADER.len()..];
        let base = line_offset + leading + HEADER.len();
        let bytes = rest.as_bytes();
        let mut index = 0usize;
        while index < bytes.len() {
            while index < bytes.len()
                && (bytes[index] == b';' || bytes[index].is_ascii_whitespace())
            {
                index += 1;
            }
            let key_start = index;
            while index < bytes.len() && bytes[index] != b'=' && bytes[index] != b';' {
                index += 1;
            }
            if index >= bytes.len() {
                break;
            }
            if bytes[index] == b';' {
                index += 1;
                continue;
            }
            let key = rest[key_start..index].trim();
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            let (value_start, value_end) =
                if index < bytes.len() && (bytes[index] == b'"' || bytes[index] == b'\'') {
                    let quote = bytes[index];
                    index += 1;
                    let start = index;
                    let mut escaped = false;
                    while index < bytes.len() {
                        let byte = bytes[index];
                        if escaped {
                            escaped = false;
                            index += 1;
                        } else if byte == b'\\' {
                            escaped = true;
                            index += 1;
                        } else if byte == quote {
                            break;
                        } else {
                            index += 1;
                        }
                    }
                    let end = index;
                    if index < bytes.len() {
                        index += 1;
                    }
                    (start, end)
                } else {
                    let start = index;
                    while index < bytes.len() && bytes[index] != b';' {
                        index += 1;
                    }
                    let mut end = index;
                    while end > start && bytes[end - 1].is_ascii_whitespace() {
                        end -= 1;
                    }
                    (start, end)
                };
            if key.eq_ignore_ascii_case("name") {
                ranges.push((base + value_start, base + value_end));
            }
            while index < bytes.len() && bytes[index] != b';' {
                index += 1;
            }
            if index < bytes.len() {
                index += 1;
            }
        }
        line_offset += line.len();
    }
    ranges
}

fn secret_in_key_position(input: &str, allow_multiline: bool) -> bool {
    secret_in_key_position_scoped(input, true, allow_multiline)
}

fn header_secret_in_key_position(input: &str) -> bool {
    secret_in_key_position_scoped(input, false, false)
}

fn yaml_content_type(value: &str) -> bool {
    let mime = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "application/yaml" | "application/x-yaml" | "text/yaml" | "text/x-yaml"
    )
}

fn body_is_yaml(body: &str, headers: &[(String, String)]) -> bool {
    if headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("content-type") && yaml_content_type(value))
    {
        return true;
    }
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str());
    let detected = crate::redact::detect_format(body, content_type);
    detected == crate::redact::Format::Yaml
        || (detected == crate::redact::Format::Text
            && (body.contains("\":") || body.contains("':")))
}

fn secret_in_key_position_scoped(input: &str, allow_words: bool, allow_multiline: bool) -> bool {
    let ranges = crate::parser::template_ranges(input);
    let mut quoted_result: Vec<Option<bool>> = vec![None; ranges.len()];
    let mut quote = None;
    let mut escaped = false;
    let mut quote_indices = Vec::new();
    let mut cursor = 0usize;
    for step in 0..=ranges.len() {
        let segment_end = ranges.get(step).map_or(input.len(), |(start, _)| *start);
        let mut pos = cursor;
        while pos < segment_end {
            let ch = input[pos..].chars().next().expect("non-empty slice");
            let next_pos = pos + ch.len_utf8();
            if let Some(current) = quote {
                if (ch == '\n' || ch == '\r') && !allow_multiline {
                    quote = None;
                    quote_indices.clear();
                    escaped = false;
                } else if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == current {
                    if current == '\'' && input[next_pos..].starts_with('\'') {
                        pos = next_pos + 1;
                        continue;
                    }
                    let next = input[next_pos..].chars().find(|ch| !ch.is_whitespace());
                    let is_key = matches!(next, Some(':') | Some('='));
                    for index in quote_indices.drain(..) {
                        quoted_result[index] = Some(is_key);
                    }
                    quote = None;
                    escaped = false;
                }
            } else if ch == '"'
                || (ch == '\''
                    && !input[..pos]
                        .chars()
                        .next_back()
                        .is_some_and(|previous| previous.is_alphanumeric()))
            {
                quote = Some(ch);
                escaped = false;
                quote_indices.clear();
            }
            pos = next_pos;
        }
        if let Some((_, end)) = ranges.get(step) {
            if quote.is_some() {
                quote_indices.push(step);
            }
            cursor = *end;
        }
    }
    let mut key_after_range = vec![false; ranges.len()];
    for index in (0..ranges.len()).rev() {
        if let Some(result) = quoted_result[index] {
            key_after_range[index] = result;
            continue;
        }
        let mut pos = ranges[index].1;
        let next_range = index + 1;
        let mut result = false;
        if !allow_words {
            let mut next_pos = pos;
            let mut next = None;
            for (offset, candidate) in input[pos..].char_indices() {
                if !candidate.is_whitespace() {
                    next_pos = pos + offset;
                    next = Some(candidate);
                    break;
                }
            }
            if next_range < ranges.len() && ranges[next_range].0 == next_pos {
                result = key_after_range[next_range];
            } else {
                result = matches!(next, Some(':') | Some('=') | Some('>'));
            }
            key_after_range[index] = result;
            continue;
        }
        while pos < input.len() {
            let ch = input[pos..].chars().next().expect("non-empty slice");
            if next_range < ranges.len() && ranges[next_range].0 == pos {
                result = key_after_range[next_range];
                break;
            }
            match ch {
                '=' => {
                    result = true;
                    break;
                }
                ':' => {
                    let followed = input[pos + ch.len_utf8()..].chars().next();
                    if followed.is_none_or(|next| next.is_whitespace()) {
                        result = true;
                        break;
                    }
                    pos += ch.len_utf8();
                }
                '>' => {
                    result = true;
                    break;
                }
                '"' | '\'' => {
                    let next = input[pos + ch.len_utf8()..]
                        .chars()
                        .find(|ch| !ch.is_whitespace());
                    result = matches!(next, Some(':') | Some('='));
                    break;
                }
                '/' | '?' | '&' | ';' | ',' | '}' | ']' | '<' | '{' | '[' | '\n' | '\r' => break,
                '\\' => {
                    pos += ch.len_utf8();
                    if let Some(next) = input[pos..].chars().next() {
                        pos += next.len_utf8();
                    }
                }
                _ => pos += ch.len_utf8(),
            }
        }
        key_after_range[index] = result;
    }
    let names = multipart_name_ranges(input);
    let mut name_index = 0usize;
    for (range_index, (start, end)) in ranges.iter().enumerate() {
        let secret = crate::vars::template_refs(&input[*start..*end])
            .into_iter()
            .any(|(_, secret)| secret);
        if !secret {
            continue;
        }
        while name_index < names.len() && names[name_index].1 <= *start {
            name_index += 1;
        }
        if name_index < names.len() && names[name_index].0 <= *start && *end <= names[name_index].1
        {
            return true;
        }
        if key_after_range[range_index] {
            return true;
        }
    }
    false
}

fn request_has_literal_transform(request: &Request) -> bool {
    crate::vars::has_literal_transform(&request.url_template)
        || request
            .headers
            .iter()
            .any(|(_, value)| crate::vars::has_literal_transform(value))
        || request
            .body
            .as_deref()
            .is_some_and(crate::vars::has_literal_transform)
        || request
            .directives
            .graphql_variables
            .as_deref()
            .is_some_and(crate::vars::has_literal_transform)
        || request
            .directives
            .graphql_operation
            .as_deref()
            .is_some_and(crate::vars::has_literal_transform)
        || request.directives.form.iter().any(|part| match part {
            FormPart::Field { value, .. } => crate::vars::has_literal_transform(value),
            FormPart::File { .. } => false,
        })
        || request.directives.auth.as_ref().is_some_and(|auth| {
            crate::vars::has_literal_transform(&auth.user)
                || crate::vars::has_literal_transform(&auth.password)
        })
}

pub(super) fn url_secret_in_key_position(input: &str) -> bool {
    let Some((_, rest)) = input.split_once('?') else {
        return false;
    };
    let query = rest.split('#').next().unwrap_or(rest);
    crate::redact::query_pairs(query).any(|pair| {
        let (key, _) = pair.split_once('=').unwrap_or((pair, ""));
        crate::parser::template_ranges(key)
            .into_iter()
            .any(|(start, end)| {
                crate::vars::template_refs(&key[start..end])
                    .into_iter()
                    .any(|(_, secret)| secret)
            })
    })
}

pub(super) fn url_has_literal_credentials(
    known: &mut Findings,
    url: &str,
    literals: &mut BTreeSet<String>,
) -> bool {
    detects_credentials(known, url, &[], None, literals)
        || detects_credentials(known, "", &[], Some(url), literals)
}

pub(super) fn strip_empty_sensitive_query(url_str: &str, known: &Findings) -> String {
    let Ok(mut parsed) = url::Url::parse(url_str) else {
        return url_str.to_string();
    };
    let rules = known.rules();
    let kept: Vec<String> = crate::redact::query_pairs(parsed.query().unwrap_or(""))
        .filter_map(|pair| {
            if pair.is_empty() {
                return None;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let decoded = crate::redact::percent_decode(key).unwrap_or_else(|| key.to_string());
            if value.is_empty() && rules.is_sensitive_key(&decoded, false) {
                None
            } else {
                Some(pair.to_string())
            }
        })
        .collect();
    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        parsed.set_query(Some(&kept.join("&")));
    }
    parsed.to_string()
}

fn apply_basic_auth(
    auth: &AuthDirective,
    headers: &mut Vec<(String, String)>,
    vars: &Vars<'_>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> Result<(Vec<String>, BTreeSet<String>, bool), String> {
    if has_header(headers, "authorization") {
        return Ok((Vec::new(), BTreeSet::new(), false));
    }
    let user = vars.resolve_inner(&auth.user, known)?;
    let password = vars.resolve_inner(&auth.password, known)?;
    let mut secrets = BTreeSet::new();
    secrets.extend(user.secrets.iter().cloned());
    secrets.extend(password.secrets.iter().cloned());
    let masked_user = record_masked_literal("user", &auth.user, vars, known, literals)?;
    let masked_password = record_masked_literal("password", &auth.password, vars, known, literals)?;
    let other_sensitive = user.other_sensitive
        || password.other_sensitive
        || user.secrets.is_empty()
        || password.secrets.is_empty()
        || crate::vars::has_mixed_secret_transform(&auth.user)
        || crate::vars::has_mixed_secret_transform(&auth.password)
        || masked_user
        || masked_password;
    let (user, password) = (user.value, password.value);
    known.insert(user.clone());
    known.insert(password.clone());
    let token = STANDARD.encode(format!("{user}:{password}"));
    known.insert(token.clone());
    headers.push(("Authorization".to_string(), format!("Basic {token}")));
    Ok((vec![user, password, token], secrets, other_sensitive))
}

pub(super) fn sanitize_fixture_bytes(raw: &[u8], values: &[String]) -> Vec<u8> {
    let redactor = Redactor::new(values.iter().cloned());
    if let Ok(text) = std::str::from_utf8(raw) {
        return redactor.redact(text).into_bytes();
    }
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for value in values {
        if value.is_empty() {
            continue;
        }
        let bytes = value.as_bytes();
        needles.push(bytes.to_vec());
        needles.push(STANDARD.encode(bytes).into_bytes());
        needles.push(STANDARD_NO_PAD.encode(bytes).into_bytes());
        needles.push(URL_SAFE.encode(bytes).into_bytes());
        needles.push(URL_SAFE_NO_PAD.encode(bytes).into_bytes());
    }
    needles.sort_by_key(|needle| std::cmp::Reverse(needle.len()));
    let mut out = raw.to_vec();
    for needle in needles {
        out = replace_bytes(&out, &needle, b"***");
    }
    out
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut index = 0;
    while index < haystack.len() {
        if haystack[index..].starts_with(needle) {
            out.extend_from_slice(replacement);
            index += needle.len();
        } else {
            out.push(haystack[index]);
            index += 1;
        }
    }
    out
}

fn set_content_type(headers: &mut Vec<(String, String)>, value: String) {
    let mut replaced = false;
    headers.retain_mut(|(name, current)| {
        if name.eq_ignore_ascii_case("content-type") {
            if replaced {
                return false;
            }
            *name = "Content-Type".to_string();
            *current = value.clone();
            replaced = true;
            true
        } else {
            true
        }
    });
    if !replaced {
        headers.push(("Content-Type".to_string(), value));
    }
}

pub(crate) fn sanitize_form_filename(path: &str) -> String {
    let base = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "file".to_string()
    } else {
        out
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn generate_boundary(parts: &[ResolvedFormPart]) -> Result<String, String> {
    for _ in 0..64 {
        let mut bytes = [0u8; 24];
        getrandom::fill(&mut bytes)
            .map_err(|err| format!("failed to generate multipart boundary: {err}"))?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut boundary = String::with_capacity(5 + bytes.len() * 2);
        boundary.push_str("suzi-");
        for byte in bytes {
            boundary.push(HEX[(byte >> 4) as usize] as char);
            boundary.push(HEX[(byte & 0x0f) as usize] as char);
        }
        let needle = boundary.as_bytes();
        let collision = parts.iter().any(|part| match part {
            ResolvedFormPart::Field { name, value } => {
                contains_bytes(name.as_bytes(), needle) || contains_bytes(value.as_bytes(), needle)
            }
            ResolvedFormPart::File {
                name,
                filename,
                bytes,
                ..
            } => {
                contains_bytes(name.as_bytes(), needle)
                    || contains_bytes(filename.as_bytes(), needle)
                    || bytes
                        .as_deref()
                        .is_some_and(|content| contains_bytes(content, needle))
            }
        });
        if !collision {
            return Ok(boundary);
        }
    }
    Err("failed to generate a non-colliding multipart boundary".to_string())
}

fn build_multipart(boundary: &str, parts: &[ResolvedFormPart]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"\r\n");
        match part {
            ResolvedFormPart::Field { name, value } => {
                out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                );
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            ResolvedFormPart::File {
                name,
                filename,
                bytes,
                ..
            } => {
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\r\n"
                    )
                    .as_bytes(),
                );
                if let Some(content) = bytes {
                    out.extend_from_slice(content);
                }
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    out
}

/// Resolve everything a request needs before it is sent. The returned request has its assertion
/// values resolved too.
pub(super) fn resolve_request<'a>(
    request: &'a Request,
    base_dir: &Path,
    vars: &Vars<'_>,
    known: &mut Findings,
    mode: BodyMode,
) -> Result<(ResolvedRequest, Cow<'a, Request>), (String, String)> {
    let mut resolved = resolve_message(request, base_dir, vars, known, mode)?;
    let mut step_secrets = BTreeSet::new();
    match resolve_assertions(request, vars, known, &mut step_secrets) {
        Ok(request) => {
            resolved.secrets.extend(step_secrets);
            Ok((resolved, request))
        }
        Err(err) => Err((err, resolved.url)),
    }
}

fn resolve_message(
    request: &Request,
    base_dir: &Path,
    vars: &Vars<'_>,
    known: &mut Findings,
    mode: BodyMode,
) -> Result<ResolvedRequest, (String, String)> {
    // On error, carry the best URL available for the result (raw template if URL failed).
    let literal_transform = request_has_literal_transform(request);
    let ResolvedValue {
        value: url,
        secrets: url_secrets,
        other_sensitive: url_other,
    } = match vars.resolve_inner(&request.url_template, known) {
        Ok(resolved) => resolved,
        Err(err) => return Err((err, request.url_template.clone())),
    };
    let mut secrets = url_secrets;
    let mut other_sensitive = url_other
        || url_secret_in_key_position(&request.url_template)
        || crate::vars::has_mixed_secret_transform(&request.url_template)
        || request
            .body
            .as_deref()
            .is_some_and(crate::vars::has_mixed_secret_transform)
        || request
            .directives
            .graphql_variables
            .as_deref()
            .is_some_and(|value| secret_in_key_position(value, false))
        || request
            .directives
            .graphql_variables
            .as_deref()
            .is_some_and(crate::vars::has_mixed_secret_transform)
        || request
            .directives
            .graphql_operation
            .as_deref()
            .is_some_and(crate::vars::has_mixed_secret_transform);
    let mut sensitive_literals = BTreeSet::new();
    for raw in [
        request.body.as_deref(),
        request.directives.graphql_variables.as_deref(),
        request.directives.graphql_operation.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if mark_template_url_userinfo(raw, known, &mut sensitive_literals) {
            other_sensitive = true;
        }
    }
    let url_had_secrets = !secrets.is_empty();
    if url_had_secrets {
        record_mixed_url_literal_pieces(&request.url_template, known, &mut sensitive_literals);
        if mark_literal_url_userinfo(&request.url_template, known, &mut sensitive_literals) {
            other_sensitive = true;
        }
    }
    if !other_sensitive {
        let detection_url = if url_had_secrets {
            let masked = vars
                .resolve_without_secrets(&request.url_template, known)
                .map_err(|err| (err, url.clone()))?;
            strip_empty_sensitive_query(&masked, known)
        } else {
            url.clone()
        };
        if url_has_literal_credentials(known, &detection_url, &mut sensitive_literals) {
            other_sensitive = true;
        }
    }
    let mut headers = Vec::with_capacity(request.headers.len());
    for (name, value) in &request.headers {
        match vars.resolve_inner(value, known) {
            Ok(resolved_use) => {
                let ResolvedValue {
                    value: resolved,
                    secrets: value_secrets,
                    other_sensitive: value_other,
                } = resolved_use;
                let has_secret = !value_secrets.is_empty();
                secrets.extend(value_secrets);
                other_sensitive |= value_other;
                let sensitive_header = name.eq_ignore_ascii_case("cookie")
                    || name.eq_ignore_ascii_case("authorization");
                if name.eq_ignore_ascii_case("cookie") {
                    add_cookie_request_values(&resolved, known);
                }
                if header_secret_in_key_position(value)
                    || crate::vars::has_mixed_secret_transform(value)
                {
                    other_sensitive = true;
                }
                let mut header_detected = false;
                let scan_value = if has_secret {
                    let _ =
                        record_masked_literal(name, value, vars, known, &mut sensitive_literals)
                            .map_err(|err| (err, url.clone()))?;
                    vars.resolve_without_secrets(value, known)
                        .map_err(|err| (err, url.clone()))?
                } else {
                    resolved.clone()
                };
                let trimmed = scan_value.trim();
                let only_scheme = trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("Bearer")
                    || trimmed.eq_ignore_ascii_case("Basic");
                if !only_scheme {
                    let structured = crate::redact::request_has_credentials(
                        "",
                        &[],
                        Some(&scan_value),
                        known,
                        &mut sensitive_literals,
                    );
                    let url_userinfo =
                        detects_url_userinfo(known, &scan_value, &mut sensitive_literals);
                    let header = sensitive_header
                        || detects_credentials(
                            known,
                            "",
                            std::slice::from_ref(&(name.clone(), scan_value)),
                            None,
                            &mut sensitive_literals,
                        );
                    header_detected = header || structured || url_userinfo;
                }
                header_detected |=
                    mark_template_url_userinfo(value, known, &mut sensitive_literals);
                if header_detected {
                    other_sensitive = true;
                }
                headers.push((name.clone(), resolved));
            }
            Err(err) => return Err((err, url)),
        }
    }
    if request
        .body
        .as_deref()
        .is_some_and(|body| secret_in_key_position(body, body_is_yaml(body, &headers)))
    {
        other_sensitive = true;
    }
    let auth_values = if mode == BodyMode::Live
        && let Some(auth) = &request.directives.auth
    {
        {
            let (values, auth_secrets, auth_other) =
                apply_basic_auth(auth, &mut headers, vars, known, &mut sensitive_literals)
                    .map_err(|err| (err, url.clone()))?;
            secrets.extend(auth_secrets);
            other_sensitive |= auth_other;
            values
        }
    } else {
        Vec::new()
    };
    if mode == BodyMode::Live {
        let matched = crate::redact::request_has_credentials(
            &url,
            &headers,
            None,
            known,
            &mut sensitive_literals,
        );
        if matched && secrets.is_empty() {
            other_sensitive = true;
        }
    }

    if let Some(path) = &request.directives.body_file {
        if !has_header(&headers, "content-type") {
            headers.push((
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ));
        }
        let mut body = None;
        let mut dry_body = None;
        match mode {
            BodyMode::Live => {
                other_sensitive = true;
                let bytes = read_confined_file(base_dir, path, "body file")
                    .map_err(|err| (err, url.clone()))?;
                crate::redact::register_file_body_bytes(
                    &bytes,
                    &headers,
                    known,
                    &mut sensitive_literals,
                );
                body = Some(bytes);
            }
            BodyMode::DryRun => {
                let (_, size) = confined_file_metadata(base_dir, path, "body file")
                    .map_err(|err| (err, url.clone()))?;
                dry_body = Some(format!("@body-file {path} ({size} bytes)"));
            }
            BodyMode::Replay => {}
        }
        if literal_transform && !secrets.is_empty() {
            other_sensitive = true;
        }
        return Ok(ResolvedRequest {
            url,
            headers,
            body,
            dry_body,
            auth_values,
            sensitive: other_sensitive || !secrets.is_empty(),
            secrets,
            other_sensitive,
            sensitive_literals,
            grpc: None,
        });
    }

    if !request.directives.form.is_empty() {
        let mut parts = Vec::with_capacity(request.directives.form.len());
        for directive in &request.directives.form {
            match directive {
                FormPart::Field { name, value } => {
                    let ResolvedValue {
                        value: resolved,
                        secrets: value_secrets,
                        other_sensitive: value_other,
                    } = vars
                        .resolve_inner(value, known)
                        .map_err(|err| (err, url.clone()))?;
                    let has_secret = !value_secrets.is_empty();
                    secrets.extend(value_secrets);
                    other_sensitive |= value_other;
                    if secret_in_key_position(value, false)
                        || crate::vars::has_mixed_secret_transform(value)
                    {
                        other_sensitive = true;
                    }
                    if detects_url_userinfo(known, &resolved, &mut sensitive_literals)
                        || mark_template_url_userinfo(value, known, &mut sensitive_literals)
                    {
                        other_sensitive = true;
                    }
                    if mode != BodyMode::Replay {
                        let field_sensitive = crate::redact::register_sensitive_form_field(
                            name,
                            &resolved,
                            known,
                            &mut sensitive_literals,
                        );
                        let _ = record_masked_literal(
                            name,
                            value,
                            vars,
                            known,
                            &mut sensitive_literals,
                        )
                        .map_err(|err| (err, url.clone()))?;
                        if !value_other {
                            let literal = if has_secret {
                                let masked = vars
                                    .resolve_without_secrets(value, known)
                                    .map_err(|err| (err, url.clone()))?;
                                detects_credentials(
                                    known,
                                    "",
                                    &[],
                                    Some(&format!("{name}={masked}")),
                                    &mut sensitive_literals,
                                )
                            } else {
                                field_sensitive
                            };
                            if literal {
                                other_sensitive = true;
                            }
                        }
                    }
                    parts.push(ResolvedFormPart::Field {
                        name: name.clone(),
                        value: resolved,
                    });
                }
                FormPart::File { name, path } => {
                    if mode == BodyMode::Live {
                        other_sensitive = true;
                    }
                    let filename = sanitize_form_filename(path);
                    let (bytes, size) = match mode {
                        BodyMode::Live => {
                            let bytes = read_confined_file(base_dir, path, "form file")
                                .map_err(|err| (err, url.clone()))?;
                            crate::redact::register_file_body_bytes(
                                &bytes,
                                &headers,
                                known,
                                &mut sensitive_literals,
                            );
                            let size = bytes.len() as u64;
                            (Some(bytes), size)
                        }
                        BodyMode::DryRun => {
                            let (_, size) = confined_file_metadata(base_dir, path, "form file")
                                .map_err(|err| (err, url.clone()))?;
                            (None, size)
                        }
                        BodyMode::Replay => (None, 0),
                    };
                    parts.push(ResolvedFormPart::File {
                        name: name.clone(),
                        path: path.clone(),
                        filename,
                        bytes,
                        size,
                    });
                }
            }
        }
        let boundary = generate_boundary(&parts).map_err(|err| (err, url.clone()))?;
        set_content_type(
            &mut headers,
            format!("multipart/form-data; boundary={boundary}"),
        );
        let mut body = None;
        let mut dry_body = None;
        match mode {
            BodyMode::Live => {
                body = Some(build_multipart(&boundary, &parts));
            }
            BodyMode::DryRun => {
                let mut lines = Vec::with_capacity(parts.len());
                for part in &parts {
                    match part {
                        ResolvedFormPart::Field { name, value } => {
                            lines.push(format!("@form-field {name}={value}"));
                        }
                        ResolvedFormPart::File {
                            name, path, size, ..
                        } => {
                            lines.push(format!("@form-file {name}={path} ({size} bytes)"));
                        }
                    }
                }
                dry_body = Some(lines.join("\n"));
            }
            BodyMode::Replay => {}
        }
        if literal_transform && !secrets.is_empty() {
            other_sensitive = true;
        }
        return Ok(ResolvedRequest {
            url,
            headers,
            body,
            dry_body,
            auth_values,
            sensitive: other_sensitive || !secrets.is_empty(),
            secrets,
            other_sensitive,
            sensitive_literals,
            grpc: None,
        });
    }

    let mut text_body = None;
    let mut detection_body = None;
    if let Some(body) = &request.body {
        let ResolvedValue {
            value,
            secrets: body_secrets,
            other_sensitive: body_other,
        } = vars
            .resolve_inner(body, known)
            .map_err(|err| (err, url.clone()))?;
        secrets.extend(body_secrets);
        other_sensitive |= body_other;
        text_body = Some(value);
        detection_body = Some(
            vars.resolve_without_secrets(body, known)
                .map_err(|err| (err, url.clone()))?,
        );
    }
    let mut body_other_sensitive = false;
    if request.directives.graphql {
        let query = text_body.as_deref().unwrap_or("").trim();
        if query.is_empty() {
            return Err(("empty @graphql query body".to_string(), url));
        }
        let variables = match &request.directives.graphql_variables {
            Some(raw) => {
                let ResolvedValue {
                    value: resolved,
                    secrets: value_secrets,
                    other_sensitive: value_other,
                } = vars
                    .resolve_inner(raw, known)
                    .map_err(|err| (err, url.clone()))?;
                secrets.extend(value_secrets);
                other_sensitive |= value_other;
                body_other_sensitive |= value_other;
                let value: Value = serde_json::from_str(&resolved).map_err(|err| {
                    (
                        format!("invalid @graphql-variables JSON: {err}"),
                        url.clone(),
                    )
                })?;
                if !value.is_object() {
                    return Err(("@graphql-variables must be a JSON object".to_string(), url));
                }
                Some(value)
            }
            None => None,
        };
        let operation = match &request.directives.graphql_operation {
            Some(raw) => {
                let ResolvedValue {
                    value: resolved,
                    secrets: value_secrets,
                    other_sensitive: value_other,
                } = vars
                    .resolve_inner(raw, known)
                    .map_err(|err| (err, url.clone()))?;
                secrets.extend(value_secrets);
                other_sensitive |= value_other;
                body_other_sensitive |= value_other;
                Some(resolved)
            }
            None => None,
        };
        let mut json = format!("{{\"query\":{}", Value::String(query.to_string()));
        if let Some(variables) = variables {
            json.push_str(",\"variables\":");
            json.push_str(&variables.to_string());
        }
        if let Some(operation) = operation {
            json.push_str(",\"operationName\":");
            json.push_str(&Value::String(operation).to_string());
        }
        json.push('}');
        text_body = Some(json);
        if let Some(query_detect) = detection_body.as_deref() {
            let mut detection_json = None;
            let mut detection_variables: Option<Option<Value>> = Some(None);
            if let Some(raw) = &request.directives.graphql_variables {
                let masked = vars
                    .resolve_without_secrets(raw, known)
                    .map_err(|err| (err, url.clone()))?;
                detection_variables = match serde_json::from_str::<Value>(&masked) {
                    Ok(value) if value.is_object() => Some(Some(value)),
                    _ => {
                        // A secret in an unquoted JSON position can vanish with the placeholder.
                        other_sensitive = true;
                        body_other_sensitive = true;
                        None
                    }
                };
            }
            let detection_operation = match &request.directives.graphql_operation {
                Some(raw) => Some(
                    vars.resolve_without_secrets(raw, known)
                        .map_err(|err| (err, url.clone()))?,
                ),
                None => None,
            };
            if let Some(variables) = detection_variables {
                let mut json = format!("{{\"query\":{}", Value::String(query_detect.to_string()));
                if let Some(variables) = variables {
                    json.push_str(",\"variables\":");
                    json.push_str(&variables.to_string());
                }
                if let Some(operation) = detection_operation {
                    json.push_str(",\"operationName\":");
                    json.push_str(&Value::String(operation).to_string());
                }
                json.push('}');
                detection_json = Some(json);
            }
            detection_body = detection_json;
        }
        if !has_header(&headers, "content-type") {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
    }

    if mode == BodyMode::Live
        && let Some(body) = text_body.as_deref()
    {
        let matched = crate::redact::request_has_credentials(
            "",
            &headers,
            Some(body),
            known,
            &mut sensitive_literals,
        );
        if matched && secrets.is_empty() {
            other_sensitive = true;
        }
    }
    let body_headers: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .cloned()
        .collect();
    if let Some(body) = detection_body.as_deref()
        && detects_url_userinfo(known, body, &mut sensitive_literals)
    {
        other_sensitive = true;
    }
    if !body_other_sensitive
        && let Some(body) = detection_body.as_deref()
        && detects_credentials(
            known,
            "",
            &body_headers,
            Some(body),
            &mut sensitive_literals,
        )
    {
        other_sensitive = true;
    }

    // A fixture has the response as JSON, so a replay needs no `.proto` file.
    let mut grpc = None;
    let mut message = None;
    if request.method == GRPC && mode != BodyMode::Replay {
        let proto = request.directives.proto.as_ref();
        let encoded = crate::grpc::method(base_dir, proto, &url).and_then(|method| {
            let text = text_body.as_deref().unwrap_or_default();
            let encoded = crate::grpc::encode(method.input(), text)?;
            Ok((method, encoded))
        });
        let (method, encoded) = encoded.map_err(|err| (err, url.clone()))?;
        grpc = Some(method);
        message = Some(encoded);
    }

    let mut body = None;
    let mut dry_body = None;
    match mode {
        BodyMode::Live => body = message.or(text_body.map(String::into_bytes)),
        BodyMode::DryRun => dry_body = text_body,
        BodyMode::Replay => {}
    }
    if literal_transform && !secrets.is_empty() {
        other_sensitive = true;
    }
    Ok(ResolvedRequest {
        url,
        headers,
        body,
        dry_body,
        auth_values,
        sensitive: other_sensitive || !secrets.is_empty(),
        secrets,
        other_sensitive,
        sensitive_literals,
        grpc,
    })
}

pub(super) fn set_authorization_header(resolved: &mut ResolvedRequest, token: &str) {
    let value = format!("Bearer {token}");
    if let Some((_, existing)) = resolved
        .headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    {
        *existing = value;
    } else {
        resolved.headers.push(("Authorization".to_string(), value));
    }
}

#[cfg(test)]
mod sensitivity_tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::parser::parse_str;

    fn resolve(
        source: &str,
        captures: &BTreeMap<String, String>,
        store: &BTreeMap<String, String>,
    ) -> bool {
        let file = parse_str("sensitive.http", source).unwrap();
        let vars = Vars::new(captures, &file.file_vars, store);
        let mut known = Findings::new();
        let (resolved, _) = resolve_request(
            &file.requests[0],
            Path::new("."),
            &vars,
            &mut known,
            BodyMode::Live,
        )
        .unwrap();
        resolved.sensitive
    }

    #[test]
    fn secrets_and_captures_are_tracked_in_url_headers_and_body() {
        let captures = BTreeMap::from([("capture".to_string(), "captured-value".to_string())]);
        let store = BTreeMap::from([("api".to_string(), "secret-value".to_string())]);
        for source in [
            "GET https://example.test/{{secret:api}}\n",
            "GET https://example.test/\nX-Api-Key: {{secret:api}}\n",
            "POST https://example.test/\n\n{{secret:api}}\n",
            "GET https://example.test/{{capture}}\n",
        ] {
            assert!(resolve(source, &captures, &store), "{source}");
        }
        assert!(!resolve(
            "GET https://example.test/plain\n",
            &captures,
            &store
        ));
    }

    #[test]
    fn literal_and_plain_variable_credentials_are_sensitive() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        for source in [
            "GET https://example.test/?token=literal-query-secret\n",
            "GET https://example.test/?token=abc\n",
            "GET https://example.test/\nX-Api-Key: literal-header-secret\n",
            "GET https://example.test/\nX-Api-Key: abc\n",
            "GET https://example.test/\nAuthorization: Bearer literal-token\n",
            "GET https://example.test/\nX-Password: LowerCase-Header-Secret-91aF\n",
            "GET https://example.test/\nX-Trace: Bearer raw-header-secret-91\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"note\":\"Bearer raw-body-secret-91\"}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nIt's {\"password\":\"literal-secret-123\"}\n",
            "POST https://example.test/\nContent-Type: application/x-ndjson\n\n{\"oauth2_token\":\"FirstNdjsonSecret\"}\n{\"very_long_client_password\":\"SecondNdjsonSecret\"}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\n\"oauth2_token\":\"FirstTextSecret\" \"very_long_client_password\":\"SecondTextSecret\"\n",
            "POST https://example.test/\nContent-Type: text/plain\n\n{\"password\": literal-secret-91aF}\n",
            "GET https://example.test/?session_id=LowerCase-Query-Secret-91aF\nX-Trace: Bearer raw-header-secret-91\n",
            "GET https://example.test/\nX-Password: FirstHeaderSecret-91\nX-Secret: SecondHeaderSecret-91\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"payload\":\"{\\\"password\\\":\\\"LiteralNestedSecret91\\\"}\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n[{\"password\":{\"value\":\"FirstSecret91\"}},{\"password\":{\"value\":\"SecondSecret91\"}}]\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"oauth2_token\":987654321}\n",
            "GET http://Secret%3931@example.test/go\n",
            "POST https://example.test/\nContent-Type: application/x-www-form-urlencoded\n\npage=1;session_id=LiteralSemiBodySecret91\n",
            "POST https://example.test/\nContent-Type: application/x-www-form-urlencoded\n\npage=1\nsession_id=LiteralLineBodySecret91\n",
            "GET https://example.test/?a=1;session_id=LiteralSemisSecret91\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix {\"payload\":\"{\\\"password\\\":\\\"LiteralWrapSecret91\\\"}\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"password\":\"LiteralFirstDup\",\"password\":\"LiteralSecondDup\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"note\":\"Bearer\\u0020rawbodysecret91\"}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix {\"password\": {\"value\": \"LiteralPrefixedNestedSecret91\"}}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix {\"password\": [\"LiteralPrefixedArraySecret91\"]}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix api_key=LiteralPrefixKeySecret91\n",
            "# @graphql\nPOST https://example.test/\nContent-Type: application/json\n\nmutation { login(password: \"LiteralGraphqlSecret91\") { ok } }\n",
            "POST https://example.test/\nContent-Type: text/plain\n\n{\"password\": \"LiteralUnterminatedSecret91\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix {\"password\": {\"value\": \"LiteralTruncatedSecret91\"\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix {\"password\": [\"LiteralTruncatedArraySecret91\"\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix \"payload\": \"{\\\"password\\\":\\\"LiteralUnterminatedNestedSecret91\\\"\n",
            "# @graphql\nPOST https://example.test/\nContent-Type: application/json\n\nmutation { login(password: \"\"\"BlockSecret91\"\"\") { ok } }\n",
            "# @graphql\nPOST https://example.test/\nContent-Type: application/json\n\nmutation { login(password: \"\"\"sécret\"\"\") { ok } }\n",
            "POST https://example.test/\nContent-Type: text/plain\n\n{\"password\": nullSecret91}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\n{\"password\": nullSecret91\n",
            "POST https://example.test/\nContent-Type: application/x-www-form-urlencoded\n\npassword = \"MixedCaseFormSecret91\"\n",
            "POST https://example.test/\nContent-Type: application/x-www-form-urlencoded\n\npassword= \"MixedCaseFormSecret91\"\n",
            "POST https://example.test/\nContent-Type: text/plain\n\n{\"pass\\u0077ord\":\"LiteralEscKeySecret91\",}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix {\"pass\\u0077ord\": \"LiteralEscKeySecret91\"}\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password>LiteralXmlSecret91</password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password value=\"LiteralXmlValueSecret91\"/></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password value=\"LiteralXmlValueSecret91\"></password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login password=\"LiteralXmlAttr91\">\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><![CDATA[LiteralCdata91]]></password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><!-- LiteralCommentSecret91 --></password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><!-- keep -->LiteralSecret91</password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><![CDATA[Literal]]><![CDATA[Secret91]]></password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password>Literal<!-- keep -->Secret91</password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password>Literal&#88;mlEntity91</password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login password=\"Literal&#88;mlEntity91\">\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<request id=\"1\" password=\"LiteralPasswordSecret91\">\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<request id=\"1\" session_id = \"LiteralSessionSecret91\">\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nprefix \"oops {\"password\":\"LiteralSecret91\"}\n",
            "POST https://example.test/\nContent-Type: multipart/form-data; boundary=boundary\n\n--boundary\nContent-Disposition: form-data; name=\"password\"\n\nLiteralMultipartSecret91\n--boundary--\n",
            "# @form-field password=;SecretSuffix91\nPOST https://example.test/\n",
            "# @form-field password=abc&def\nPOST https://example.test/\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><credential value=\"LiteralXmlNestedSecret91\"/></password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password>LiteralXmlUnclosedElement91\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><![CDATA[LiteralXmlUnclosedCdata91\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password>  <![CDATA[LiteralXmlUnclosedCdataWs91\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><!-- LiteralXmlUnclosedComment91\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password value=\"LiteralXmlUnclosedAttr91\"\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><password></password>LiteralAfter91</password></login>\n",
            "POST https://example.test/\nContent-Type: text/plain\n\ncallback https://user:AbC@example.test/x\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"callback\":\"https://user:AbC@example.test/x\"}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nHere's the payload: {\"password\": [987654321]}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nHere's the payload: {\"password\": {\"codes\": [987654321]}}\n",
            "POST https://example.test/\nContent-Type: multipart/form-data\n\nContent-Disposition: form-data; name=\"password\"\n\nLiteralMultipartNoBoundary91\n",
            "POST https://example.test/\nContent-Type: multipart/form-data; boundary=b\n\nContent-Disposition: form-data; name=\"password\"\n\nLiteralMultipartNoMarkers91\n",
            "POST https://example.test/\nContent-Type: multipart/form-data; boundary=b\n\n--b\nContent-Disposition: form-data; name=\"password\"\nLiteralMultipartNoBlank91\n--b--\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password><![CDATA[Literal</password>Secret91]]></password></login>\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<login><password>Literal<!-- </password> -->Secret91</password></login>\n",
            "POST https://example.test/\nContent-Type: multipart/form-data; boundary=b\n\n--b\nContent-Disposition: form-data; name=\"password\"\n\n--SecretLine91\n--b--\n",
            "POST https://example.test/\nContent-Type: multipart/form-data; boundary=b\n\n--b\nContent-Disposition: form-data; name=\"password\"\n\nfirstline\n--literalsecret91\n--b--\n",
            "GET https://example.test/\nX-Access-Key: LiteralXAccessSecret91\n",
            "GET https://example.test/?x-access-key=LiteralXAccessSecret91\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"x-access-key\":\"LiteralXAccessSecret91\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"password\":\"literal-body-secret\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"password\":\"abc\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"credentials\":\"literal-body-secret\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"session_id\":\"literal-body-secret\"}\n",
            "POST https://example.test/\nContent-Type: application/x-ndjson\n\n{\"credentials\":\"literal-body-secret\"}\n{\"x\":1}\n",
            "POST https://example.test/\nContent-Type: application/x-ndjson\n\n{\"oauth2_token\":\"literal-ndjson-secret\"}\n{\"x\":1}\n",
            "POST https://example.test/\nContent-Type: application/x-ndjson\n\n{\"very_long_client_password\":\"literal-ndjson-secret\"}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"oauth2_token\":42}\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"session_id\":\"literal-body-secret\",}\n",
            "POST https://example.test/\nContent-Type: application/x-www-form-urlencoded\n\naccessToken=literal-body-secret\n",
            "POST https://example.test/\nContent-Type: application/x-www-form-urlencoded\n\nsession_id=LowerCase-Form-Secret-91aF\n",
            "@token = plain-file-variable\nGET https://example.test/?token={{token}}\n",
            "@api_key = plain-file-variable\nGET https://example.test/\nX-Api-Key: {{api_key}}\n",
        ] {
            assert!(resolve(source, &captures, &store), "{source}");
        }
        for source in [
            "GET https://example.test/plain?page=2\n",
            "GET https://example.test/\nX-Trace: ordinary-value\n",
            "POST https://example.test/\nContent-Type: application/json\n\n{\"name\":\"ordinary value\"}\n",
            "POST https://example.test/\nContent-Type: text/plain\n\nordinary text\n",
            "POST https://example.test/\nContent-Type: application/xml\n\n<request é=\"1\">\n",
        ] {
            assert!(!resolve(source, &captures, &store), "{source}");
        }
    }

    #[test]
    fn non_ascii_xml_attribute_does_not_panic() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        for source in [
            "POST https://example.test/\nContent-Type: application/xml\n\n<request é=\"1\">\n",
            "POST https://example.test/\nContent-Type: text/plain\n\n<a é=\"1\"> plain text\n",
        ] {
            assert!(!resolve(source, &captures, &store), "{source}");
        }
    }

    #[test]
    fn malformed_multipart_headers_scan_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        let mut body = String::new();
        for _ in 0..2000 {
            body.push_str("Content-Disposition: form-data; name=\"password\"\n\nx\n");
        }
        let source = format!(
            "POST https://example.test/\nContent-Type: multipart/form-data; boundary=b\n\n{body}"
        );
        let started = std::time::Instant::now();
        let _ = resolve(&source, &captures, &store);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "malformed multipart scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn malformed_xml_tags_and_entities_scan_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        let body = "<password>".repeat(10_000);
        let source =
            format!("POST https://example.test/\nContent-Type: application/xml\n\n{body}\n");
        let started = std::time::Instant::now();
        let _ = resolve(&source, &captures, &store);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "malformed XML tag scan took {:?}",
            started.elapsed()
        );

        let nested = format!("{}</password>", "<password>x".repeat(2_000));
        let source =
            format!("POST https://example.test/\nContent-Type: application/xml\n\n{nested}\n");
        let started = std::time::Instant::now();
        let _ = resolve(&source, &captures, &store);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "closed nested XML scan took {:?}",
            started.elapsed()
        );

        let entities = format!("<password>{};</password>", "&".repeat(50_000));
        let source =
            format!("POST https://example.test/\nContent-Type: application/xml\n\n{entities}\n");
        let started = std::time::Instant::now();
        let _ = resolve(&source, &captures, &store);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "malformed XML entity scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn malformed_json_braces_scan_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        let body = "{\"password\": {".repeat(4_000);
        let source =
            format!("POST https://example.test/\nContent-Type: application/json\n\n{body}\n");
        let started = std::time::Instant::now();
        let _ = resolve(&source, &captures, &store);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "malformed JSON brace scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn deeply_wrapped_json_string_credentials_are_sensitive() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        let mut payload = r#"{"password":"LiteralDeepSecret91"}"#.to_string();
        for _ in 0..5 {
            payload = format!(
                "{{\"payload\":{}}}",
                serde_json::to_string(&payload).unwrap()
            );
        }
        let source =
            format!("POST https://example.test/\nContent-Type: application/json\n\n{payload}\n");
        assert!(resolve(&source, &captures, &store), "{source}");
    }

    #[test]
    fn unterminated_quoted_body_does_not_panic() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        let source = "POST https://example.test/\nContent-Type: text/plain\n\n\"password\": \"unterminated\n";
        assert!(resolve(source, &captures, &store));
    }

    #[test]
    fn escaped_quote_body_scans_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::new();
        let body = "\\\"".repeat(20_000);
        let source = format!("POST https://example.test/\nContent-Type: text/plain\n\n{body}\n");
        let started = std::time::Instant::now();
        assert!(!resolve(&source, &captures, &store));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "escaped quote scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn adjacent_secret_placeholders_scan_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::from([("api".to_string(), "secret-value".to_string())]);
        let body = "{{secret:api}}".repeat(800);
        let source = format!("POST https://example.test/\nContent-Type: text/plain\n\n{body}\n");
        let started = std::time::Instant::now();
        assert!(resolve(&source, &captures, &store));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "adjacent secret scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn separated_secret_placeholders_scan_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::from([("api".to_string(), "secret-value".to_string())]);
        let body = "{{secret:api}}.".repeat(6400);
        let source = format!("POST https://example.test/\nContent-Type: text/plain\n\n{body}\n");
        let started = std::time::Instant::now();
        assert!(resolve(&source, &captures, &store));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "separated secret scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn quoted_secret_placeholders_scan_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::from([("api".to_string(), "secret-value".to_string())]);
        let body = format!("\"{}\": \"value\"", "{{secret:api}}.".repeat(4000));
        let source =
            format!("POST https://example.test/\nContent-Type: application/json\n\n{body}\n");
        let started = std::time::Instant::now();
        assert!(resolve(&source, &captures, &store));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "quoted secret scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn padded_secret_placeholders_scan_linearly() {
        let captures = BTreeMap::new();
        let store = BTreeMap::from([("api".to_string(), "secret-value".to_string())]);
        let body = format!("{{{{secret:api}}}}{}: value", " ".repeat(32_000));
        let source = format!("POST https://example.test/\nContent-Type: text/plain\n\n{body}\n");
        let started = std::time::Instant::now();
        assert!(resolve(&source, &captures, &store));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "padded secret scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn large_file_body_does_not_register_whole_text_or_lines() {
        let mut known = Findings::new();
        let mut literals = BTreeSet::new();
        let text = "ordinary line\n".repeat(1000);
        crate::redact::register_file_body_bytes(text.as_bytes(), &[], &mut known, &mut literals);
        assert!(known.is_empty(), "{known:?}");
        assert!(literals.is_empty(), "{literals:?}");
    }
}

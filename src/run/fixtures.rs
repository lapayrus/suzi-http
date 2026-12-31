//! Fixture recording, loading, and replay.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use encoding_rs::WINDOWS_1252;
use serde::{Deserialize, Serialize};

use super::assertions::{evaluate_response, evaluate_response_with_findings};
use super::body::{ResolvedRequest, sanitize_fixture_bytes};
use super::charset::{decode_body, redact_encoded, rewrite_encoded};
use super::discovery::normalize_display_path;
use super::execute::failure_result;
use super::results::{
    AssertionResult, DownloadResult, RecordedResponse, RequestResult, ResponseResult, RunFailure,
};
use super::scrub::{MIN_LEARNED_CHARS, Scrubber};
use super::stream::{sanitize_stream_body, sanitize_stream_body_with};
use super::transport::add_set_cookie_value;
use super::websocket::RecordedExchange;
use crate::parser::{AssertTarget, Request, RequestFile};
use crate::redact::{
    ContextualFinding, Findings, Location, Redactor, collect_response_credentials,
    redact_contextual_header, redact_contextual_text, replace_contextual_json_with,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Fixture {
    file: String,
    name: String,
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) status: u16,
    pub(crate) headers: BTreeMap<String, String>,
    /// Text as asserted on: never transcoded on replay.
    #[serde(default)]
    body: String,
    /// Exact bytes, for downloads and bodies whose text is not their UTF-8 view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body_base64: Option<String>,
    /// Size of a binary body that was left out because it cannot be checked for secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body_omitted: Option<usize>,
    /// Messages the server sent, for a WebSocket exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) websocket: Option<RecordedExchange>,
    /// Every placeholder in this fixture that stands for a secret or captured value.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) redacted: BTreeSet<String>,
    /// Contextual placeholders, hidden only in their field on replay.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    contextual_redacted: BTreeSet<String>,
}

/// A response waiting to be saved. It stays in memory until the end of the run, when every secret
/// and captured value is known.
pub(super) struct Recording<'a> {
    request: &'a Request,
    fixture: Fixture,
    auth_values: Vec<String>,
    contextual: Vec<ContextualFinding>,
}

impl Fixture {
    pub(crate) fn raw_body(&self) -> Result<Vec<u8>, String> {
        match self.body_base64.as_deref() {
            Some(encoded) => STANDARD
                .decode(encoded)
                .map_err(|err| format!("invalid body_base64: {err}")),
            None => Ok(self.body.as_bytes().to_vec()),
        }
    }
}

/// Body fields for `raw`: text when that is exact, otherwise Base64.
fn body_fields(
    request: &Request,
    raw: &[u8],
    headers: &BTreeMap<String, String>,
) -> (String, Option<String>) {
    let text = decode_body(raw, headers, []);
    if request.directives.download.is_some() || text.as_bytes() != raw {
        (String::new(), Some(STANDARD.encode(raw)))
    } else {
        (text, None)
    }
}

/// `raw_body` is `None` unless the run records.
pub(super) fn recording_from_result<'a>(
    request: &'a Request,
    result: &RequestResult,
    recorded: Option<&RecordedResponse>,
    auth_values: Vec<String>,
) -> Option<Recording<'a>> {
    let response = result.response.as_ref()?;
    let recorded = recorded?;
    let (body, body_base64) = body_fields(request, &recorded.raw_body, &recorded.raw_headers);
    Some(Recording {
        request,
        fixture: Fixture {
            file: result.file.clone(),
            name: result.name.clone(),
            method: result.method.clone(),
            url: result.url.clone(),
            status: response.status,
            headers: recorded.raw_headers.clone(),
            body,
            body_base64,
            body_omitted: None,
            websocket: recorded
                .raw_websocket
                .clone()
                .or_else(|| response.websocket.as_ref().map(RecordedExchange::new)),
            redacted: BTreeSet::new(),
            contextual_redacted: BTreeSet::new(),
        },
        auth_values,
        contextual: recorded.contextual.clone(),
    })
}

/// Fixtures for `--record-raw`: only the values of `@auth` are removed, each from its own request.
pub(super) fn raw_fixtures(recordings: Vec<Recording<'_>>) -> Result<Vec<Fixture>, RunFailure> {
    recordings.into_iter().map(raw_fixture).collect()
}

fn raw_fixture(recording: Recording<'_>) -> Result<Fixture, RunFailure> {
    let Recording {
        request,
        mut fixture,
        auth_values,
        contextual: _,
    } = recording;
    if auth_values.is_empty() {
        return Ok(fixture);
    }
    let raw = fixture.raw_body().map_err(RunFailure::Config)?;
    let raw = redact_encoded(&raw, &fixture.headers, &auth_values)
        .unwrap_or_else(|| sanitize_fixture_bytes(&raw, &auth_values));
    (fixture.body, fixture.body_base64) = body_fields(request, &raw, &fixture.headers);
    let redactor = Redactor::new(auth_values);
    fixture.url = redactor.redact(&fixture.url);
    for value in fixture.headers.values_mut() {
        *value = redactor.redact(value);
    }
    if let Some(exchange) = &mut fixture.websocket {
        let redact = |text: &str| redactor.redact(text);
        exchange.rewrite(redact, |text| redactor.redact(text) == text);
    }
    Ok(fixture)
}

fn contextual_json_placeholder(
    scrubber: &mut Scrubber,
    used: &mut BTreeSet<String>,
    contextual_used: &mut BTreeSet<String>,
    finding: &ContextualFinding,
    is_string: bool,
) -> String {
    let placeholder = scrubber.contextual_placeholder(&finding.value, used);
    contextual_used.insert(placeholder.clone());
    if is_string
        || serde_json::from_str::<serde_json::Value>(&placeholder)
            .is_ok_and(|value| value.is_number())
    {
        placeholder
    } else {
        serde_json::to_string(&placeholder).unwrap_or_else(|_| "\"***\"".to_string())
    }
}

fn apply_contextual_body(
    scrubber: &mut Scrubber,
    used: &mut BTreeSet<String>,
    contextual_used: &mut BTreeSet<String>,
    raw: &[u8],
    headers: &BTreeMap<String, String>,
    contextual: &[ContextualFinding],
) -> Vec<u8> {
    if !contextual
        .iter()
        .any(|finding| matches!(finding.location, Location::Json(_)))
    {
        return raw.to_vec();
    }
    let mut rewrite = |text: &str| {
        replace_contextual_json_with(text, contextual, |finding, is_string| {
            contextual_json_placeholder(scrubber, used, contextual_used, finding, is_string)
        })
        .unwrap_or_else(|| text.to_string())
    };
    if let Some(bytes) = rewrite_encoded(raw, headers, &[], &mut rewrite) {
        return bytes;
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        return rewrite(text).into_bytes();
    }
    let (text, _) = WINDOWS_1252.decode_without_bom_handling(raw);
    let rewritten = rewrite(&text);
    WINDOWS_1252.encode(&rewritten).0.into_owned()
}

/// Fixtures with a placeholder for every known value, and a warning for each one that will not
/// replay like the live response. `known` and `secrets` must be complete: a value captured by the
/// last request can be part of the first response.
pub(super) fn scrubbed_fixtures(
    recordings: Vec<Recording<'_>>,
    known: &Findings,
    mut secrets: Findings,
) -> Result<(Vec<Fixture>, Vec<String>), RunFailure> {
    for recording in &recordings {
        for value in &recording.auth_values {
            secrets.add_certain(value.clone(), "auth");
        }
    }
    let known_values = Scrubber::new(known, &secrets).into_redactor();
    let mut scrubber = Scrubber::new(known, &secrets);
    let reserved: BTreeSet<String> = recordings
        .iter()
        .flat_map(|recording| recording.contextual.iter())
        .flat_map(|finding| [finding.value.clone(), finding.value.trim().to_string()])
        .collect();
    scrubber.set_reserved(reserved);
    let mut fixtures = Vec::with_capacity(recordings.len());
    let mut warnings = Vec::new();
    for Recording {
        request,
        fixture,
        contextual,
        ..
    } in recordings
    {
        let raw = fixture.raw_body().map_err(RunFailure::Config)?;
        let mut used = BTreeSet::new();
        let mut contextual_used = BTreeSet::new();
        let url = scrubber.url(&fixture.url, &mut used);
        let stream_type = fixture
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.clone())
            .filter(|value| {
                let media = value
                    .split(';')
                    .next()
                    .unwrap_or(value)
                    .trim()
                    .to_ascii_lowercase();
                matches!(media.as_str(), "text/event-stream" | "application/x-ndjson")
            });
        let raw = if let Some(content_type) = &stream_type {
            let text = decode_body(&raw, &fixture.headers, []);
            let (sanitized, _) = sanitize_stream_body_with(
                &text,
                content_type,
                known.rules(),
                |finding, is_string| {
                    contextual_json_placeholder(
                        &mut scrubber,
                        &mut used,
                        &mut contextual_used,
                        finding,
                        is_string,
                    )
                },
            );
            sanitized.into_bytes()
        } else {
            apply_contextual_body(
                &mut scrubber,
                &mut used,
                &mut contextual_used,
                &raw,
                &fixture.headers,
                &contextual,
            )
        };
        let mut headers = BTreeMap::new();
        for (name, value) in &fixture.headers {
            let contextual_header = contextual.iter().find(|finding| match &finding.location {
                Location::Header(header) => {
                    header.eq_ignore_ascii_case(name) && finding.value.trim() == value.trim()
                }
                Location::Json(_) => false,
            });
            let scrubbed = match contextual_header {
                Some(finding) => {
                    let placeholder = scrubber.contextual_placeholder(&finding.value, &mut used);
                    contextual_used.insert(placeholder.clone());
                    placeholder
                }
                None => scrubber.text(value, &mut used),
            };
            headers.insert(name.clone(), scrubbed);
        }
        let body = scrubber.body(&raw, &fixture.headers, &mut used);
        let mut websocket = fixture.websocket.clone();
        if let Some(exchange) = &mut websocket {
            exchange.map_text(|text| {
                let mut local = known.same_rules();
                collect_response_credentials(text, &BTreeMap::new(), &mut local);
                let contextual = local.contextual().to_vec();
                replace_contextual_json_with(text, &contextual, |finding, is_string| {
                    contextual_json_placeholder(
                        &mut scrubber,
                        &mut used,
                        &mut contextual_used,
                        finding,
                        is_string,
                    )
                })
                .unwrap_or_else(|| text.to_string())
            });
            exchange.rewrite(
                |text| scrubber.text(text, &mut used),
                |text| known_values.redact(text) == text,
            );
        }
        let body_omitted = body.is_none().then_some(raw.len());
        let (body, body_base64) = body_fields(request, &body.unwrap_or_default(), &headers);
        let scrubbed = Fixture {
            url,
            headers,
            body,
            body_base64: body_base64.filter(|_| body_omitted.is_none()),
            body_omitted,
            websocket,
            redacted: used,
            contextual_redacted: contextual_used,
            ..fixture.clone()
        };
        if let Some(size) = body_omitted {
            warnings.push(format!(
                "fixture for `{}` has no body: a binary body ({size} bytes) cannot be checked for secrets; `--record-raw` keeps it",
                request.name
            ));
        } else {
            let changed = replay_differences(request, &fixture, &scrubbed, &mut scrubber)?;
            if !changed.is_empty() {
                warnings.push(format!(
                    "fixture for `{}` will replay differently, because it has placeholders for secrets and captured values: {}; `--record-raw` keeps the real values",
                    request.name,
                    changed.join(", ")
                ));
            }
        }
        fixtures.push(scrubbed);
    }
    Ok((fixtures, warnings))
}

/// Assertions and captures that no longer give the live result.
fn replay_differences(
    request: &Request,
    live: &Fixture,
    scrubbed: &Fixture,
    scrubber: &mut Scrubber,
) -> Result<Vec<String>, RunFailure> {
    let evaluate = |fixture: &Fixture| -> Result<_, RunFailure> {
        let raw = fixture.raw_body().map_err(RunFailure::Config)?;
        let mut captures = BTreeMap::new();
        if let Some(exchange) = &fixture.websocket {
            let mut headers = fixture.headers.clone();
            let (_, assertions, _) = super::websocket::replay(
                exchange,
                fixture.status,
                &mut headers,
                request,
                &mut captures,
                &mut Findings::new(),
            );
            return Ok((assertions, captures));
        }
        let (assertions, _) = evaluate_response(
            fixture.status,
            &decode_body(&raw, &fixture.headers, []),
            &fixture.headers,
            0,
            &request.directives,
            &mut captures,
            &mut Findings::new(),
        );
        Ok((assertions, captures))
    };
    let (live_assertions, live_captures) = evaluate(live)?;
    let (assertions, captures) = evaluate(scrubbed)?;
    let mut changed: Vec<String> = live_assertions
        .iter()
        .zip(&assertions)
        .filter(|(live, scrubbed)| live.passed != scrubbed.passed)
        .map(|(live, _)| format!("`@assert {}`", live.expr))
        .collect();
    for (name, value) in &live_captures {
        let expected = scrubber.text(value, &mut BTreeSet::new());
        if captures.get(name) != Some(&expected) {
            changed.push(format!("`@capture {name}`"));
        }
    }
    Ok(changed)
}

pub(super) fn validate_replay_dir(dir: &Path) -> Result<(), RunFailure> {
    let display = normalize_display_path(dir);
    match fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(RunFailure::Config(format!(
            "fixture directory is not a directory: `{display}`"
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(RunFailure::Config(format!(
            "fixture directory not found: `{display}`"
        ))),
        Err(err) => Err(RunFailure::Config(format!(
            "failed to read fixture directory `{display}`: {err}"
        ))),
    }
}

pub(super) fn ensure_fixture_dir(dir: &Path) -> Result<(), RunFailure> {
    fs::create_dir_all(dir).map_err(|err| {
        RunFailure::Config(format!(
            "failed to create fixture directory `{}`: {err}",
            normalize_display_path(dir)
        ))
    })
}

pub(super) fn validate_fixture_keys(parsed_files: &[RequestFile]) -> Result<(), RunFailure> {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for file in parsed_files {
        for request in &file.requests {
            if !seen.insert((file.path.clone(), request.name.clone())) {
                return Err(RunFailure::Config(format!(
                    "duplicate fixture key: file `{}`, request `{}`",
                    file.path, request.name
                )));
            }
        }
    }
    Ok(())
}

fn sanitize_fixture_part(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        if out.len() >= 48 {
            break;
        }
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => out.push(byte as char),
            _ => out.push('_'),
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.replace("..", "_")
    }
}

fn fixture_file_name(file: &str, name: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in file.as_bytes().iter().chain(b"\0").chain(name.as_bytes()) {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!(
        "{}-{}-{:016x}.json",
        sanitize_fixture_part(file),
        sanitize_fixture_part(name),
        hash
    )
}

pub(super) fn random_temp_suffix() -> std::io::Result<String> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub(super) fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path)?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(unix)]
pub(super) fn preserve_restrictive_mode(temp: &Path, destination: &Path) -> std::io::Result<()> {
    let Ok(metadata) = fs::symlink_metadata(destination) else {
        return Ok(());
    };
    if !metadata.file_type().is_file() {
        return Ok(());
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 == 0 {
        fs::set_permissions(temp, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn preserve_restrictive_mode(_temp: &Path, _destination: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(super) fn write_fixtures(dir: &Path, fixtures: &[Fixture]) -> Result<(), RunFailure> {
    for fixture in fixtures {
        let file_name = fixture_file_name(&fixture.file, &fixture.name);
        let final_path = dir.join(&file_name);
        let display = normalize_display_path(&final_path);
        let mut data = serde_json::to_string_pretty(fixture).map_err(|err| {
            RunFailure::Config(format!("failed to serialize fixture `{display}`: {err}"))
        })?;
        data.push('\n');
        let suffix = random_temp_suffix().map_err(|err| {
            RunFailure::Config(format!("failed to write fixture `{display}`: {err}"))
        })?;
        let tmp_path = dir.join(format!(".{file_name}.{}.{suffix}.tmp", std::process::id()));
        let write_result = (|| -> std::io::Result<()> {
            let mut file = create_private_file(&tmp_path)?;
            file.write_all(data.as_bytes())?;
            file.sync_all()?;
            drop(file);
            preserve_restrictive_mode(&tmp_path, &final_path)?;
            fs::rename(&tmp_path, &final_path)
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(RunFailure::Config(format!(
                "failed to write fixture `{display}`: {err}"
            )));
        }
    }
    Ok(())
}

/// Load every `*.json` fixture in `dir`, sorted by file name, as `(display path, fixture)`.
pub(crate) fn load_fixtures(dir: &Path) -> Result<Vec<(String, Fixture)>, RunFailure> {
    validate_replay_dir(dir)?;
    let failed = |path: &Path, err: &dyn std::fmt::Display| {
        RunFailure::Config(format!(
            "failed to load fixture `{}`: {err}",
            normalize_display_path(path)
        ))
    };
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| failed(dir, &err))? {
        let path = entry.map_err(|err| failed(dir, &err))?.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            paths.push(path);
        }
    }
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let content = fs::read_to_string(&path).map_err(|err| failed(&path, &err))?;
            let fixture = serde_json::from_str(&content).map_err(|err| failed(&path, &err))?;
            Ok((normalize_display_path(&path), fixture))
        })
        .collect()
}

/// A live run hides a value spelled out in an assertion because the response has it too. On replay
/// the response has a placeholder, so learn the value from the assertion that expects it.
fn hide_expected_values(
    request: &Request,
    results: &[AssertionResult],
    placeholders: &BTreeSet<String>,
    known_values: &mut Findings,
) {
    for (assertion, result) in request.directives.assertions.iter().zip(results) {
        if let AssertTarget::Jsonpath { literal, .. } | AssertTarget::Header { literal, .. } =
            &assertion.target
            && !result.passed
            && placeholders
                .iter()
                .any(|placeholder| result.actual.contains(placeholder.as_str()))
            && literal.chars().count() >= MIN_LEARNED_CHARS
        {
            known_values.insert(literal.clone());
        }
    }
}

pub(super) fn replay_response(
    file: &RequestFile,
    request: &Request,
    resolved: ResolvedRequest,
    replay_dir: &Path,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
) -> RequestResult {
    let fixture_path = replay_dir.join(fixture_file_name(&file.path, &request.name));
    let display = normalize_display_path(&fixture_path);
    let content = match fs::read_to_string(&fixture_path) {
        Ok(content) => content,
        Err(err) => {
            return failure_result(
                &file.path,
                request,
                resolved.url,
                format!("failed to read fixture `{display}`: {err}"),
            );
        }
    };
    let fixture: Fixture = match serde_json::from_str(&content) {
        Ok(fixture) => fixture,
        Err(err) => {
            return failure_result(
                &file.path,
                request,
                resolved.url,
                format!("failed to parse fixture `{display}`: {err}"),
            );
        }
    };
    if fixture.file != file.path || fixture.name != request.name {
        return failure_result(
            &file.path,
            request,
            resolved.url,
            format!(
                "fixture `{display}` does not match request `{}` / `{}`",
                file.path, request.name
            ),
        );
    }
    let raw_body = match fixture.raw_body() {
        Ok(bytes) => bytes,
        Err(err) => {
            return failure_result(
                &file.path,
                request,
                resolved.url,
                format!("failed to parse fixture `{display}`: {err}"),
            );
        }
    };
    // Global placeholders are hidden like the values they stand for; contextual ones are
    // rediscovered by response scanning at their fields.
    for value in &fixture.redacted {
        if !fixture.contextual_redacted.contains(value) {
            known_values.add_certain(value.clone(), "fixture");
        }
    }
    let mut headers = fixture.headers.clone();
    for (name, value) in &fixture.headers {
        if name.eq_ignore_ascii_case("set-cookie") {
            add_set_cookie_value(value, known_values);
        }
    }
    let mut text = if fixture.body_base64.is_some() {
        decode_body(&raw_body, &fixture.headers, &*known_values)
    } else {
        fixture.body
    };
    let (websocket, assertions, capture_error, contextual) = match &fixture.websocket {
        Some(exchange) => {
            let (websocket, assertions, error) = super::websocket::replay(
                exchange,
                fixture.status,
                &mut headers,
                request,
                captures,
                known_values,
            );
            (Some(websocket), assertions, error, Vec::new())
        }
        None if request.steps.is_some() => {
            return failure_result(
                &file.path,
                request,
                resolved.url,
                format!("fixture `{display}` is not a WebSocket exchange"),
            );
        }
        None => {
            let (assertions, error, contextual) = evaluate_response_with_findings(
                fixture.status,
                &text,
                &headers,
                0,
                &request.directives,
                captures,
                known_values,
            );
            (None, assertions, error, contextual)
        }
    };
    if !contextual.is_empty() {
        text = redact_contextual_text(&text, &contextual);
        for (name, value) in headers.iter_mut() {
            let redacted = redact_contextual_header(name, value, &contextual);
            if redacted != value {
                *value = redacted.to_string();
            }
        }
    }
    if let Some(content_type) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.clone())
    {
        let media = content_type
            .split(';')
            .next()
            .unwrap_or(&content_type)
            .trim()
            .to_ascii_lowercase();
        if matches!(media.as_str(), "text/event-stream" | "application/x-ndjson") {
            text = sanitize_stream_body(&text, &content_type, known_values.rules()).0;
        }
    }
    hide_expected_values(request, &assertions, &fixture.redacted, known_values);
    let download = request
        .directives
        .download
        .as_deref()
        .map(|path| DownloadResult {
            path: normalize_display_path(Path::new(path)),
            bytes: fixture.body_omitted.unwrap_or(raw_body.len()),
        });
    let body = if download.is_some() {
        String::new()
    } else {
        text
    };
    RequestResult {
        file: file.path.clone(),
        name: request.name.clone(),
        row: None,
        method: request.method.clone(),
        url: resolved.url,
        status: Some(fixture.status),
        duration_ms: 0,
        timing: None,
        assertions,
        error: capture_error,
        response: Some(ResponseResult {
            status: fixture.status,
            headers,
            body,
            download,
            stream: None,
            websocket,
            body_cut: false,
        }),
        unasserted: false,
        dry_run_request: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_file_names_are_safe_deterministic_and_distinct() {
        let a = fixture_file_name("dir/api.http", "login");
        let b = fixture_file_name("dir/api.http", "login");
        let c = fixture_file_name("dir/api.http", "other");
        let d = fixture_file_name("dir/../evil&/api.http", "../../x y");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.ends_with(".json"));
        assert!(a.len() <= 130, "{}", a.len());
        for name in [&a, &c, &d] {
            assert!(!name.contains('/') && !name.contains('\\'), "{name}");
            assert!(!name.contains(".."), "{name}");
            assert!(!name.starts_with('.'), "{name}");
        }
    }
}

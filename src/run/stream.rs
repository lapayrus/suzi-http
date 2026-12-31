//! SSE and NDJSON stream decoding.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::time::Instant;

use super::results::{
    EmittedStreamEvent, MAX_IN_MEMORY_BODY_BYTES, StreamEvent, StreamResult, StreamSink,
};
use super::transport::{TargetSendError, body_too_large_message};
use crate::redact::{
    ContextualFinding, Findings, RedactionRules, Redactor, collect_response_credentials,
    redact_contextual_text, replace_contextual_json_with,
    replace_contextual_json_with_preserving_lines,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamMode {
    Off,
    Auto,
    Required,
}

pub(super) struct StreamRead<'a> {
    pub(super) mode: StreamMode,
    pub(super) sink: Option<&'a StreamSink>,
    pub(super) known_values: &'a mut Findings,
    pub(super) cookie_jar: &'a crate::session::SessionCookieJar,
    pub(super) is_cancelled: &'a (dyn Fn() -> bool + Sync),
    pub(super) pending: Option<PendingStreamEvent>,
    pub(super) next_index: usize,
    pub(super) cached_redactor: Option<(usize, Arc<Redactor>)>,
}

pub(super) struct PendingStreamEvent {
    index: usize,
    elapsed_ms: u64,
    raw: String,
    contextual: Vec<ContextualFinding>,
}

fn stream_redactor(stream: &mut StreamRead<'_>) -> Arc<Redactor> {
    let count = stream.known_values.len();
    if let Some((cached_count, redactor)) = &stream.cached_redactor
        && *cached_count == count
    {
        return Arc::clone(redactor);
    }
    let redactor = Arc::new(Redactor::from_findings(stream.known_values));
    stream.cached_redactor = Some((count, Arc::clone(&redactor)));
    redactor
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamFormat {
    Sse,
    Ndjson,
}

pub(super) fn stream_format(
    headers: &BTreeMap<String, String>,
) -> Option<(StreamFormat, &'static str)> {
    let raw = headers.get("content-type")?;
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    match media_type.as_str() {
        "text/event-stream" => Some((StreamFormat::Sse, "text/event-stream")),
        "application/x-ndjson" => Some((StreamFormat::Ndjson, "application/x-ndjson")),
        _ => None,
    }
}

pub(super) fn unsupported_stream_content_type(headers: &BTreeMap<String, String>) -> String {
    match headers.get("content-type") {
        Some(value) => format!(
            "streaming requires Content-Type `text/event-stream` or `application/x-ndjson` (got `{value}`)"
        ),
        None => "streaming requires Content-Type `text/event-stream` or `application/x-ndjson`"
            .to_string(),
    }
}

struct StreamDecoder {
    format: StreamFormat,
    data_lines: Vec<String>,
    has_data: bool,
    first_line: bool,
}

impl StreamDecoder {
    fn new(format: StreamFormat) -> Self {
        Self {
            format,
            data_lines: Vec::new(),
            has_data: false,
            first_line: true,
        }
    }

    fn decode_line(&mut self, line: &str) -> Option<String> {
        let line = if self.first_line {
            self.first_line = false;
            line.strip_prefix('\u{feff}').unwrap_or(line)
        } else {
            line
        };
        match self.format {
            StreamFormat::Ndjson => (!line.trim().is_empty()).then(|| line.trim_end().to_string()),
            StreamFormat::Sse => {
                if line.is_empty() {
                    let event = if self.has_data {
                        Some(self.data_lines.join("\n"))
                    } else {
                        None
                    };
                    self.data_lines.clear();
                    self.has_data = false;
                    return event;
                }
                if line.starts_with(':') {
                    return None;
                }
                let (field, value) = match line.split_once(':') {
                    Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
                    None => (line, ""),
                };
                if field == "data" {
                    self.data_lines.push(value.to_string());
                    self.has_data = true;
                }
                None
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_stream_event(
    stream: &mut StreamRead<'_>,
    events: &mut Vec<StreamEvent>,
    request_name: &str,
    index: usize,
    elapsed_ms: u64,
    raw: &str,
    contextual: &[ContextualFinding],
    hidden_tail: Option<&str>,
) -> Result<(), TargetSendError> {
    let redactor = stream_redactor(stream);
    let mut reported = crate::redact::RedactionLog::default();
    reported.add_text(raw, &redactor);
    reported.merge_into(stream.known_values);
    let data = redact_contextual_text(raw, contextual);
    let mut redacted = redactor.redact(&data);
    if let Some(hidden) = hidden_tail {
        redacted.push_str(hidden);
    }
    let emitted = stream.sink.map(|sink| {
        (
            sink,
            EmittedStreamEvent {
                request: redactor.redact(request_name),
                index,
                elapsed_ms,
                data: redacted.clone(),
            },
        )
    });
    events.push(StreamEvent {
        index,
        elapsed_ms,
        data: redacted,
    });
    if let Some((sink, event)) = emitted {
        sink.emit(&event);
    }
    if (stream.is_cancelled)() {
        return Err(TargetSendError::Cancelled);
    }
    Ok(())
}

fn scan_stream_event_data(stream: &mut StreamRead<'_>, data: &str) -> Vec<ContextualFinding> {
    let empty_headers = BTreeMap::new();
    let mut local = stream.known_values.same_rules();
    collect_response_credentials(data, &empty_headers, &mut local);
    let contextual = local.contextual().to_vec();
    stream.known_values.merge(&local);
    contextual
}

fn queue_or_emit_event(
    stream: &mut StreamRead<'_>,
    events: &mut Vec<StreamEvent>,
    request_name: &str,
    index: usize,
    elapsed_ms: u64,
    raw: String,
    contextual: Vec<ContextualFinding>,
) -> Result<(), TargetSendError> {
    let redactor = stream_redactor(stream);
    if redactor.split_tail_len(&raw) > 0 {
        stream.pending = Some(PendingStreamEvent {
            index,
            elapsed_ms,
            raw,
            contextual,
        });
        return Ok(());
    }
    emit_stream_event(
        stream,
        events,
        request_name,
        index,
        elapsed_ms,
        &raw,
        &contextual,
        None,
    )
}

fn push_stream_event(
    stream: &mut StreamRead<'_>,
    events: &mut Vec<StreamEvent>,
    request_name: &str,
    start: Instant,
    data: String,
) -> Result<(), TargetSendError> {
    if (stream.is_cancelled)() {
        return Err(TargetSendError::Cancelled);
    }
    let index = stream.next_index;
    stream.next_index += 1;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if let Some(pending) = stream.pending.take() {
        let redactor_before = stream_redactor(stream);
        let carry_len = redactor_before.extending_tail_len(&pending.raw, &data);
        if carry_len == 0 {
            emit_stream_event(
                stream,
                events,
                request_name,
                pending.index,
                pending.elapsed_ms,
                &pending.raw,
                &pending.contextual,
                None,
            )?;
            let contextual = scan_stream_event_data(stream, &data);
            queue_or_emit_event(
                stream,
                events,
                request_name,
                index,
                elapsed_ms,
                data,
                contextual,
            )?;
        } else {
            let tail_start = pending.raw.len() - carry_len;
            let carried = pending.raw[tail_start..].to_string();
            let safe_raw = pending.raw[..tail_start].to_string();
            let mut combined = carried;
            combined.push_str(&data);
            let contextual = scan_stream_event_data(stream, &combined);
            emit_stream_event(
                stream,
                events,
                request_name,
                pending.index,
                pending.elapsed_ms,
                &safe_raw,
                &pending.contextual,
                None,
            )?;
            queue_or_emit_event(
                stream,
                events,
                request_name,
                index,
                elapsed_ms,
                combined,
                contextual,
            )?;
        }
    } else {
        let contextual = scan_stream_event_data(stream, &data);
        queue_or_emit_event(
            stream,
            events,
            request_name,
            index,
            elapsed_ms,
            data,
            contextual,
        )?;
    }
    Ok(())
}

fn flush_pending_tail(
    stream: &mut StreamRead<'_>,
    events: &mut Vec<StreamEvent>,
    request_name: &str,
) -> Result<(), TargetSendError> {
    if let Some(pending) = stream.pending.take() {
        let redactor = stream_redactor(stream);
        let tail_len = redactor.split_tail_len(&pending.raw);
        let split = pending.raw.len() - tail_len;
        let hidden = (tail_len > 0).then_some("***");
        emit_stream_event(
            stream,
            events,
            request_name,
            pending.index,
            pending.elapsed_ms,
            &pending.raw[..split],
            &pending.contextual,
            hidden,
        )?;
    }
    Ok(())
}

/// Rewrite streamed event data in the aggregated raw body to match the redacted events, hiding
/// secrets that were split across event boundaries in the rendered body too.
pub(super) fn sanitize_stream_split_body(
    text: &str,
    content_type: &str,
    events: &[StreamEvent],
) -> String {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    if events.is_empty() {
        return text.to_string();
    }
    match media.as_str() {
        "text/event-stream" => sanitize_sse_body(text, events),
        "application/x-ndjson" => sanitize_ndjson_body(text, events),
        _ => text.to_string(),
    }
}

fn apply_event_data_to_lines(
    lines: &mut [(String, String)],
    data_lines: &[(usize, String)],
    data: &str,
) {
    if data_lines.is_empty() {
        return;
    }
    let replacements: Vec<&str> = data.split('\n').collect();
    if replacements.len() == data_lines.len() {
        for ((index, prefix), replacement) in data_lines.iter().zip(replacements) {
            lines[*index].0 = format!("{prefix}{replacement}");
        }
    } else {
        for (position, (index, prefix)) in data_lines.iter().enumerate() {
            let replacement = if position == 0 {
                data.replace('\n', " ")
            } else {
                String::new()
            };
            lines[*index].0 = format!("{prefix}{replacement}");
        }
    }
}

fn sanitize_sse_body(text: &str, events: &[StreamEvent]) -> String {
    let mut lines = split_lines(text);
    let mut event_index = 0usize;
    let mut index = 0usize;
    while index < lines.len() {
        if lines[index].0.is_empty() {
            index += 1;
            continue;
        }
        let mut data_lines = Vec::new();
        while index < lines.len() && !lines[index].0.is_empty() {
            let (field, value) = sse_field_value(&lines[index].0);
            if field == "data" {
                let raw_prefix = &lines[index].0[..lines[index].0.len() - value.len()];
                let prefix = if raw_prefix.contains(':') {
                    raw_prefix.to_string()
                } else {
                    format!("{raw_prefix}: ")
                };
                data_lines.push((index, prefix));
            }
            index += 1;
        }
        let terminated = index < lines.len();
        if terminated && !data_lines.is_empty() && event_index < events.len() {
            apply_event_data_to_lines(&mut lines, &data_lines, &events[event_index].data);
            event_index += 1;
        }
    }
    join_lines(&lines)
}

fn sanitize_ndjson_body(text: &str, events: &[StreamEvent]) -> String {
    let mut lines = split_lines(text);
    let mut event_index = 0usize;
    for (line_number, line) in lines.iter_mut().enumerate() {
        let (bom, content) = if line_number == 0
            && let Some(rest) = line.0.strip_prefix('\u{feff}')
        {
            ("\u{feff}", rest)
        } else {
            ("", line.0.as_str())
        };
        if content.trim().is_empty() {
            continue;
        }
        if event_index < events.len() {
            let trimmed = content.trim_end();
            let trailing = &content[trimmed.len()..];
            line.0 = format!("{bom}{}{trailing}", events[event_index].data);
            event_index += 1;
        }
    }
    join_lines(&lines)
}

/// Hide contextual JSON findings inside an aggregated SSE or NDJSON stream body.
pub(super) fn sanitize_stream_body(
    text: &str,
    content_type: &str,
    rules: &RedactionRules,
) -> (String, Vec<ContextualFinding>) {
    sanitize_stream_body_with(text, content_type, rules, |_, is_string| {
        if is_string {
            "***".to_string()
        } else {
            "\"***\"".to_string()
        }
    })
}

/// Like [`sanitize_stream_body`], using `replacement(finding, is_string)` for every hidden value.
pub(super) fn sanitize_stream_body_with(
    text: &str,
    content_type: &str,
    rules: &RedactionRules,
    mut replacement: impl FnMut(&ContextualFinding, bool) -> String,
) -> (String, Vec<ContextualFinding>) {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    if media == "application/x-ndjson" {
        sanitize_ndjson(text, rules, &mut replacement)
    } else if media == "text/event-stream" {
        sanitize_sse(text, rules, &mut replacement)
    } else {
        (text.to_string(), Vec::new())
    }
}

/// Scan an SSE or NDJSON body for credentials event by event, so that JSON fields stay
/// contextual while tokens in comments and other SSE lines are still learned.
pub(super) fn collect_stream_credentials(
    text: &str,
    content_type: &str,
    known: &mut Findings,
) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    let empty = BTreeMap::new();
    match media.as_str() {
        "application/x-ndjson" => {
            let mut matched = false;
            for (index, line) in text.lines().enumerate() {
                let line = if index == 0 {
                    line.strip_prefix('\u{feff}').unwrap_or(line)
                } else {
                    line
                };
                if !line.trim().is_empty() {
                    matched |= collect_response_credentials(line, &empty, known);
                }
            }
            matched
        }
        "text/event-stream" => {
            let lines = split_lines(text);
            let flushes: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, (content, _))| content.is_empty())
                .map(|(index, _)| index)
                .collect();
            let mut matched = false;
            let mut start = 0;
            for index in flushes {
                matched |= collect_sse_block_credentials(&lines[start..=index], &empty, known);
                start = index + 1;
            }
            if start < lines.len() {
                matched |= collect_sse_block_credentials(&lines[start..], &empty, known);
            }
            matched
        }
        _ => collect_response_credentials(text, &empty, known),
    }
}

fn sse_field_value(content: &str) -> (&str, &str) {
    let line = content.strip_prefix('\u{feff}').unwrap_or(content);
    if let Some(rest) = line.strip_prefix(':') {
        return ("", rest.strip_prefix(' ').unwrap_or(rest));
    }
    match line.split_once(':') {
        Some((field, rest))
            if !field.is_empty()
                && field
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) =>
        {
            (field, rest.strip_prefix(' ').unwrap_or(rest))
        }
        None if !line.is_empty()
            && line
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) =>
        {
            (line, "")
        }
        _ => ("", content),
    }
}

fn collect_sse_block_credentials(
    lines: &[(String, String)],
    empty: &BTreeMap<String, String>,
    known: &mut Findings,
) -> bool {
    let mut data_lines = Vec::new();
    let mut matched = false;
    for (content, _) in lines {
        if content.is_empty() {
            continue;
        }
        let (field, value) = sse_field_value(content);
        if field == "data" {
            data_lines.push(value);
        } else {
            matched |= collect_response_credentials(value, empty, known);
        }
    }
    if !data_lines.is_empty() {
        matched |= collect_response_credentials(&data_lines.join("\n"), empty, known);
    }
    matched
}

fn stream_contextual(text: &str, rules: &RedactionRules) -> Vec<ContextualFinding> {
    let mut local = Findings::with_rules(Arc::new(rules.clone()));
    collect_response_credentials(text, &BTreeMap::new(), &mut local);
    local.contextual().to_vec()
}

fn split_lines(text: &str) -> Vec<(String, String)> {
    text.split_inclusive('\n')
        .map(|line| {
            if let Some(content) = line.strip_suffix("\r\n") {
                (content.to_string(), "\r\n".to_string())
            } else if let Some(content) = line.strip_suffix('\n') {
                (content.to_string(), "\n".to_string())
            } else {
                (line.to_string(), String::new())
            }
        })
        .collect()
}

fn join_lines(lines: &[(String, String)]) -> String {
    let mut out = String::new();
    for (content, ending) in lines {
        out.push_str(content);
        out.push_str(ending);
    }
    out
}

fn sanitize_ndjson(
    text: &str,
    rules: &RedactionRules,
    replacement: &mut impl FnMut(&ContextualFinding, bool) -> String,
) -> (String, Vec<ContextualFinding>) {
    let mut lines = split_lines(text);
    let mut findings = std::collections::BTreeSet::new();
    for (index, (content, _)) in lines.iter_mut().enumerate() {
        if content.trim().is_empty() {
            continue;
        }
        let (bom, scan) = match (index == 0)
            .then(|| content.strip_prefix('\u{feff}'))
            .flatten()
        {
            Some(rest) => (true, rest),
            None => (false, content.as_str()),
        };
        let contextual = stream_contextual(scan, rules);
        if !contextual.is_empty() {
            findings.extend(contextual.iter().cloned());
            let updated = replace_contextual_json_with(scan, &contextual, |finding, is_string| {
                replacement(finding, is_string)
            })
            .unwrap_or_else(|| scan.to_string());
            *content = if bom {
                format!("\u{feff}{updated}")
            } else {
                updated
            };
        }
    }
    (join_lines(&lines), findings.into_iter().collect())
}

fn sanitize_sse(
    text: &str,
    rules: &RedactionRules,
    replacement: &mut impl FnMut(&ContextualFinding, bool) -> String,
) -> (String, Vec<ContextualFinding>) {
    let mut lines = split_lines(text);
    let mut findings = std::collections::BTreeSet::new();
    let flushes: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, (content, _))| content.is_empty())
        .map(|(index, _)| index)
        .collect();
    let mut start = 0;
    for index in flushes {
        sanitize_sse_block(&mut lines[start..=index], &mut findings, rules, replacement);
        start = index + 1;
    }
    if start < lines.len() {
        sanitize_sse_block(&mut lines[start..], &mut findings, rules, replacement);
    }
    (join_lines(&lines), findings.into_iter().collect())
}

fn sanitize_sse_block(
    lines: &mut [(String, String)],
    findings: &mut std::collections::BTreeSet<ContextualFinding>,
    rules: &RedactionRules,
    replacement: &mut impl FnMut(&ContextualFinding, bool) -> String,
) {
    let mut data_lines = Vec::new();
    let mut plain_lines = Vec::new();
    for (index, (content, _)) in lines.iter().enumerate() {
        if content.is_empty() {
            continue;
        }
        let (field, value) = sse_field_value(content);
        let prefix = content.len() - value.len();
        if field == "data" {
            data_lines.push((index, prefix, value.to_string()));
        } else {
            plain_lines.push((index, prefix, value.to_string()));
        }
    }
    for (index, prefix, value) in plain_lines {
        let contextual = stream_contextual(&value, rules);
        if contextual.is_empty() {
            continue;
        }
        findings.extend(contextual.iter().cloned());
        let updated = replace_contextual_json_with(&value, &contextual, |finding, is_string| {
            replacement(finding, is_string)
        })
        .unwrap_or(value);
        let content = &lines[index].0;
        lines[index].0 = format!("{}{}", &content[..prefix], updated);
    }
    if data_lines.is_empty() {
        return;
    }
    let combined = data_lines
        .iter()
        .map(|(_, _, value)| value.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let contextual = stream_contextual(&combined, rules);
    if contextual.is_empty() {
        return;
    }
    findings.extend(contextual.iter().cloned());
    let redacted = replace_contextual_json_with_preserving_lines(
        &combined,
        &contextual,
        |finding, is_string| replacement(finding, is_string),
    )
    .unwrap_or(combined);
    let replacements: Vec<&str> = redacted.split('\n').collect();
    if replacements.len() != data_lines.len() {
        return;
    }
    for ((index, prefix, _), replacement) in data_lines.into_iter().zip(replacements) {
        let content = &lines[index].0;
        let updated = format!("{}{}", &content[..prefix], replacement);
        lines[index].0 = updated;
    }
}

pub(super) fn read_stream_body(
    response: &mut reqwest::blocking::Response,
    format: StreamFormat,
    content_type: &'static str,
    request_name: &str,
    headers: &BTreeMap<String, String>,
    stream: &mut StreamRead<'_>,
) -> Result<(Vec<u8>, StreamResult, Option<String>), TargetSendError> {
    let mut header_findings = stream.known_values.same_rules();
    collect_response_credentials("", headers, &mut header_findings);
    stream.known_values.merge(&header_findings);
    let start = Instant::now();
    let mut bytes = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut decoder = StreamDecoder::new(format);
    let mut events = Vec::new();
    let mut read_error = None;
    let mut scanned = 0usize;
    let mut chunk = [0u8; 8192];
    loop {
        if (stream.is_cancelled)() {
            return Err(TargetSendError::Cancelled);
        }
        match response.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_IN_MEMORY_BODY_BYTES.saturating_sub(bytes.len());
                let accepted = n.min(remaining);
                if accepted > 0 {
                    bytes.extend_from_slice(&chunk[..accepted]);
                    pending.extend_from_slice(&chunk[..accepted]);
                    let mut line_start = 0;
                    while let Some(rel) = pending[scanned..].iter().position(|&b| b == b'\n') {
                        let newline = scanned + rel;
                        let mut line_bytes = &pending[line_start..newline];
                        if line_bytes.last() == Some(&b'\r') {
                            line_bytes = &line_bytes[..line_bytes.len() - 1];
                        }
                        let line = String::from_utf8_lossy(line_bytes).into_owned();
                        if let Some(data) = decoder.decode_line(&line) {
                            push_stream_event(stream, &mut events, request_name, start, data)?;
                        }
                        line_start = newline + 1;
                        scanned = line_start;
                    }
                    scanned = pending.len();
                    if line_start > 0 {
                        pending.drain(..line_start);
                        scanned -= line_start;
                    }
                }
                if accepted < n {
                    read_error = Some(body_too_large_message());
                    break;
                }
                if (stream.is_cancelled)() {
                    return Err(TargetSendError::Cancelled);
                }
            }
            Err(err) => {
                read_error = Some(format!("failed to read response body: {err}"));
                break;
            }
        }
    }
    flush_pending_tail(stream, &mut events, request_name)?;
    Ok((
        bytes,
        StreamResult {
            content_type: content_type.to_string(),
            events,
        },
        read_error,
    ))
}

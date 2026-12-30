//! SSE and NDJSON stream decoding.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::Instant;

use super::results::{
    EmittedStreamEvent, MAX_IN_MEMORY_BODY_BYTES, StreamEvent, StreamResult, StreamSink,
};
use super::transport::{TargetSendError, body_too_large_message};
use crate::redact::{Findings, Redactor, collect_response_credentials, redact_contextual_text};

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
}

impl StreamDecoder {
    fn new(format: StreamFormat) -> Self {
        Self {
            format,
            data_lines: Vec::new(),
            has_data: false,
        }
    }

    fn decode_line(&mut self, line: &str) -> Option<String> {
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
    let empty_headers = BTreeMap::new();
    let contextual_start = stream.known_values.contextual().len();
    collect_response_credentials(&data, &empty_headers, stream.known_values);
    let contextual = stream.known_values.contextual_since(contextual_start);
    let data = redact_contextual_text(&data, contextual);
    let redactor = Redactor::new(stream.known_values.iter().cloned());
    let index = events.len() + 1;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let redacted = redactor.redact(&data);
    let emitted = stream.sink.map(|sink| {
        (
            sink,
            EmittedStreamEvent {
                request: redactor.redact(request_name),
                index,
                elapsed_ms,
                data: redacted,
            },
        )
    });
    events.push(StreamEvent {
        index,
        elapsed_ms,
        data,
    });
    if let Some((sink, event)) = emitted {
        sink.emit(&event);
    }
    if (stream.is_cancelled)() {
        return Err(TargetSendError::Cancelled);
    }
    Ok(())
}

pub(super) fn read_stream_body(
    response: &mut reqwest::blocking::Response,
    format: StreamFormat,
    content_type: &'static str,
    request_name: &str,
    headers: &BTreeMap<String, String>,
    stream: &mut StreamRead<'_>,
) -> Result<(Vec<u8>, StreamResult, Option<String>), TargetSendError> {
    collect_response_credentials("", headers, stream.known_values);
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
    Ok((
        bytes,
        StreamResult {
            content_type: content_type.to_string(),
            events,
        },
        read_error,
    ))
}

use std::collections::BTreeMap;
use std::io::Write;

use serde_json::{Value, json};

use crate::parser::GRPC;
use crate::redact::Redactor;
use crate::run::{
    Direction, DryRunRequest, EmittedStreamEvent, ListedRequest, MessageData, RequestResult,
    RequestTiming, ResponseResult, RunOutput, WebSocketMessage, WebSocketResult, row_suffix,
};

pub const BODY_LIMIT_BYTES: usize = 4096;

#[derive(Debug)]
pub enum StdoutWriteError {
    BrokenPipe,
    Io(std::io::Error),
}

impl StdoutWriteError {
    pub fn is_broken_pipe(&self) -> bool {
        matches!(self, Self::BrokenPipe)
    }
}

impl std::fmt::Display for StdoutWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BrokenPipe => write!(f, "stdout pipe closed"),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for StdoutWriteError {}

/// Write UTF-8 output to stdout, surfacing a closed pipe separately so callers
/// can exit cleanly when a downstream consumer stops reading.
pub fn write_stdout(text: &str) -> Result<(), StdoutWriteError> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .map_err(map_stdout_error)?;
    stdout.flush().map_err(map_stdout_error)
}

fn map_stdout_error(err: std::io::Error) -> StdoutWriteError {
    if err.kind() == std::io::ErrorKind::BrokenPipe {
        StdoutWriteError::BrokenPipe
    } else {
        StdoutWriteError::Io(err)
    }
}

/// Maximum response body bytes shown in JSON and verbose human output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLimit {
    Bytes(usize),
    Full,
}

impl Default for BodyLimit {
    fn default() -> Self {
        Self::Bytes(BODY_LIMIT_BYTES)
    }
}

impl BodyLimit {
    /// Parse a non-negative decimal byte count or `full`.
    pub fn parse(value: &str) -> Result<Self, String> {
        if value == "full" {
            return Ok(Self::Full);
        }
        if !value.is_empty()
            && value.bytes().all(|b| b.is_ascii_digit())
            && let Ok(bytes) = value.parse::<usize>()
        {
            return Ok(Self::Bytes(bytes));
        }
        Err(format!(
            "invalid body limit: `{value}` (expected a non-negative integer or `full`)"
        ))
    }
}

/// Render one redacted stream event line for incremental delivery.
pub fn render_stream_event(event: &EmittedStreamEvent) -> String {
    let mut rendered = format!(
        "STREAM  {}  event={}  +{}ms\n",
        event.request, event.index, event.elapsed_ms
    );
    for line in event.data.split('\n') {
        rendered.push_str("  ");
        rendered.push_str(line);
        rendered.push('\n');
    }
    rendered
}

/// Render human-readable output. Ends with a newline.
pub fn render_human(output: &RunOutput) -> String {
    render_human_verbose(output, false)
}

/// Render human-readable output, optionally with indented response details.
pub fn render_human_verbose(output: &RunOutput, verbose: bool) -> String {
    let redactor = Redactor::new(output.findings.iter().cloned());
    let header_redactor = header_name_redactor(&output.findings);
    let redact_header_name = |name: &str| -> String {
        let lower = name.to_ascii_lowercase();
        let redacted = header_redactor.redact(&lower);
        if redacted == lower {
            name.to_string()
        } else {
            redacted
        }
    };
    let mut lines: Vec<String> = Vec::new();
    for result in &output.results {
        if output.dry_run && result.error.is_none() {
            lines.push(format!("DRY-RUN  {}", shown_name(result, &redactor)));
            lines.push(format!(
                "  {} {}",
                redactor.redact(&result.method),
                redact_url(output, &redactor, &result.url)
            ));
            if let Some(request) = &result.dry_run_request {
                for (name, value) in &request.headers {
                    let value = crate::redact::redact_contextual_header(
                        name,
                        value,
                        output.findings.contextual(),
                    );
                    lines.push(format!(
                        "  {}: {}",
                        redact_header_name(name),
                        redactor.redact(value)
                    ));
                }
                for step in request.steps.iter().flatten() {
                    let step = step.map(|text| redactor.redact(text));
                    let code = step.code.map(|code| code.to_string());
                    let parts = [
                        Some(step.step.to_string()),
                        step.name,
                        step.condition,
                        code,
                        step.data,
                    ];
                    let line: Vec<String> = parts.into_iter().flatten().collect();
                    lines.push(format!(
                        "  === {}",
                        line.join(" ").replace('\n', "\n      ")
                    ));
                }
                if let Some(body) = &request.body {
                    lines.push(String::new());
                    let body =
                        crate::redact::redact_contextual_text(body, output.findings.contextual());
                    let redacted_body = redactor.redact(&body);
                    for body_line in redacted_body.split('\n') {
                        lines.push(format!("  {body_line}"));
                    }
                }
            }
        } else {
            push_result_lines(&mut lines, result, &redactor);
            if verbose && let Some(timing) = &result.timing {
                lines.push(timing_line(timing));
            }
            if verbose
                && !output.dry_run
                && let Some(response) = &result.response
            {
                push_verbose_response_lines(
                    &mut lines,
                    response,
                    &redactor,
                    &header_redactor,
                    output.body_limit,
                );
            }
        }
    }
    for warning in &output.warnings {
        lines.push(format!("WARN  {}", redactor.redact(warning)));
    }
    lines.push(format!(
        "Summary: {} passed, {} failed, {} total",
        output.summary.passed, output.summary.failed, output.summary.total
    ));
    let mut rendered = lines.join("\n");
    rendered.push('\n');
    rendered
}

/// Render matching requests as a JSON array of `{file,name,method,url,tags}`.
pub fn render_list_json(entries: &[ListedRequest]) -> String {
    let items: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "file": entry.file,
                "name": entry.name,
                "method": entry.method,
                "url": entry.url,
                "tags": entry.tags,
            })
        })
        .collect();
    Value::Array(items).to_string()
}

/// Render matching requests as one line each, with `tags=` appended when present.
pub fn render_list_human(entries: &[ListedRequest]) -> String {
    let mut rendered = String::new();
    for entry in entries {
        rendered.push_str(&format!(
            "{}  {}  {}  {}",
            entry.file, entry.name, entry.method, entry.url
        ));
        if !entry.tags.is_empty() {
            rendered.push_str(&format!("  tags={}", entry.tags.join(",")));
        }
        rendered.push('\n');
    }
    rendered
}

/// The redacted request name, with its row in a `--data` run.
fn shown_name(result: &RequestResult, redactor: &Redactor) -> String {
    redactor.redact(&result.name) + &row_suffix(result.row)
}

fn push_result_lines(lines: &mut Vec<String>, result: &RequestResult, redactor: &Redactor) {
    let label = if result.passed() { "PASS" } else { "FAIL" };
    let status_or_error = match (&result.status, &result.error) {
        (Some(status), _) if result.method == GRPC => crate::grpc::shown_status(*status),
        (Some(status), _) => status.to_string(),
        (None, Some(error)) => redactor.redact(error),
        (None, None) => String::new(),
    };
    lines.push(format!(
        "{label}  {}  {}  {}ms{}",
        shown_name(result, redactor),
        status_or_error,
        result.duration_ms,
        if result.unasserted {
            "  (unasserted)"
        } else {
            ""
        }
    ));
    if let Some(download) = result
        .response
        .as_ref()
        .and_then(|response| response.download.as_ref())
    {
        lines.push(format!(
            "  download: {} ({} bytes)",
            redactor.redact(&download.path),
            download.bytes
        ));
    }
    if let Some(stream) = result
        .response
        .as_ref()
        .and_then(|response| response.stream.as_ref())
    {
        lines.push(format!(
            "  stream: {} ({} events)",
            redactor.redact(&stream.content_type),
            stream.event_count()
        ));
    }
    if let Some(websocket) = result
        .response
        .as_ref()
        .and_then(|response| response.websocket.as_ref())
    {
        let close = match &websocket.close {
            Some(close) => format!(
                ", closed by {} with code {}",
                if close.by_server { "server" } else { "client" },
                close.code
            ),
            None => String::new(),
        };
        lines.push(format!(
            "  websocket: {} sent, {} received{close}",
            websocket.sent_count(),
            websocket.received_count()
        ));
        if !result.passed() {
            let messages = websocket_messages(websocket, redactor, BodyLimit::default());
            let last = messages
                .iter()
                .rfind(|shown| shown.message.direction == Direction::Received);
            if let Some(last) = last {
                lines.push(format!("  last message:{}", &websocket_line(last)[1..]));
            }
        }
    }
    if result.status.is_some()
        && let Some(error) = &result.error
    {
        lines.push(format!("  error: {}", redactor.redact(error)));
    }
    for assertion in &result.assertions {
        if !assertion.passed {
            lines.push(format!(
                "  {} {}",
                redactor.redact(&assertion.expr),
                redactor.redact(&assertion.outcome())
            ));
        }
    }
}

/// Measured phases only: a reused connection has no `dns` or `connect` part.
fn timing_line(timing: &RequestTiming) -> String {
    let phases: Vec<String> = [
        ("dns", timing.dns_ms),
        ("connect", timing.connect_ms),
        ("headers", Some(timing.headers_ms)),
        ("download", timing.download_ms),
    ]
    .into_iter()
    .filter_map(|(phase, ms)| Some(format!("{phase} {}ms", ms?)))
    .collect();
    format!("  timing: {}", phases.join(", "))
}

/// The redacted body of a response, and whether some of it is left out.
fn render_response_body(
    redactor: &Redactor,
    response: &ResponseResult,
    limit: BodyLimit,
) -> (String, bool) {
    if response.body_cut {
        // The cut may have split a secret, which then no longer matches as a whole.
        let body = redactor.redact_cut_tail(&response.body);
        return (render_redacted_body(redactor, &body, limit).0, true);
    }
    render_redacted_body(redactor, &response.body, limit)
}

fn render_redacted_body(redactor: &Redactor, body: &str, limit: BodyLimit) -> (String, bool) {
    match limit {
        BodyLimit::Bytes(max) => redactor.redact_truncated(body, max),
        BodyLimit::Full => (redactor.redact(body), false),
    }
}

fn header_name_redactor(known_values: &crate::redact::Findings) -> Redactor {
    Redactor::for_header_names(known_values)
}

fn push_verbose_response_lines(
    lines: &mut Vec<String>,
    response: &ResponseResult,
    redactor: &Redactor,
    header_redactor: &Redactor,
    limit: BodyLimit,
) {
    lines.push(format!("  status: {}", response.status));
    for (name, value) in &response.headers {
        lines.push(format!(
            "  {}: {}",
            header_redactor.redact(&name.to_ascii_lowercase()),
            redactor.redact(value)
        ));
    }
    if response.stream.is_some() {
        return;
    }
    if let Some(websocket) = &response.websocket {
        for shown in websocket_messages(websocket, redactor, limit) {
            lines.push(websocket_line(&shown));
        }
        return;
    }
    let (body, _) = render_response_body(redactor, response, limit);
    if !body.is_empty() {
        lines.push(String::new());
        for body_line in body.split('\n') {
            lines.push(format!("  {body_line}"));
        }
    }
}

/// JSON form of a dry-run request: the headers and body human output shows, except that names are
/// lowercased, repeated names are joined with `, `, and the body obeys the limit, as in `response`.
fn dry_run_request_json(
    request: &DryRunRequest,
    redactor: &Redactor,
    header_redactor: &Redactor,
    contextual: &[crate::redact::ContextualFinding],
    limit: BodyLimit,
) -> Value {
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in &request.headers {
        let value = crate::redact::redact_contextual_header(name, value, contextual);
        let value = redactor.redact(value);
        headers
            .entry(header_redactor.redact(&name.to_ascii_lowercase()))
            .and_modify(|joined| {
                joined.push_str(", ");
                joined.push_str(&value);
            })
            .or_insert(value);
    }
    let (body, truncated) = match &request.body {
        Some(body) => {
            let body = crate::redact::redact_contextual_text(body, contextual);
            let (body, truncated) = render_redacted_body(redactor, &body, limit);
            (Some(body), truncated)
        }
        None => (None, false),
    };
    let mut shown = json!({"headers": headers, "body": body, "truncated": truncated});
    if let Some(steps) = &request.steps {
        let steps: Vec<_> = steps
            .iter()
            .map(|step| step.map(|text| redactor.redact(text)))
            .collect();
        shown["steps"] = json!(steps);
    }
    shown
}

/// Build the JSON document value with all known values redacted and bodies truncated.
pub fn to_json_value(output: &RunOutput) -> Value {
    json_document(output, false)
}

/// Like `to_json_value`, but passing results drop `timing` and the response (keeping only download and stream
/// summaries) and replace `assertions`, whose `actual` can hold most of a body, with an
/// `assertions_passed` count. Failed results and the dry-run `request` are unchanged, and
/// top-level `compact: true` marks the omission.
pub fn to_compact_json_value(output: &RunOutput) -> Value {
    json_document(output, true)
}

fn redact_url(output: &RunOutput, redactor: &Redactor, url: &str) -> String {
    let redacted = redactor.redact(url);
    crate::run::redact_url_literals(&redacted, &output.findings, output.findings.url_literals())
}

fn json_document(output: &RunOutput, compact: bool) -> Value {
    let redactor = Redactor::from_findings(&output.findings);
    let header_redactor = header_name_redactor(&output.findings);
    let redactions = collect_redactions(output, &redactor);
    let results: Vec<Value> = output
        .results
        .iter()
        .map(|result| {
            let brief = compact && result.passed();
            let mut obj = serde_json::Map::new();
            obj.insert("file".into(), json!(redactor.redact(&result.file)));
            obj.insert("name".into(), json!(redactor.redact(&result.name)));
            if let Some(row) = result.row {
                obj.insert("row".into(), json!(row));
            }
            obj.insert("method".into(), json!(redactor.redact(&result.method)));
            obj.insert(
                "url".into(),
                json!(redact_url(output, &redactor, &result.url)),
            );
            obj.insert(
                "status".into(),
                match result.status {
                    Some(status) => json!(status),
                    None => Value::Null,
                },
            );
            obj.insert("duration_ms".into(), json!(result.duration_ms));
            if !brief && let Some(timing) = &result.timing {
                obj.insert(
                    "timing".into(),
                    json!({
                        "dns_ms": timing.dns_ms,
                        "connect_ms": timing.connect_ms,
                        "headers_ms": timing.headers_ms,
                        "download_ms": timing.download_ms,
                    }),
                );
            }
            if brief {
                obj.insert("assertions_passed".into(), json!(result.assertions.len()));
            } else {
                let assertions: Vec<Value> = result
                    .assertions
                    .iter()
                    .map(|assertion| {
                        let mut fields = json!({
                            "expr": redactor.redact(&assertion.expr),
                            "passed": assertion.passed,
                            "actual": redactor.redact(&assertion.actual),
                        });
                        if let Some(expected) = &assertion.expected {
                            fields["expected"] = json!(redactor.redact(expected));
                        }
                        fields
                    })
                    .collect();
                obj.insert("assertions".into(), json!(assertions));
            }
            obj.insert(
                "error".into(),
                match &result.error {
                    Some(error) => json!(redactor.redact(error)),
                    None => Value::Null,
                },
            );
            if result.unasserted {
                obj.insert("unasserted".into(), json!(true));
            }
            if let Some(request) = &result.dry_run_request {
                // Kept when compact: a dry run is asked for precisely to see the request.
                obj.insert(
                    "request".into(),
                    dry_run_request_json(
                        request,
                        &redactor,
                        &header_redactor,
                        output.findings.contextual(),
                        output.body_limit,
                    ),
                );
            }
            if brief {
                if let Some(response) = &result.response {
                    let summary = brief_response(response, &redactor);
                    if !summary.is_empty() {
                        obj.insert("response".into(), Value::Object(summary));
                    }
                }
            } else if let Some(response) = &result.response {
                let headers: serde_json::Map<String, Value> = response
                    .headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            header_redactor.redact(&name.to_ascii_lowercase()),
                            json!(redactor.redact(value)),
                        )
                    })
                    .collect();
                let (body, truncated, download) = if let Some(download) = &response.download {
                    (
                        String::new(),
                        false,
                        Some(json!({
                            "path": redactor.redact(&download.path),
                            "bytes": download.bytes,
                        })),
                    )
                } else {
                    let (body, truncated) =
                        render_response_body(&redactor, response, output.body_limit);
                    (body, truncated, None)
                };
                let mut response_obj = serde_json::Map::new();
                response_obj.insert("status".into(), json!(response.status));
                response_obj.insert("headers".into(), Value::Object(headers));
                response_obj.insert("body".into(), json!(body));
                response_obj.insert("truncated".into(), json!(truncated));
                if let Some(download) = download {
                    response_obj.insert("download".into(), download);
                }
                if let Some(stream) = &response.stream {
                    let events: Vec<Value> = stream
                        .events
                        .iter()
                        .map(|event| {
                            json!({
                                "index": event.index,
                                "elapsed_ms": event.elapsed_ms,
                                "data": redactor.redact(&event.data),
                            })
                        })
                        .collect();
                    response_obj.insert(
                        "stream".into(),
                        json!({
                            "content_type": redactor.redact(&stream.content_type),
                            "event_count": stream.event_count(),
                            "events": events,
                        }),
                    );
                }
                if let Some(websocket) = &response.websocket {
                    let mut summary = websocket_summary(websocket, &redactor);
                    summary["messages"] =
                        websocket_messages(websocket, &redactor, output.body_limit)
                            .iter()
                            .map(ShownMessage::to_json)
                            .collect();
                    response_obj.insert("websocket".into(), summary);
                }
                obj.insert("response".into(), Value::Object(response_obj));
            }
            Value::Object(obj)
        })
        .collect();
    let mut document = json!({
        "results": results,
        "summary": {
            "total": output.summary.total,
            "passed": output.summary.passed,
            "failed": output.summary.failed,
        },
        "redactions": redactions.to_json(&redactor, &output.findings),
    });
    if compact {
        document["compact"] = json!(true);
    }
    if !output.warnings.is_empty()
        && let Some(object) = document.as_object_mut()
    {
        object.insert(
            "warnings".into(),
            json!(
                output
                    .warnings
                    .iter()
                    .map(|warning| redactor.redact(warning))
                    .collect::<Vec<_>>()
            ),
        );
    }
    document
}

fn collect_redactions(output: &RunOutput, redactor: &Redactor) -> crate::redact::RedactionLog {
    let mut log = crate::redact::RedactionLog::default();
    let header_redactor = Redactor::for_header_names(&output.findings);
    log.add_contextual(&output.findings);
    log.add_recorded(&output.findings);
    for result in &output.results {
        log.add_matches(&result.file, "file", redactor);
        log.add_matches(&result.name, "name", redactor);
        log.add_matches(&result.method, "method", redactor);
        log.add_matches(&result.url, "url", redactor);
        if let Some(error) = &result.error {
            log.add_matches(error, "error", redactor);
        }
        for assertion in &result.assertions {
            log.add_matches(&assertion.expr, "assertion", redactor);
            log.add_matches(&assertion.actual, "assertion", redactor);
            if let Some(expected) = &assertion.expected {
                log.add_matches(expected, "assertion", redactor);
            }
        }
        if let Some(request) = &result.dry_run_request {
            for (name, value) in &request.headers {
                let lower = name.to_ascii_lowercase();
                let location = format!("header:{lower}");
                log.add_matches(&lower, &location, &header_redactor);
                log.add_matches(value, &location, redactor);
            }
            if let Some(body) = &request.body {
                log.add_text(body, redactor);
            }
            for step in request.steps.iter().flatten() {
                for text in [
                    step.name.as_deref(),
                    step.condition.as_deref(),
                    step.data.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    log.add_matches(text, "request", redactor);
                }
            }
        }
        if let Some(response) = &result.response {
            for (name, value) in &response.headers {
                let lower = name.to_ascii_lowercase();
                let location = format!("header:{lower}");
                log.add_matches(&lower, &location, &header_redactor);
                log.add_matches(value, &location, redactor);
            }
            log.add_text(&response.body, redactor);
            if let Some(download) = &response.download {
                log.add_matches(&download.path, "download", redactor);
            }
            if let Some(stream) = &response.stream {
                log.add_matches(&stream.content_type, "stream", redactor);
                for event in &stream.events {
                    log.add_text(&event.data, redactor);
                }
            }
            if let Some(websocket) = &response.websocket {
                for message in &websocket.messages {
                    if let Some(name) = &message.name {
                        log.add_matches(name, "websocket", redactor);
                    }
                }
                for direction in [Direction::Sent, Direction::Received] {
                    let texts: Vec<&str> = websocket
                        .messages
                        .iter()
                        .filter(|message| message.direction == direction)
                        .filter_map(|message| match &message.data {
                            MessageData::Text(text) => Some(text.as_str()),
                            MessageData::Binary(_) => None,
                        })
                        .collect();
                    let separate: String = texts.iter().map(|text| redactor.redact(text)).collect();
                    let joined = texts.concat();
                    if redactor.redact(&joined) != separate {
                        log.add_matches(&joined, "websocket", redactor);
                    } else {
                        for text in texts {
                            log.add_text(text, redactor);
                        }
                    }
                }
                if let Some(close) = &websocket.close {
                    log.add_matches(&close.reason, "websocket", redactor);
                }
            }
        }
    }
    for warning in &output.warnings {
        log.add_matches(warning, "warning", redactor);
    }
    log
}

/// Download and stream facts worth keeping when a passing response is omitted.
fn brief_response(
    response: &ResponseResult,
    redactor: &Redactor,
) -> serde_json::Map<String, Value> {
    let mut summary = serde_json::Map::new();
    if let Some(download) = &response.download {
        summary.insert(
            "download".into(),
            json!({"path": redactor.redact(&download.path), "bytes": download.bytes}),
        );
    }
    if let Some(stream) = &response.stream {
        summary.insert(
            "stream".into(),
            json!({
                "content_type": redactor.redact(&stream.content_type),
                "event_count": stream.event_count(),
            }),
        );
    }
    if let Some(websocket) = &response.websocket {
        summary.insert("websocket".into(), websocket_summary(websocket, redactor));
    }
    summary
}

fn websocket_summary(websocket: &WebSocketResult, redactor: &Redactor) -> Value {
    json!({
        "sent_count": websocket.sent_count(),
        "received_count": websocket.received_count(),
        "close": websocket.close.as_ref().map(|close| json!({
            "code": close.code,
            "reason": redactor.redact(&close.reason),
            "by": if close.by_server { "server" } else { "client" },
        })),
    })
}

/// A WebSocket message as output shows it: redacted, and cut at the body limit.
struct ShownMessage<'a> {
    message: &'a WebSocketMessage,
    name: Option<String>,
    text: Option<String>,
    truncated: bool,
}

impl ShownMessage<'_> {
    fn to_json(&self) -> Value {
        let mut fields = json!({
            "index": self.message.index,
            "direction": direction(self.message),
            "elapsed_ms": self.message.elapsed_ms,
        });
        if self.name.is_some() {
            fields["name"] = json!(self.name);
        }
        match (&self.message.data, &self.text) {
            (MessageData::Binary(size), _) => fields["binary_bytes"] = json!(size),
            (MessageData::Text(_), text) => fields["data"] = json!(text),
        }
        if self.truncated {
            fields["truncated"] = json!(true);
        }
        fields
    }
}

fn direction(message: &WebSocketMessage) -> &'static str {
    match message.direction {
        Direction::Sent => "sent",
        Direction::Received => "received",
    }
}

/// The messages with known values redacted. The body limit covers their total text. When a known
/// value is split over several messages of one direction, all text in that direction is hidden.
fn websocket_messages<'a>(
    websocket: &'a WebSocketResult,
    redactor: &Redactor,
    limit: BodyLimit,
) -> Vec<ShownMessage<'a>> {
    let is_split = |direction: Direction| {
        let texts: Vec<&str> = websocket
            .messages
            .iter()
            .filter(|message| message.direction == direction)
            .filter_map(|message| match &message.data {
                MessageData::Text(text) => Some(text.as_str()),
                MessageData::Binary(_) => None,
            })
            .collect();
        let separate: String = texts.iter().map(|text| redactor.redact(text)).collect();
        redactor.redact(&texts.concat()) != separate
    };
    let split_sent = is_split(Direction::Sent);
    let split_received = is_split(Direction::Received);
    let mut left = match limit {
        BodyLimit::Bytes(max) => Some(max),
        BodyLimit::Full => None,
    };
    websocket
        .messages
        .iter()
        .map(|message| {
            let hidden = match message.direction {
                Direction::Sent => split_sent,
                Direction::Received => split_received,
            };
            let (text, truncated) = match &message.data {
                MessageData::Binary(_) => (None, false),
                MessageData::Text(_) if hidden => (Some("***".to_string()), false),
                MessageData::Text(text) => {
                    let limit = left.map_or(BodyLimit::Full, BodyLimit::Bytes);
                    let (text, truncated) = render_redacted_body(redactor, text, limit);
                    left = left.map(|left| left.saturating_sub(text.len()));
                    (Some(text), truncated)
                }
            };
            ShownMessage {
                message,
                name: message.name.as_deref().map(|name| redactor.redact(name)),
                text,
                truncated,
            }
        })
        .collect()
}

fn websocket_line(shown: &ShownMessage<'_>) -> String {
    let arrow = match shown.message.direction {
        Direction::Sent => "->",
        Direction::Received => "<-",
    };
    let name = match &shown.name {
        Some(name) => format!(" [{name}]"),
        None => String::new(),
    };
    let text = match (&shown.message.data, &shown.text) {
        (MessageData::Binary(size), _) => format!("({size} binary bytes)"),
        (_, text) => text.as_deref().unwrap_or_default().replace('\n', "\n     "),
    };
    let cut = if shown.truncated { " [truncated]" } else { "" };
    format!("  {arrow} {}ms{name} {text}{cut}", shown.message.elapsed_ms)
}

pub fn render_json(output: &RunOutput) -> String {
    to_json_value(output).to_string()
}

pub fn render_compact_json(output: &RunOutput) -> String {
    to_compact_json_value(output).to_string()
}

/// Render a JUnit XML report. Known values are redacted before XML escaping.
pub fn render_junit(output: &RunOutput) -> String {
    let redactor = Redactor::new(output.findings.iter().cloned());
    let total_ms: u64 = output.results.iter().map(|r| r.duration_ms).sum();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<testsuite name=\"suzi\" tests=\"{}\" failures=\"{}\" time=\"{}\">\n",
        output.results.len(),
        output.summary.failed,
        format_seconds(total_ms)
    ));
    for result in &output.results {
        let name = xml_escape(&shown_name(result, &redactor));
        let classname = xml_escape(&redactor.redact(&result.file));
        let time = format_seconds(result.duration_ms);
        if result.passed() && !result.unasserted {
            xml.push_str(&format!(
                "  <testcase name=\"{name}\" classname=\"{classname}\" time=\"{time}\"/>\n"
            ));
        } else {
            let mut details: Vec<String> = Vec::new();
            if let Some(error) = &result.error {
                details.push(format!("request error: {}", redactor.redact(error)));
            }
            for assertion in &result.assertions {
                if !assertion.passed {
                    details.push(format!(
                        "assertion failed: {} {}",
                        redactor.redact(&assertion.expr),
                        redactor.redact(&assertion.outcome())
                    ));
                }
            }
            let details: Vec<String> = details.iter().map(|line| xml_escape(line)).collect();
            xml.push_str(&format!(
                "  <testcase name=\"{name}\" classname=\"{classname}\" time=\"{time}\">\n"
            ));
            if let Some(message) = details.first() {
                let body = details.join("\n");
                xml.push_str(&format!(
                    "    <failure message=\"{message}\">{body}</failure>\n"
                ));
            }
            if result.unasserted {
                xml.push_str(
                    "    <system-out>unasserted: no assertions checked this response</system-out>\n",
                );
            }
            xml.push_str("  </testcase>\n");
        }
    }
    if !output.warnings.is_empty() {
        let warnings: Vec<String> = output
            .warnings
            .iter()
            .map(|warning| xml_escape(&format!("warning: {}", redactor.redact(warning))))
            .collect();
        xml.push_str(&format!(
            "  <system-out>{}</system-out>\n",
            warnings.join("\n")
        ));
    }
    xml.push_str("</testsuite>\n");
    xml
}

fn format_seconds(duration_ms: u64) -> String {
    format!("{:.3}", duration_ms as f64 / 1000.0)
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{0}'..='\u{8}'
            | '\u{b}'
            | '\u{c}'
            | '\u{e}'..='\u{1f}'
            | '\u{fffe}'
            | '\u{ffff}' => out.push('\u{fffd}'),
            _ => out.push(ch),
        }
    }
    out
}

/// Truncate to at most `BODY_LIMIT_BYTES` at a UTF-8 char boundary.
pub fn truncate_body(body: &str) -> (String, bool) {
    truncate_body_with_limit(body, BodyLimit::default())
}

/// Truncate according to `limit` at a UTF-8 char boundary.
pub fn truncate_body_with_limit(body: &str, limit: BodyLimit) -> (String, bool) {
    let max = match limit {
        BodyLimit::Full => return (body.to_string(), false),
        BodyLimit::Bytes(max) => max,
    };
    if body.len() <= max {
        return (body.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    (body[..end].to_string(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::Findings;
    use crate::run::{AssertionResult, DryRunRequest, ResponseResult, Summary};
    use std::collections::BTreeMap;

    fn base_result() -> RequestResult {
        RequestResult {
            file: "demo.http".into(),
            name: "ping".into(),
            row: None,
            method: "GET".into(),
            url: "http://127.0.0.1/x".into(),
            status: Some(200),
            duration_ms: 5,
            timing: None,
            assertions: Vec::new(),
            error: None,
            response: None,
            unasserted: false,
            dry_run_request: None,
        }
    }

    #[test]
    fn timing_line_lists_only_measured_phases() {
        let mut timing = RequestTiming {
            dns_ms: Some(0),
            connect_ms: Some(20),
            headers_ms: 120,
            download_ms: Some(3),
        };
        assert_eq!(
            timing_line(&timing),
            "  timing: dns 0ms, connect 20ms, headers 120ms, download 3ms"
        );
        (timing.dns_ms, timing.connect_ms, timing.download_ms) = (None, None, None);
        assert_eq!(timing_line(&timing), "  timing: headers 120ms");
    }

    fn response(body: &str) -> ResponseResult {
        ResponseResult {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: body.into(),
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        }
    }

    #[test]
    fn a_cut_body_shows_the_same_text_and_no_part_of_a_secret() {
        let limit = BodyLimit::Bytes(100);
        let shown = |body: &str, known: &[String]| {
            let redactor = Redactor::new(known.iter().cloned());
            let full = render_response_body(&redactor, &response(body), limit);
            let mut cut = response(body);
            cut.cut_body(limit);
            assert!(cut.body_cut && cut.body.len() < body.len());
            (full, render_response_body(&redactor, &cut, limit))
        };
        let filler = "lorem ipsum ".repeat(20_000);
        let (full, cut) = shown(
            &format!("a fake-secret-1 {filler}"),
            &["fake-secret-1".into()],
        );
        assert_eq!(full, cut);
        assert!(cut.1);

        // A known value that reaches past the kept part, as `@capture x = body regex` can make.
        let long: String = (0..40_000).map(|n| format!("{n:x}-")).collect();
        for body in [long.clone(), format!("id={long} end")] {
            let (full, cut) = shown(&body, std::slice::from_ref(&long));
            assert!(!cut.0.contains("1-2-3"), "{}", cut.0);
            assert!(
                cut.0.contains("***") && full.0.starts_with(&cut.0),
                "{cut:?}"
            );
        }

        let mut full = response(&filler);
        full.cut_body(BodyLimit::Full);
        assert!(!full.body_cut);
        assert_eq!(full.body, filler);
    }

    #[test]
    fn human_format_with_failed_assert_details_and_summary() {
        let mut ok = base_result();
        ok.assertions.push(AssertionResult {
            expr: "status == 200".into(),
            passed: true,
            actual: "200".into(),
            expected: None,
        });
        ok.response = Some(response("{}"));
        let mut bad = base_result();
        bad.name = "bad".into();
        bad.method = "POST".into();
        bad.status = Some(500);
        bad.duration_ms = 7;
        bad.assertions.push(AssertionResult {
            expr: "status == 200".into(),
            passed: false,
            actual: "500".into(),
            expected: None,
        });
        bad.response = Some(ResponseResult {
            status: 500,
            headers: BTreeMap::new(),
            body: "boom".into(),
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        });
        let output = RunOutput {
            results: vec![ok, bad],
            summary: Summary {
                total: 2,
                passed: 1,
                failed: 1,
            },
            findings: Findings::default(),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let human = render_human(&output);
        assert_eq!(
            human,
            "PASS  ping  200  5ms\n\
             FAIL  bad  500  7ms\n  \
             status == 200 (actual: 500)\n\
             Summary: 1 passed, 1 failed, 2 total\n"
        );
    }

    #[test]
    fn human_format_error_status_priority() {
        let mut failed = base_result();
        failed.status = None;
        failed.error = Some("request failed: connection refused".into());
        let mut capture_failed = base_result();
        capture_failed.error = Some("capture `x` failed: response body is not JSON".into());
        let output = RunOutput {
            results: vec![failed, capture_failed],
            summary: Summary {
                total: 2,
                passed: 0,
                failed: 2,
            },
            findings: Findings::default(),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let human = render_human(&output);
        assert!(human.starts_with("FAIL  ping  request failed: connection refused  5ms\n"));
        assert!(human.contains("FAIL  ping  200  5ms\n"));
        assert!(human.ends_with("Summary: 0 passed, 2 failed, 2 total\n"));
    }

    #[test]
    fn human_dry_run_format_and_redaction() {
        let mut dry = base_result();
        dry.url = "http://127.0.0.1/ping?token=s3cr3t".into();
        dry.status = None;
        dry.duration_ms = 0;
        dry.dry_run_request = Some(DryRunRequest {
            headers: vec![("Authorization".into(), "Bearer s3cr3t".into())],
            body: Some("{\"secret\":\"s3cr3t\",\"line2\":\"cap123\"}".into()),
            steps: None,
        });
        let mut missing = base_result();
        missing.name = "missing".into();
        missing.status = None;
        missing.error = Some(
            "missing variable `x` (set environment variable `x`; available captures: none)".into(),
        );
        missing.duration_ms = 0;
        let output = RunOutput {
            results: vec![dry, missing],
            summary: Summary {
                total: 2,
                passed: 1,
                failed: 1,
            },
            findings: Findings::from_values(["s3cr3t".to_string(), "cap123".to_string()]),
            dry_run: true,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let human = render_human(&output);
        let expected = "\
DRY-RUN  ping
  GET http://127.0.0.1/ping?token=***
  Authorization: Bearer ***

  {\"secret\":\"***\",\"line2\":\"***\"}
FAIL  missing  missing variable `x` (set environment variable `x`; available captures: none)  0ms
Summary: 1 passed, 1 failed, 2 total
";
        assert_eq!(human, expected);
        assert!(!human.contains("s3cr3t"));
        assert!(!human.contains("cap123"));
        for value in [to_json_value(&output), to_compact_json_value(&output)] {
            assert_eq!(
                value["results"][0]["request"],
                json!({
                    "headers": {"authorization": "Bearer ***"},
                    "body": "{\"secret\":\"***\",\"line2\":\"***\"}",
                    "truncated": false
                })
            );
            assert!(value["results"][1].get("request").is_none());
            assert!(!value.to_string().contains("s3cr3t"));
            assert!(!value.to_string().contains("cap123"));
        }
    }

    #[test]
    fn json_golden_shape_nulls_and_omitted_response() {
        let mut no_response = base_result();
        no_response.status = None;
        no_response.duration_ms = 0;
        no_response.error = Some("missing variable `x`".into());
        let output = RunOutput {
            results: vec![no_response],
            summary: Summary {
                total: 1,
                passed: 0,
                failed: 1,
            },
            findings: Findings::default(),
            dry_run: true,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let value = to_json_value(&output);
        assert_eq!(
            value,
            json!({
                "results": [{
                    "file": "demo.http",
                    "name": "ping",
                    "method": "GET",
                    "url": "http://127.0.0.1/x",
                    "status": null,
                    "duration_ms": 0,
                    "assertions": [],
                    "error": "missing variable `x`"
                }],
                "summary": {"total": 1, "passed": 0, "failed": 1},
                "redactions": [],
            })
        );
        let result_obj = value["results"][0].as_object().unwrap();
        assert!(result_obj.contains_key("status"));
        assert!(result_obj.contains_key("error"));
        assert!(!result_obj.contains_key("response"));
    }

    #[test]
    fn json_response_shape_nulls_and_assertions() {
        let mut result = base_result();
        result.assertions.push(AssertionResult {
            expr: "jsonpath $.x == y".into(),
            passed: false,
            actual: "z".into(),
            expected: None,
        });
        result.error = None;
        result.response = Some(ResponseResult {
            status: 200,
            headers: BTreeMap::from([
                ("content-type".into(), "application/json".into()),
                ("x-multi".into(), "a, b".into()),
            ]),
            body: "{\"x\":\"z\"}".into(),
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        });
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 0,
                failed: 1,
            },
            findings: Findings::default(),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let value = to_json_value(&output);
        assert_eq!(
            value["results"][0],
            json!({
                "file": "demo.http",
                "name": "ping",
                "method": "GET",
                "url": "http://127.0.0.1/x",
                "status": 200,
                "duration_ms": 5,
                "assertions": [{"expr": "jsonpath $.x == y", "passed": false, "actual": "z"}],
                "error": null,
                "response": {
                    "status": 200,
                    "headers": {"content-type": "application/json", "x-multi": "a, b"},
                    "body": "{\"x\":\"z\"}",
                    "truncated": false
                }
            })
        );
    }

    #[test]
    fn redaction_every_rendered_field() {
        let mut result = base_result();
        result.url = "http://x/?k=s3cr3t&c=cap123".into();
        result.error = Some("request failed: s3cr3t and cap123".into());
        result.assertions.push(AssertionResult {
            expr: "jsonpath $.x == y".into(),
            passed: false,
            actual: "cap123".into(),
            expected: None,
        });
        result.response = Some(ResponseResult {
            status: 200,
            headers: BTreeMap::from([("x-auth".into(), "s3cr3t cap123".into())]),
            body: "{\"a\":\"s3cr3t\",\"b\":\"cap123\"}".into(),
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        });
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 0,
                failed: 1,
            },
            findings: Findings::from_values(["s3cr3t".to_string(), "cap123".to_string()]),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let json_text = render_json(&output);
        assert!(!json_text.contains("s3cr3t"));
        assert!(!json_text.contains("cap123"));
        assert!(json_text.contains("***"));
        let human = render_human(&output);
        assert!(!human.contains("s3cr3t"));
        assert!(!human.contains("cap123"));
    }

    #[test]
    fn truncation_4096_bytes_char_boundary_and_after_redaction() {
        assert_eq!(truncate_body(&"a".repeat(4096)), ("a".repeat(4096), false));
        let (body, truncated) = truncate_body(&"a".repeat(4097));
        assert!(truncated);
        assert_eq!(body.len(), 4096);

        let unicode = format!("a{}", "é".repeat(3000));
        let (body, truncated) = truncate_body(&unicode);
        assert!(truncated);
        assert!(body.len() <= 4096);
        assert!(std::str::from_utf8(body.as_bytes()).is_ok());

        // Redaction happens before truncation: raw body > 4096 but redacted <= 4096.
        let raw_body = "s3cr3t".repeat(700); // 4200 bytes raw
        let mut result = base_result();
        result.response = Some(ResponseResult {
            status: 200,
            headers: BTreeMap::new(),
            body: raw_body,
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        });
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 1,
                failed: 0,
            },
            findings: Findings::from_values(["s3cr3t".to_string()]),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let value = to_json_value(&output);
        let body = value["results"][0]["response"]["body"].as_str().unwrap();
        assert_eq!(body, "***".repeat(700));
        assert_eq!(value["results"][0]["response"]["truncated"], false);

        // Oversized body in JSON is truncated and reports truncated=true.
        let mut result = base_result();
        result.response = Some(response(&"x".repeat(5000)));
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 1,
                failed: 0,
            },
            findings: Findings::default(),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let value = to_json_value(&output);
        assert_eq!(
            value["results"][0]["response"]["body"]
                .as_str()
                .unwrap()
                .len(),
            4096
        );
        assert_eq!(value["results"][0]["response"]["truncated"], true);
    }

    #[test]
    fn junit_counts_testcases_and_failure_details() {
        let mut ok = base_result();
        ok.name = "ok".into();
        ok.file = "suite.http".into();
        ok.duration_ms = 1500;
        let mut bad = base_result();
        bad.name = "bad".into();
        bad.file = "suite.http".into();
        bad.status = Some(500);
        bad.duration_ms = 250;
        bad.assertions.push(AssertionResult {
            expr: "status == 200".into(),
            passed: false,
            actual: "500".into(),
            expected: None,
        });
        bad.assertions.push(AssertionResult {
            expr: "jsonpath $.x == y".into(),
            passed: true,
            actual: "y".into(),
            expected: None,
        });
        bad.error = Some("capture `t` failed: missing".into());
        let output = RunOutput {
            results: vec![ok, bad],
            summary: Summary {
                total: 2,
                passed: 1,
                failed: 1,
            },
            findings: Findings::default(),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let xml = render_junit(&output);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(
            xml.contains("<testsuite name=\"suzi\" tests=\"2\" failures=\"1\" time=\"1.750\">")
        );
        assert_eq!(xml.matches("<testcase ").count(), 2);
        assert!(xml.contains("  <testcase name=\"ok\" classname=\"suite.http\" time=\"1.500\"/>"));
        assert!(xml.contains("  <testcase name=\"bad\" classname=\"suite.http\" time=\"0.250\">"));
        assert!(xml.contains("assertion failed: status == 200 (actual: 500)"));
        assert!(!xml.contains("jsonpath $.x == y"));
        assert!(xml.contains("request error: capture `t` failed: missing"));
        assert!(xml.contains("</failure>"));
        assert!(xml.ends_with("</testsuite>\n"));
    }

    #[test]
    fn junit_escapes_xml_and_redacts_known_values() {
        let mut result = base_result();
        result.file = "dir/a&b<c>.http".into();
        result.name = "a&b \"q\" 'x' <tag>".into();
        result.status = None;
        result.error = Some("s3cr3t <boom> & \"quoted\" 'apos'".into());
        result.assertions.push(AssertionResult {
            expr: "jsonpath $.v == cap123".into(),
            passed: false,
            actual: "<cap123&>".into(),
            expected: None,
        });
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 0,
                failed: 1,
            },
            findings: Findings::from_values(["s3cr3t".to_string(), "cap123".to_string()]),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let xml = render_junit(&output);
        assert!(!xml.contains("s3cr3t"), "{xml}");
        assert!(!xml.contains("cap123"), "{xml}");
        assert!(xml.contains("***"), "{xml}");
        assert!(
            xml.contains("classname=\"dir/a&amp;b&lt;c&gt;.http\""),
            "{xml}"
        );
        assert!(
            xml.contains("name=\"a&amp;b &quot;q&quot; &apos;x&apos; &lt;tag&gt;\""),
            "{xml}"
        );
        assert!(
            xml.contains(
                "request error: *** &lt;boom&gt; &amp; &quot;quoted&quot; &apos;apos&apos;"
            ),
            "{xml}"
        );
        assert!(
            xml.contains("assertion failed: jsonpath $.v == *** (actual: &lt;***&amp;&gt;)"),
            "{xml}"
        );
        assert!(!xml.contains("s3cr3t <boom>"), "{xml}");
        assert!(!xml.contains("&amp;amp;"), "{xml}");
    }

    #[test]
    fn junit_replaces_xml_illegal_control_characters() {
        let mut result = base_result();
        result.name = "a\u{0}b\u{b}c\u{1f}d\u{fffe}e".into();
        result.status = None;
        result.error = Some("err\u{c} & <\u{1}>\ttab\nline".into());
        result.assertions.push(AssertionResult {
            expr: "jsonpath $.v == x".into(),
            passed: false,
            actual: "\u{0}bad\u{b}\u{ffff}".into(),
            expected: None,
        });
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 0,
                failed: 1,
            },
            findings: Findings::default(),
            dry_run: false,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let xml = render_junit(&output);
        for bad in [
            '\u{0}', '\u{b}', '\u{c}', '\u{1}', '\u{1f}', '\u{fffe}', '\u{ffff}',
        ] {
            assert!(!xml.contains(bad), "{xml}");
        }
        assert!(
            xml.contains("name=\"a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e\""),
            "{xml}"
        );
        assert!(
            xml.contains("err\u{fffd} &amp; &lt;\u{fffd}&gt;\ttab\nline"),
            "{xml}"
        );
        assert!(
            xml.contains("(actual: \u{fffd}bad\u{fffd}\u{fffd})"),
            "{xml}"
        );
    }

    #[test]
    fn body_limit_truncation_boundaries_zero_and_full() {
        assert_eq!(
            truncate_body_with_limit("", BodyLimit::Bytes(0)),
            (String::new(), false)
        );
        assert_eq!(
            truncate_body_with_limit("abc", BodyLimit::Bytes(0)),
            (String::new(), true)
        );
        assert_eq!(
            truncate_body_with_limit("ab", BodyLimit::Bytes(2)),
            ("ab".to_string(), false)
        );
        assert_eq!(
            truncate_body_with_limit("abc", BodyLimit::Bytes(2)),
            ("ab".to_string(), true)
        );
        assert_eq!(
            truncate_body_with_limit("aéé", BodyLimit::Bytes(3)),
            ("aé".to_string(), true)
        );
        assert_eq!(
            truncate_body_with_limit("aéé", BodyLimit::Bytes(4)),
            ("aé".to_string(), true)
        );
        assert_eq!(
            truncate_body_with_limit("abc", BodyLimit::Full),
            ("abc".to_string(), false)
        );
        assert_eq!(BodyLimit::parse("0"), Ok(BodyLimit::Bytes(0)));
        assert_eq!(BodyLimit::parse("full"), Ok(BodyLimit::Full));
        assert!(BodyLimit::parse("-1").is_err());
        assert!(BodyLimit::parse("1.5").is_err());
        assert!(BodyLimit::parse("").is_err());
        assert!(BodyLimit::parse("FULL").is_err());
    }

    #[test]
    fn json_body_limit_zero_custom_and_full() {
        let make = |body: &str, body_limit: BodyLimit| {
            let mut result = base_result();
            result.response = Some(response(body));
            RunOutput {
                results: vec![result],
                summary: Summary {
                    total: 1,
                    passed: 1,
                    failed: 0,
                },
                findings: Findings::default(),
                dry_run: false,
                body_limit,
                warnings: Vec::new(),
            }
        };

        let value = to_json_value(&make("abc", BodyLimit::Bytes(0)));
        assert_eq!(value["results"][0]["response"]["body"], "");
        assert_eq!(value["results"][0]["response"]["truncated"], true);
        let value = to_json_value(&make("", BodyLimit::Bytes(0)));
        assert_eq!(value["results"][0]["response"]["body"], "");
        assert_eq!(value["results"][0]["response"]["truncated"], false);

        let value = to_json_value(&make("abcdef", BodyLimit::Bytes(4)));
        assert_eq!(value["results"][0]["response"]["body"], "abcd");
        assert_eq!(value["results"][0]["response"]["truncated"], true);
        let value = to_json_value(&make("abcd", BodyLimit::Bytes(4)));
        assert_eq!(value["results"][0]["response"]["body"], "abcd");
        assert_eq!(value["results"][0]["response"]["truncated"], false);

        let big = "x".repeat(5000);
        let value = to_json_value(&make(&big, BodyLimit::Full));
        assert_eq!(
            value["results"][0]["response"]["body"]
                .as_str()
                .unwrap()
                .len(),
            5000
        );
        assert_eq!(value["results"][0]["response"]["truncated"], false);
    }

    #[test]
    fn verbose_human_prints_redacted_status_headers_and_body() {
        let mut result = base_result();
        result.status = Some(500);
        result.assertions.push(AssertionResult {
            expr: "status == 200".into(),
            passed: false,
            actual: "500".into(),
            expected: None,
        });
        result.response = Some(ResponseResult {
            status: 500,
            headers: BTreeMap::from([
                ("Content-Type".into(), "application/json".into()),
                ("X-Auth".into(), "s3cr3t cap123".into()),
            ]),
            body: "{\"a\":\"s3cr3t\",\"b\":\"cap123\"}".into(),
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        });
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 0,
                failed: 1,
            },
            findings: Findings::from_values(["s3cr3t".to_string(), "cap123".to_string()]),
            dry_run: false,
            body_limit: BodyLimit::Full,
            warnings: Vec::new(),
        };
        let human = render_human_verbose(&output, true);
        let expected = [
            "FAIL  ping  500  5ms\n",
            "  status == 200 (actual: 500)\n",
            "  status: 500\n",
            "  content-type: application/json\n",
            "  x-auth: *** ***\n",
            "\n",
            "  {\"a\":\"***\",\"b\":\"***\"}\n",
            "Summary: 0 passed, 1 failed, 1 total\n",
        ]
        .concat();
        assert_eq!(human, expected);
        assert!(!human.contains("s3cr3t"));
        assert!(!human.contains("cap123"));
        assert_eq!(render_human_verbose(&output, false), render_human(&output));
    }

    #[test]
    fn verbose_human_applies_body_limit_and_dry_run_ignores_verbose() {
        let mut result = base_result();
        result.response = Some(response("abcdef"));
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 1,
                failed: 0,
            },
            findings: Findings::default(),
            dry_run: false,
            body_limit: BodyLimit::Bytes(3),
            warnings: Vec::new(),
        };
        let human = render_human_verbose(&output, true);
        assert!(human.contains("  status: 200\n"));
        assert!(human.contains("  content-type: application/json\n"));
        assert!(human.contains("\n  abc\n"));
        assert!(!human.contains("abcdef"));

        let mut dry = base_result();
        dry.status = None;
        dry.dry_run_request = Some(DryRunRequest {
            headers: vec![("X-Test".into(), "value".into())],
            body: None,
            steps: None,
        });
        let dry_output = RunOutput {
            results: vec![dry],
            summary: Summary {
                total: 1,
                passed: 1,
                failed: 0,
            },
            findings: Findings::default(),
            dry_run: true,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        assert_eq!(
            render_human_verbose(&dry_output, true),
            render_human(&dry_output)
        );
    }

    #[test]
    fn header_names_and_form_encoded_secrets_are_redacted_everywhere() {
        let mut result = base_result();
        result.response = Some(ResponseResult {
            status: 200,
            headers: BTreeMap::from([
                ("X-S3CR3T-Header".into(), "Bearer pass+word".into()),
                ("X-Other".into(), "pass+word".into()),
                ("x-mixedcasetok-id".into(), "keep".into()),
            ]),
            body: "{\"password\":\"pass+word\"}".into(),
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        });
        let known = Findings::from_values([
            "s3cr3t".to_string(),
            "pass word".to_string(),
            "MixedCaseTok".to_string(),
        ]);
        let output = RunOutput {
            results: vec![result],
            summary: Summary {
                total: 1,
                passed: 1,
                failed: 0,
            },
            findings: known.clone(),
            dry_run: false,
            body_limit: BodyLimit::Full,
            warnings: Vec::new(),
        };
        let human = render_human_verbose(&output, true);
        assert!(human.contains("  x-***-header: Bearer ***\n"), "{human}");
        assert!(human.contains("  x-***-id: keep\n"), "{human}");
        assert!(!human.contains("s3cr3t"));
        assert!(!human.contains("pass+word"));
        assert!(!human.contains("mixedcasetok"));
        let value = to_json_value(&output);
        assert_eq!(
            value["results"][0]["response"]["headers"]["x-***-header"],
            "Bearer ***"
        );
        assert_eq!(value["results"][0]["response"]["headers"]["x-other"], "***");
        assert_eq!(
            value["results"][0]["response"]["headers"]["x-***-id"],
            "keep"
        );
        assert_eq!(
            value["results"][0]["response"]["body"],
            "{\"password\":\"***\"}"
        );
        let json = render_json(&output);
        assert!(!json.contains("s3cr3t"));
        assert!(!json.contains("pass+word"));
        assert!(!json.contains("mixedcasetok"));

        let mut dry = base_result();
        dry.status = None;
        dry.dry_run_request = Some(DryRunRequest {
            headers: vec![
                ("X-S3CR3T-Dry".into(), "pass+word".into()),
                ("X-MixedCaseTok-Dry".into(), "pass+word".into()),
            ],
            body: Some("pass+word".into()),
            steps: None,
        });
        let dry_output = RunOutput {
            results: vec![dry],
            summary: Summary {
                total: 1,
                passed: 1,
                failed: 0,
            },
            findings: known,
            dry_run: true,
            body_limit: BodyLimit::default(),
            warnings: Vec::new(),
        };
        let dry_human = render_human(&dry_output);
        assert!(dry_human.contains("  x-***-dry: ***\n"), "{dry_human}");
        assert!(!dry_human.contains("s3cr3t"));
        assert!(!dry_human.contains("pass+word"));
        assert!(!dry_human.contains("mixedcasetok"));
        assert_eq!(
            to_json_value(&dry_output)["results"][0]["request"]["headers"],
            json!({"x-***-dry": "***, ***"})
        );
    }
}

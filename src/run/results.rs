//! Result, summary, and failure types returned by a run.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::websocket::RecordedExchange;
use crate::output::BodyLimit;
use crate::parser::ParseError;
use crate::redact::{ContextualFinding, Findings};

/// Maximum response bytes buffered in memory per request. Larger bodies fail
/// unless `@download` streams them to disk.
pub const MAX_IN_MEMORY_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Summary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionResult {
    pub expr: String,
    pub passed: bool,
    pub actual: String,
    /// The resolved value of a failed assertion whose `expr` shows only its templates. Raw:
    /// renderers must redact it.
    pub expected: Option<String>,
}

impl AssertionResult {
    /// What a failure shows after `expr`. Raw: renderers must redact it.
    pub(crate) fn outcome(&self) -> String {
        match &self.expected {
            Some(expected) => format!("(actual: {}, expected: {expected})", self.actual),
            None => format!("(actual: {})", self.actual),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadResult {
    pub path: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEvent {
    pub index: usize,
    pub elapsed_ms: u64,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamResult {
    pub content_type: String,
    pub events: Vec<StreamEvent>,
}

impl StreamResult {
    pub fn event_count(&self) -> usize {
        self.events.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Sent,
    Received,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageData {
    Text(String),
    /// Size in bytes; the content is not kept.
    Binary(usize),
}

/// One message of a WebSocket exchange. Raw: renderers must redact it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketMessage {
    pub index: usize,
    pub direction: Direction,
    pub elapsed_ms: u64,
    /// Name given by the `=== expect` step that accepted it.
    pub name: Option<String>,
    pub data: MessageData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketClose {
    pub code: u16,
    pub reason: String,
    pub by_server: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebSocketResult {
    pub messages: Vec<WebSocketMessage>,
    pub close: Option<WebSocketClose>,
}

impl WebSocketResult {
    fn count(&self, direction: Direction) -> usize {
        self.messages
            .iter()
            .filter(|message| message.direction == direction)
            .count()
    }

    pub fn sent_count(&self) -> usize {
        self.count(Direction::Sent)
    }

    pub fn received_count(&self) -> usize {
        self.count(Direction::Received)
    }

    /// Text of the message called `name`.
    pub(super) fn text(&self, name: &str) -> Option<&str> {
        self.messages
            .iter()
            .find_map(|message| match &message.data {
                MessageData::Text(text) if message.name.as_deref() == Some(name) => {
                    Some(text.as_str())
                }
                _ => None,
            })
    }
}

/// A step of a WebSocket exchange as dry runs and request details show it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ShownStep {
    pub step: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

impl ShownStep {
    pub(crate) fn new(step: &crate::parser::Step) -> Self {
        use crate::parser::Step;
        let mut shown = Self {
            step: "send",
            name: None,
            condition: None,
            code: None,
            data: None,
        };
        match step {
            Step::Send(text) => shown.data = Some(text.clone()),
            Step::Wait => shown.step = "wait-for-server",
            Step::Expect { name, condition } => {
                shown.step = "expect";
                shown.name = Some(name.clone());
                shown.condition = Some(condition.expr.clone());
            }
            Step::ExpectClose(code) => {
                shown.step = "expect-close";
                shown.code = *code;
            }
        }
        shown
    }

    /// The same step with `change` applied to its text.
    pub(crate) fn map(&self, change: impl Fn(&str) -> String) -> Self {
        Self {
            step: self.step,
            name: self.name.as_deref().map(&change),
            condition: self.condition.as_deref().map(&change),
            code: self.code,
            data: self.data.as_deref().map(&change),
        }
    }
}

/// Redacted stream event delivered incrementally to a `StreamSink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedStreamEvent {
    pub request: String,
    pub index: usize,
    pub elapsed_ms: u64,
    pub data: String,
}

#[derive(Clone)]
pub struct StreamSink(Arc<dyn Fn(&EmittedStreamEvent) + Send + Sync>);

impl std::fmt::Debug for StreamSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamSink")
    }
}

impl StreamSink {
    pub fn new(handler: impl Fn(&EmittedStreamEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(handler))
    }

    /// The same sink, with the `--data` row added to request names.
    pub(super) fn for_row(&self, row: usize) -> Self {
        let inner = self.clone();
        Self::new(move |event| {
            inner.emit(&EmittedStreamEvent {
                request: format!("{}{}", event.request, row_suffix(Some(row))),
                ..event.clone()
            });
        })
    }

    pub(super) fn emit(&self, event: &EmittedStreamEvent) {
        (self.0)(event);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseResult {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    /// `body` is only a start that is longer than output shows.
    pub body_cut: bool,
    pub download: Option<DownloadResult>,
    pub stream: Option<StreamResult>,
    pub websocket: Option<WebSocketResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunRequest {
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// Steps of a WebSocket exchange, which has these instead of a body.
    pub steps: Option<Vec<ShownStep>>,
}

/// Where the time of one send went, in whole milliseconds. Unknown phases are `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestTiming {
    /// DNS lookup for the connection that carried the response, if this send opened it.
    pub dns_ms: Option<u64>,
    /// TCP connect, any proxy tunnel, and TLS handshake for that connection.
    pub connect_ms: Option<u64>,
    /// From the start of the send, including DNS, connect, and redirects, to the response headers.
    pub headers_ms: u64,
    /// From the response headers to the end of the body.
    pub download_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestResult {
    pub file: String,
    pub name: String,
    /// 1-based `--data` row this request ran for.
    pub row: Option<usize>,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub duration_ms: u64,
    /// Breakdown of the last send, when it got response headers from a live server.
    pub timing: Option<RequestTiming>,
    pub assertions: Vec<AssertionResult>,
    pub error: Option<String>,
    pub response: Option<ResponseResult>,
    /// A response arrived but the request has no assertions, so nothing about it was checked.
    pub unasserted: bool,
    /// Request headers/body resolved by a dry run. Raw: renderers must redact them.
    pub dry_run_request: Option<DryRunRequest>,
}

/// How much more of a body is kept than the output limit: redaction shortens what is shown.
const KEPT_BEYOND_LIMIT: usize = 64 * 1024;

impl ResponseResult {
    /// Free the part of a long body that output with `limit` cannot reach.
    pub(crate) fn cut_body(&mut self, limit: crate::output::BodyLimit) {
        let crate::output::BodyLimit::Bytes(limit) = limit else {
            return;
        };
        let keep = limit.saturating_add(KEPT_BEYOND_LIMIT);
        if self.body.len() > keep {
            self.body.truncate(self.body.floor_char_boundary(keep));
            self.body.shrink_to_fit();
            self.body_cut = true;
        }
    }
}

impl RequestResult {
    pub fn passed(&self) -> bool {
        self.error.is_none() && self.assertions.iter().all(|a| a.passed)
    }
}

/// Raw response facts kept for `--record` fixtures, before contextual display redaction.
#[derive(Debug)]
pub(crate) struct RecordedResponse {
    pub raw_body: Vec<u8>,
    pub raw_headers: BTreeMap<String, String>,
    pub contextual: Vec<ContextualFinding>,
    pub raw_websocket: Option<RecordedExchange>,
}

/// What follows a request name wherever it is shown, to tell the rows of a `--data` run apart.
pub(crate) fn row_suffix(row: Option<usize>) -> String {
    row.map_or_else(String::new, |row| format!(" [row {row}]"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub results: Vec<RequestResult>,
    pub summary: Summary,
    /// Findings for redaction and reporting.
    pub findings: Findings,
    pub dry_run: bool,
    /// Resolved response body limit (CLI override > config > default).
    pub body_limit: BodyLimit,
    /// Non-fatal notices, such as dependency expansion adding potentially mutating requests.
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum RunFailure {
    Config(String),
    /// Like `Config`, with a suggestion for fixing it.
    Hinted {
        message: String,
        hint: String,
    },
    Parse(ParseError),
}

impl RunFailure {
    pub(crate) fn config(message: String, hint: Option<String>) -> Self {
        match hint {
            Some(hint) => Self::Hinted { message, hint },
            None => Self::Config(message),
        }
    }
}

impl std::fmt::Display for RunFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunFailure::Config(msg) | RunFailure::Hinted { message: msg, .. } => {
                write!(f, "{msg}")
            }
            RunFailure::Parse(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RunFailure {}

impl From<ParseError> for RunFailure {
    fn from(err: ParseError) -> Self {
        RunFailure::Parse(err)
    }
}

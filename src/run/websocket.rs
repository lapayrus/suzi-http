//! WebSocket exchanges: the steps of a `WEBSOCKET` request against a server or a fixture.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::{client::generate_key, derive_accept_key};
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as SocketError, Message};

use super::assertions::{evaluate_assertions, evaluate_exchange, evaluate_response_with_findings};
use super::body::ResolvedRequest;
use super::charset::decode_body;
use super::client::{ClientIdentity, async_client};
use super::execute::failure_result;
use super::results::{
    AssertionResult, Direction, MAX_IN_MEMORY_BODY_BYTES, MessageData, RecordedResponse,
    RequestResult, RequestTiming, ResponseResult, RunFailure, WebSocketClose, WebSocketMessage,
    WebSocketResult,
};
use super::retry::{is_retryable_status, retry_delay_with_jitter, retry_jitter_seed};
use super::timing::millis;
use super::transport::{
    add_set_cookie_value, body_too_large_message, joined_headers, request_error_message,
};
use crate::parser::{Request, RequestFile, Step};
use crate::redact::{
    ContextualFinding, Findings, collect_error_credentials, collect_lowercased_values,
    collect_request_credentials, collect_response_credentials, redact_contextual_header,
    redact_contextual_text,
};

const MAX_MESSAGES: usize = 10_000;
/// How long to wait for the reply to our close message.
const CLOSE_WAIT: Duration = Duration::from_secs(1);
/// How often a wait looks whether the run was cancelled.
const CANCEL_CHECK: Duration = Duration::from_millis(100);
/// Reported when a connection ends without a close message (RFC 6455, section 7.1.5).
const CLOSED_ABNORMALLY: u16 = 1006;
const CLOSED_WITHOUT_CODE: u16 = 1005;

enum Incoming {
    Message(MessageData),
    Closed(WebSocketClose),
}

pub(super) enum Interrupted {
    TimedOut,
    Cancelled,
    Failed(String),
}

/// The other end of an exchange.
trait Peer {
    fn send(&mut self, text: &str) -> Result<(), Interrupted>;
    fn receive(&mut self) -> Result<Incoming, Interrupted>;
}

/// What the steps of a request led to.
#[derive(Default)]
struct Exchange {
    result: WebSocketResult,
    assertions: Vec<AssertionResult>,
    error: Option<String>,
    received_bytes: usize,
}

impl Exchange {
    fn push(&mut self, direction: Direction, started: Instant, data: MessageData) {
        self.result.messages.push(WebSocketMessage {
            index: self.result.messages.len() + 1,
            direction,
            elapsed_ms: millis(started.elapsed()),
            name: None,
            data,
        });
    }

    fn step_result(&mut self, expr: String, passed: bool, actual: String) {
        self.assertions.push(AssertionResult {
            expr,
            passed,
            actual,
            expected: None,
        });
    }

    /// The next message, already stored, or `None` when the server closed the connection.
    fn receive(
        &mut self,
        peer: &mut dyn Peer,
        started: Instant,
    ) -> Result<Option<&mut WebSocketMessage>, Interrupted> {
        match peer.receive()? {
            Incoming::Closed(close) => {
                self.result.close = Some(close);
                Ok(None)
            }
            Incoming::Message(data) => {
                self.received_bytes += match &data {
                    MessageData::Text(text) => text.len(),
                    MessageData::Binary(size) => *size,
                };
                if self.received_bytes > MAX_IN_MEMORY_BODY_BYTES {
                    return Err(Interrupted::Failed(format!(
                        "received messages exceed the maximum total size of {MAX_IN_MEMORY_BODY_BYTES} bytes"
                    )));
                }
                if self.result.received_count() >= MAX_MESSAGES {
                    return Err(Interrupted::Failed(format!(
                        "received more than {MAX_MESSAGES} messages"
                    )));
                }
                self.push(Direction::Received, started, data);
                Ok(self.result.messages.last_mut())
            }
        }
    }

    fn close_code(&self) -> u16 {
        self.result
            .close
            .as_ref()
            .map_or(CLOSED_ABNORMALLY, |close| close.code)
    }

    /// Run every step, stopping at the first that fails. `Err` when the run was cancelled.
    fn run(steps: &[Step], peer: &mut dyn Peer, started: Instant) -> Result<Self, RunFailure> {
        let mut exchange = Self::default();
        for step in steps {
            let (expr, waiting) = match step {
                Step::Send(_) => (None, "to send a message".to_string()),
                Step::Wait => (None, "for a message".to_string()),
                Step::Expect { name, condition } => (
                    Some(format!("expect {name} {}", condition.expr)),
                    format!("for \"{name}\""),
                ),
                Step::ExpectClose(Some(code)) => (
                    Some(format!("expect-close {code}")),
                    "for the server to close".to_string(),
                ),
                Step::ExpectClose(None) => (
                    Some("expect-close".to_string()),
                    "for the server to close".to_string(),
                ),
            };
            let outcome = exchange.step(step, peer, started);
            let received = match exchange.result.received_count() {
                1 => "1 message received".to_string(),
                count => format!("{count} messages received"),
            };
            let (actual, error) = match outcome {
                Ok(Some(actual)) => {
                    if let Some(expr) = expr {
                        exchange.step_result(expr, true, actual);
                    }
                    continue;
                }
                Ok(None) => {
                    let code = exchange.close_code();
                    let error = match step {
                        // The close itself is what the step checks.
                        Step::ExpectClose(_) if code != CLOSED_ABNORMALLY => None,
                        _ if code == CLOSED_ABNORMALLY => Some(format!(
                            "connection lost while waiting {waiting} ({received})"
                        )),
                        _ => Some(format!(
                            "server closed the connection with code {code} while waiting {waiting} ({received})"
                        )),
                    };
                    (format!("closed with code {code}"), error)
                }
                Err(Interrupted::Cancelled) => {
                    return Err(RunFailure::Config("run cancelled".to_string()));
                }
                Err(Interrupted::TimedOut) => (
                    "timed out".to_string(),
                    Some(format!("timed out waiting {waiting} ({received})")),
                ),
                Err(Interrupted::Failed(message)) => (
                    "failed".to_string(),
                    Some(format!("{message} while waiting {waiting} ({received})")),
                ),
            };
            if let Some(expr) = expr {
                exchange.step_result(expr, false, actual);
            }
            exchange.error = error;
            break;
        }
        Ok(exchange)
    }

    /// `Ok(Some(actual))` when the step succeeded, `Ok(None)` when the connection closed instead.
    fn step(
        &mut self,
        step: &Step,
        peer: &mut dyn Peer,
        started: Instant,
    ) -> Result<Option<String>, Interrupted> {
        match step {
            Step::Send(text) => {
                peer.send(text)?;
                self.push(Direction::Sent, started, MessageData::Text(text.clone()));
                Ok(Some(String::new()))
            }
            Step::Wait => Ok(self.receive(peer, started)?.map(|_| String::new())),
            Step::Expect { name, condition } => {
                while let Some(message) = self.receive(peer, started)? {
                    let MessageData::Text(text) = &message.data else {
                        continue;
                    };
                    let json = serde_json::from_str(text).ok();
                    let checked = evaluate_assertions(
                        0,
                        text,
                        json.as_ref(),
                        &BTreeMap::new(),
                        0,
                        std::slice::from_ref(condition),
                    );
                    if checked.iter().all(|result| result.passed) {
                        message.name = Some(name.clone());
                        return Ok(Some(format!("message {}", message.index)));
                    }
                }
                Ok(None)
            }
            Step::ExpectClose(expected) => {
                while self.receive(peer, started)?.is_some() {}
                let code = self.close_code();
                let matches =
                    code != CLOSED_ABNORMALLY && expected.is_none_or(|expected| expected == code);
                Ok(matches.then(|| format!("closed with code {code}")))
            }
        }
    }

    fn succeeded(&self) -> bool {
        self.error.is_none() && self.assertions.iter().all(|assertion| assertion.passed)
    }

    /// Add the assertions and captures of the request, unless a step failed.
    fn finish(
        mut self,
        status: u16,
        headers: &mut BTreeMap<String, String>,
        duration_ms: u64,
        request: &Request,
        captures: &mut BTreeMap<String, String>,
        known_values: &mut Findings,
    ) -> (Self, Vec<ContextualFinding>) {
        let mut header_findings = known_values.same_rules();
        collect_response_credentials("", headers, &mut header_findings);
        let header_contextual = header_findings.contextual().to_vec();
        known_values.merge(&header_findings);
        let mut message_contextual: BTreeMap<usize, Vec<ContextualFinding>> = BTreeMap::new();
        for message in &self.result.messages {
            let MessageData::Text(text) = &message.data else {
                continue;
            };
            match message.direction {
                Direction::Received => {
                    let mut local = known_values.same_rules();
                    collect_response_credentials(text, &BTreeMap::new(), &mut local);
                    let contextual = local.contextual().to_vec();
                    known_values.merge(&local);
                    if !contextual.is_empty() {
                        message_contextual.insert(message.index, contextual);
                    }
                }
                Direction::Sent => {
                    collect_request_credentials("", &[], Some(text), known_values);
                }
            }
        }
        let mut close_contextual = Vec::new();
        if let Some(close) = &self.result.close {
            let mut local = known_values.same_rules();
            collect_response_credentials(&close.reason, &BTreeMap::new(), &mut local);
            close_contextual = local.contextual().to_vec();
            known_values.merge(&local);
        }
        if self.succeeded() {
            let (assertions, error) = evaluate_exchange(
                status,
                headers,
                duration_ms,
                &request.directives,
                &self.result,
                &header_contextual,
                &message_contextual,
                captures,
                known_values,
            );
            self.assertions.extend(assertions);
            self.error = error;
        }
        for message in &mut self.result.messages {
            if let Some(contextual) = message_contextual.get(&message.index)
                && let MessageData::Text(text) = &mut message.data
            {
                *text = redact_contextual_text(text, contextual);
            }
        }
        if let Some(close) = &mut self.result.close {
            close.reason = redact_contextual_text(&close.reason, &close_contextual);
        }
        for (name, value) in headers.iter_mut() {
            let redacted = redact_contextual_header(name, value, &header_contextual);
            if redacted != value {
                *value = redacted.to_string();
            }
        }
        let mut all_contextual = header_contextual;
        for values in message_contextual.values() {
            all_contextual.extend(values.iter().cloned());
        }
        all_contextual.extend(close_contextual);
        all_contextual.sort();
        all_contextual.dedup();
        (self, all_contextual)
    }
}

/// Drive `work` until it is done, the deadline passes, or the run is cancelled.
pub(super) fn wait<T>(
    runtime: &Runtime,
    deadline: Instant,
    is_cancelled: &(dyn Fn() -> bool + Sync),
    work: impl Future<Output = T>,
) -> Result<T, Interrupted> {
    runtime.block_on(async {
        tokio::pin!(work);
        loop {
            if is_cancelled() {
                return Err(Interrupted::Cancelled);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Interrupted::TimedOut);
            }
            if let Ok(done) = tokio::time::timeout(left.min(CANCEL_CHECK), &mut work).await {
                return Ok(done);
            }
        }
    })
}

struct LivePeer<'a> {
    runtime: &'a Runtime,
    socket: WebSocketStream<reqwest::Upgraded>,
    deadline: Instant,
    is_cancelled: &'a (dyn Fn() -> bool + Sync),
}

impl LivePeer<'_> {
    fn close(mut self) {
        let normal = CloseFrame {
            code: 1000.into(),
            reason: "".into(),
        };
        let deadline = Instant::now() + CLOSE_WAIT;
        // A server that is slow to say goodbye is not a failure.
        let _ = wait(self.runtime, deadline, self.is_cancelled, async {
            if self.socket.close(Some(normal)).await.is_ok() {
                while let Some(Ok(_)) = self.socket.next().await {}
            }
        });
    }
}

impl Peer for LivePeer<'_> {
    fn send(&mut self, text: &str) -> Result<(), Interrupted> {
        let message = Message::text(text);
        let sent = self.socket.send(message);
        wait(self.runtime, self.deadline, self.is_cancelled, sent)?
            .map_err(|err| Interrupted::Failed(format!("could not send a message: {err}")))
    }

    fn receive(&mut self) -> Result<Incoming, Interrupted> {
        loop {
            let next = self.socket.next();
            let next = wait(self.runtime, self.deadline, self.is_cancelled, next)?;
            let lost = WebSocketClose {
                code: CLOSED_ABNORMALLY,
                reason: String::new(),
                by_server: true,
            };
            return Ok(match next {
                Some(Ok(Message::Text(text))) => {
                    Incoming::Message(MessageData::Text(text.as_str().to_string()))
                }
                Some(Ok(Message::Binary(bytes))) => {
                    Incoming::Message(MessageData::Binary(bytes.len()))
                }
                Some(Ok(Message::Close(frame))) => {
                    // Reading on sends the reply.
                    let deadline = Instant::now() + CLOSE_WAIT;
                    let rest = self.socket.next();
                    let _ = wait(self.runtime, deadline, self.is_cancelled, rest);
                    Incoming::Closed(match frame {
                        Some(frame) => WebSocketClose {
                            code: frame.code.into(),
                            reason: frame.reason.as_str().to_string(),
                            by_server: true,
                        },
                        None => WebSocketClose {
                            code: CLOSED_WITHOUT_CODE,
                            ..lost
                        },
                    })
                }
                // The library answers pings.
                Some(Ok(_)) => continue,
                None | Some(Err(SocketError::ConnectionClosed | SocketError::Io(_))) => {
                    Incoming::Closed(lost)
                }
                Some(Err(SocketError::Protocol(
                    tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
                ))) => Incoming::Closed(lost),
                Some(Err(err)) => {
                    return Err(Interrupted::Failed(format!(
                        "could not read a message: {err}"
                    )));
                }
            });
        }
    }
}

/// How a run connects.
pub(super) struct ConnectOptions<'a> {
    pub(super) timeout_secs: u64,
    pub(super) cacerts: &'a [reqwest::Certificate],
    pub(super) identity: Option<&'a ClientIdentity>,
    pub(super) cookie_jar: &'a Arc<crate::session::SessionCookieJar>,
    pub(super) is_cancelled: &'a (dyn Fn() -> bool + Sync),
}

/// `ws` and `wss` as the schemes the HTTP client knows.
fn http_url(url: &str) -> Result<url::Url, String> {
    let mut url = url::Url::parse(url).map_err(|err| format!("invalid URL: {err}"))?;
    let scheme = match url.scheme() {
        "ws" | "http" => "http",
        "wss" | "https" => "https",
        _ => return Err("a WEBSOCKET URL must use ws, wss, http, or https".to_string()),
    };
    url.set_scheme(scheme)
        .map_err(|()| "invalid URL scheme".to_string())?;
    Ok(url)
}

/// Send the handshake, again after a retryable failure if the request has `@retry`.
fn connect(
    runtime: &Runtime,
    request: &Request,
    resolved: &ResolvedRequest,
    options: &ConnectOptions<'_>,
    deadline: Instant,
) -> Result<(reqwest::Response, String), Interrupted> {
    let failed = Interrupted::Failed;
    let url = http_url(&resolved.url).map_err(failed)?;
    let _context = runtime.enter();
    let client = async_client(options.cacerts, options.identity, options.cookie_jar)
        .map_err(|err| Interrupted::Failed(err.to_string()))?;
    let retry = request.directives.retry.as_ref();
    let attempts = retry.map_or(1, |retry| retry.attempts);
    let mut attempt = 1;
    loop {
        let key = generate_key();
        let mut builder = client
            .get(url.clone())
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key);
        for (name, value) in &resolved.headers {
            builder = builder.header(name, value);
        }
        let sent = wait(runtime, deadline, options.is_cancelled, builder.send())?;
        let retryable = match &sent {
            Ok(response) => is_retryable_status(response.status().as_u16()),
            Err(err) => !err.is_builder(),
        };
        if attempt == attempts || !retryable {
            return match sent {
                Ok(response) => Ok((response, key)),
                Err(err) if attempts > 1 => Err(failed(format!(
                    "{} (after {attempt} attempts)",
                    request_error_message(&err)
                ))),
                Err(err) => Err(failed(request_error_message(&err))),
            };
        }
        attempt += 1;
        let delay = retry.map_or(0, |retry| {
            retry_delay_with_jitter(retry.delay_ms, retry.backoff, attempt, retry_jitter_seed())
        });
        let pause = async { tokio::time::sleep(Duration::from_millis(delay)).await };
        wait(runtime, deadline, options.is_cancelled, pause)?;
    }
}

/// Run a `WEBSOCKET` request. The second value says that the exchange can be recorded.
pub(super) fn run_live(
    file: &RequestFile,
    request: &Request,
    resolved: ResolvedRequest,
    options: &ConnectOptions<'_>,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
) -> Result<(RequestResult, bool, RecordedResponse), RunFailure> {
    let steps = request.steps.as_deref().unwrap_or_default();
    collect_request_credentials(&resolved.url, &resolved.headers, None, known_values);
    if let Ok(url) = url::Url::parse(&resolved.url) {
        collect_lowercased_values(url.host_str().unwrap_or_default(), known_values);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| RunFailure::Config(format!("failed to start a runtime: {err}")))?;
    let started = Instant::now();
    let timeout = request.directives.timeout.unwrap_or(options.timeout_secs);
    let Some(deadline) = started.checked_add(Duration::from_secs(timeout)) else {
        return Ok((
            failure_result(
                &file.path,
                request,
                resolved.url.clone(),
                "timeout is too large".to_string(),
            ),
            false,
            RecordedResponse {
                raw_body: Vec::new(),
                raw_headers: BTreeMap::new(),
                contextual: Vec::new(),
                raw_websocket: None,
            },
        ));
    };

    let mut result = failure_result(&file.path, request, resolved.url.clone(), String::new());
    result.error = None;
    let connected = connect(&runtime, request, &resolved, options, deadline);
    options.cookie_jar.add_known_values(known_values);
    let headers_ms = millis(started.elapsed());
    let (response, key) = match connected {
        Ok(connected) => connected,
        Err(Interrupted::Cancelled) => {
            return Err(RunFailure::Config("run cancelled".to_string()));
        }
        Err(interrupted) => {
            let message = match interrupted {
                Interrupted::Failed(message) => message,
                _ => "timed out connecting".to_string(),
            };
            collect_error_credentials(&message, known_values);
            result.duration_ms = headers_ms;
            result.error = Some(message);
            return Ok((
                result,
                false,
                RecordedResponse {
                    raw_body: Vec::new(),
                    raw_headers: BTreeMap::new(),
                    contextual: Vec::new(),
                    raw_websocket: None,
                },
            ));
        }
    };
    let status = response.status().as_u16();
    let mut headers = joined_headers(response.headers());
    let raw_headers = headers.clone();
    for value in response.headers().get_all(reqwest::header::SET_COOKIE) {
        if let Ok(value) = value.to_str() {
            add_set_cookie_value(value, known_values);
        }
    }
    result.status = Some(status);
    result.timing = Some(RequestTiming {
        dns_ms: None,
        connect_ms: None,
        headers_ms,
        download_ms: None,
    });

    if status != 101 {
        let body = read_body(&runtime, response, deadline, options.is_cancelled);
        let duration_ms = millis(started.elapsed());
        result.duration_ms = duration_ms;
        let (bytes, read_error) = match body {
            Ok(bytes) => (bytes, None),
            Err(Interrupted::Cancelled) => {
                return Err(RunFailure::Config("run cancelled".to_string()));
            }
            Err(Interrupted::TimedOut) => (Vec::new(), Some("timed out".to_string())),
            Err(Interrupted::Failed(message)) => (Vec::new(), Some(message)),
        };
        let mut body = decode_body(&bytes, &headers, &*known_values);
        let contextual = if read_error.is_some() || !steps.is_empty() {
            let mut local = known_values.same_rules();
            collect_response_credentials(&body, &headers, &mut local);
            let contextual = local.contextual().to_vec();
            known_values.merge(&local);
            body = redact_contextual_text(&body, &contextual);
            result.error = Some(
                read_error.unwrap_or_else(|| format!("WebSocket upgrade refused: status {status}")),
            );
            contextual
        } else {
            let (assertions, error, contextual) = evaluate_response_with_findings(
                status,
                &body,
                &headers,
                duration_ms,
                &request.directives,
                captures,
                known_values,
            );
            result.assertions = assertions;
            result.error = error;
            body = redact_contextual_text(&body, &contextual);
            contextual
        };
        for (name, value) in headers.iter_mut() {
            let redacted = redact_contextual_header(name, value, &contextual);
            if redacted != value {
                *value = redacted.to_string();
            }
        }
        result.response = Some(ResponseResult {
            status,
            headers,
            body,
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        });
        return Ok((
            result,
            false,
            RecordedResponse {
                raw_body: Vec::new(),
                raw_headers,
                contextual,
                raw_websocket: None,
            },
        ));
    }

    let accepted = headers
        .get("sec-websocket-accept")
        .is_some_and(|accept| *accept == derive_accept_key(key.as_bytes()));
    let upgraded = wait(&runtime, deadline, options.is_cancelled, response.upgrade());
    let exchange = match upgraded {
        _ if !accepted => Exchange {
            error: Some("WebSocket upgrade failed: wrong Sec-WebSocket-Accept".to_string()),
            ..Exchange::default()
        },
        Ok(Ok(upgraded)) => {
            let config = WebSocketConfig::default()
                .max_message_size(Some(MAX_IN_MEMORY_BODY_BYTES))
                .max_frame_size(Some(MAX_IN_MEMORY_BODY_BYTES));
            let socket = runtime.block_on(WebSocketStream::from_raw_socket(
                upgraded,
                Role::Client,
                Some(config),
            ));
            let mut peer = LivePeer {
                runtime: &runtime,
                socket,
                deadline,
                is_cancelled: options.is_cancelled,
            };
            let mut exchange = Exchange::run(steps, &mut peer, started)?;
            if exchange.result.close.is_none() {
                peer.close();
                exchange.result.close = Some(WebSocketClose {
                    code: 1000,
                    reason: String::new(),
                    by_server: false,
                });
            }
            exchange
        }
        Ok(Err(err)) => Exchange {
            error: Some(format!("WebSocket upgrade failed: {err}")),
            ..Exchange::default()
        },
        Err(Interrupted::Cancelled) => {
            return Err(RunFailure::Config("run cancelled".to_string()));
        }
        Err(_) => Exchange {
            error: Some("timed out connecting".to_string()),
            ..Exchange::default()
        },
    };
    let duration_ms = millis(started.elapsed());
    let complete = exchange.succeeded();
    let raw_exchange = RecordedExchange::new(&exchange.result);
    let (exchange, contextual) = exchange.finish(
        status,
        &mut headers,
        duration_ms,
        request,
        captures,
        known_values,
    );
    result.duration_ms = duration_ms;
    result.assertions = exchange.assertions;
    result.error = exchange.error;
    result.response = Some(ResponseResult {
        status,
        headers,
        body: String::new(),
        download: None,
        stream: None,
        websocket: Some(exchange.result),
        body_cut: false,
    });
    Ok((
        result,
        complete,
        RecordedResponse {
            raw_body: Vec::new(),
            raw_headers,
            contextual,
            raw_websocket: Some(raw_exchange),
        },
    ))
}

fn read_body(
    runtime: &Runtime,
    mut response: reqwest::Response,
    deadline: Instant,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<Vec<u8>, Interrupted> {
    let mut bytes = Vec::new();
    loop {
        match wait(runtime, deadline, is_cancelled, response.chunk())? {
            Ok(Some(chunk)) if bytes.len() + chunk.len() > MAX_IN_MEMORY_BODY_BYTES => {
                return Err(Interrupted::Failed(body_too_large_message()));
            }
            Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
            Ok(None) => return Ok(bytes),
            Err(err) => {
                return Err(Interrupted::Failed(format!(
                    "failed to read response body: {err}"
                )));
            }
        }
    }
}

/// What a fixture keeps of an exchange: only what the server did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RecordedExchange {
    pub(super) received: Vec<RecordedMessage>,
    /// Set when the server closed the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) close: Option<RecordedClose>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RecordedMessage {
    Text(String),
    BinaryBytes(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RecordedClose {
    pub(super) code: u16,
    pub(super) reason: String,
}

impl RecordedExchange {
    pub(super) fn new(result: &WebSocketResult) -> Self {
        Self {
            received: result
                .messages
                .iter()
                .filter(|message| message.direction == Direction::Received)
                .map(|message| match &message.data {
                    MessageData::Text(text) => RecordedMessage::Text(text.clone()),
                    MessageData::Binary(size) => RecordedMessage::BinaryBytes(*size),
                })
                .collect(),
            close: result
                .close
                .as_ref()
                .filter(|close| close.by_server)
                .map(|close| RecordedClose {
                    code: close.code,
                    reason: close.reason.clone(),
                }),
        }
    }

    /// Apply `apply` to every stored message text and the close reason.
    pub(super) fn map_text(&mut self, mut apply: impl FnMut(&str) -> String) {
        for message in &mut self.received {
            if let RecordedMessage::Text(text) = message {
                *text = apply(text);
            }
        }
        if let Some(close) = &mut self.close {
            close.reason = apply(&close.reason);
        }
    }

    /// Replace the text of every message and the close reason. `is_clean` says whether a text has
    /// no known value left; if one is split over several messages, all of them are hidden.
    pub(super) fn rewrite(
        &mut self,
        mut replace: impl FnMut(&str) -> String,
        is_clean: impl Fn(&str) -> bool,
    ) {
        let mut joined = String::new();
        for message in &mut self.received {
            if let RecordedMessage::Text(text) = message {
                *text = replace(text);
                joined.push_str(text);
            }
        }
        if !is_clean(&joined) {
            for message in &mut self.received {
                if let RecordedMessage::Text(text) = message {
                    *text = "***".to_string();
                }
            }
        }
        if let Some(close) = &mut self.close {
            close.reason = replace(&close.reason);
        }
    }
}

struct ReplayPeer<'a> {
    messages: std::slice::Iter<'a, RecordedMessage>,
    close: Option<&'a RecordedClose>,
}

impl Peer for ReplayPeer<'_> {
    fn send(&mut self, _text: &str) -> Result<(), Interrupted> {
        Ok(())
    }

    fn receive(&mut self) -> Result<Incoming, Interrupted> {
        match (self.messages.next(), self.close) {
            (Some(RecordedMessage::Text(text)), _) => {
                Ok(Incoming::Message(MessageData::Text(text.clone())))
            }
            (Some(RecordedMessage::BinaryBytes(size)), _) => {
                Ok(Incoming::Message(MessageData::Binary(*size)))
            }
            (None, Some(close)) => Ok(Incoming::Closed(WebSocketClose {
                code: close.code,
                reason: close.reason.clone(),
                by_server: true,
            })),
            (None, None) => Err(Interrupted::Failed(
                "the fixture has no more messages".to_string(),
            )),
        }
    }
}

/// Run the steps of `request` against a recorded exchange.
pub(super) fn replay(
    recorded: &RecordedExchange,
    status: u16,
    headers: &mut BTreeMap<String, String>,
    request: &Request,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
) -> (WebSocketResult, Vec<AssertionResult>, Option<String>) {
    let mut peer = ReplayPeer {
        messages: recorded.received.iter(),
        close: recorded.close.as_ref(),
    };
    let steps = request.steps.as_deref().unwrap_or_default();
    let mut exchange = match Exchange::run(steps, &mut peer, Instant::now()) {
        Ok(exchange) => exchange,
        Err(_) => unreachable!("a replay is never cancelled"),
    };
    for message in &mut exchange.result.messages {
        message.elapsed_ms = 0;
    }
    let (done, _) = exchange.finish(status, headers, 0, request, captures, known_values);
    (done.result, done.assertions, done.error)
}

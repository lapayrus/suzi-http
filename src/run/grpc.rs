//! Unary gRPC calls over HTTP/2.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use http_body_util::BodyExt as _;
use prost_reflect::MethodDescriptor;
use tokio::runtime::Runtime;

use super::body::ResolvedRequest;
use super::client::{ClientIdentity, grpc_client};
use super::results::{MAX_IN_MEMORY_BODY_BYTES, RunFailure};
use super::retry::{is_retryable_status, retry_delay_with_jitter, retry_jitter_seed};
use super::transport::{
    TargetSendError, body_too_large_message, joined_headers, request_error_message,
};
use super::websocket::{Interrupted, wait};
use crate::grpc;
use crate::parser::Request;

/// Flag and length in front of each message.
const PREFIX_BYTES: usize = 5;
/// `grpc-timeout` has at most eight digits.
const MAX_TIMEOUT_SECS: u64 = 99_999_999;

/// Connection settings for the calls of one request.
pub(super) struct Channel<'a> {
    runtime: Runtime,
    client: reqwest::Client,
    timeout_secs: u64,
    is_cancelled: &'a (dyn Fn() -> bool + Sync),
}

/// An answer with a gRPC status.
pub(super) struct Reply {
    pub(super) status: u16,
    /// Response headers and trailers.
    pub(super) headers: BTreeMap<String, String>,
    /// The message as JSON; empty unless the status is OK.
    pub(super) body: Vec<u8>,
}

struct Failure {
    message: String,
    retryable: bool,
}

fn fatal(message: impl Into<String>) -> Failure {
    Failure {
        message: message.into(),
        retryable: false,
    }
}

impl<'a> Channel<'a> {
    pub(super) fn new(
        timeout_secs: u64,
        cacerts: &[reqwest::Certificate],
        identity: Option<&ClientIdentity>,
        is_cancelled: &'a (dyn Fn() -> bool + Sync),
    ) -> Result<Self, RunFailure> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| RunFailure::Config(format!("failed to start a runtime: {err}")))?;
        let client = {
            let _context = runtime.enter();
            grpc_client(cacerts, identity)?
        };
        Ok(Self {
            runtime,
            client,
            timeout_secs,
            is_cancelled,
        })
    }

    /// Call the method, again after a retryable failure if the request has `@retry`.
    pub(super) fn send(
        &self,
        request: &Request,
        resolved: &ResolvedRequest,
    ) -> Result<Reply, TargetSendError> {
        let method = resolved
            .grpc
            .as_ref()
            .ok_or_else(|| TargetSendError::Build("the gRPC method is unknown".to_string()))?;
        let retry = request.directives.retry.as_ref();
        let attempts = retry.map_or(1, |retry| retry.attempts);
        let timeout_secs = request.directives.timeout.unwrap_or(self.timeout_secs);
        let mut attempt = 1;
        loop {
            let Some(deadline) = Instant::now().checked_add(Duration::from_secs(timeout_secs))
            else {
                return Err(TargetSendError::Final {
                    status: None,
                    message: "timeout is too large".to_string(),
                });
            };
            let call = self.call(method, resolved, timeout_secs);
            let outcome = match wait(&self.runtime, deadline, self.is_cancelled, call) {
                Ok(outcome) => outcome,
                Err(Interrupted::Cancelled) => return Err(TargetSendError::Cancelled),
                Err(_) => Err(Failure {
                    message: "request failed: timed out".to_string(),
                    retryable: true,
                }),
            };
            let retryable = match &outcome {
                Ok(reply) => reply.status == grpc::UNAVAILABLE,
                Err(failure) => failure.retryable,
            };
            if attempt == attempts || !retryable {
                return outcome.map_err(|failure| TargetSendError::Final {
                    // The HTTP status would read as a gRPC code.
                    status: None,
                    message: if attempt > 1 {
                        format!("{} (after {attempt} attempts)", failure.message)
                    } else {
                        failure.message
                    },
                });
            }
            attempt += 1;
            let delay = Duration::from_millis(retry.map_or(0, |retry| {
                retry_delay_with_jitter(retry.delay_ms, retry.backoff, attempt, retry_jitter_seed())
            }));
            let pause = async { tokio::time::sleep(delay).await };
            // Only a cancelled run ends this wait early.
            let Some(end) = Instant::now()
                .checked_add(delay)
                .and_then(|end| end.checked_add(Duration::from_secs(1)))
            else {
                return Err(TargetSendError::Final {
                    status: None,
                    message: "timeout is too large".to_string(),
                });
            };
            if let Err(Interrupted::Cancelled) = wait(&self.runtime, end, self.is_cancelled, pause)
            {
                return Err(TargetSendError::Cancelled);
            }
        }
    }

    async fn call(
        &self,
        method: &MethodDescriptor,
        resolved: &ResolvedRequest,
        timeout_secs: u64,
    ) -> Result<Reply, Failure> {
        let message = resolved.body.as_deref().unwrap_or_default();
        let length =
            u32::try_from(message.len()).map_err(|_| fatal("the request message is too large"))?;
        let mut framed = Vec::with_capacity(PREFIX_BYTES + message.len());
        framed.push(0);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(message);

        let mut builder = self
            .client
            .post(&resolved.url)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header(
                "grpc-timeout",
                format!("{}S", timeout_secs.min(MAX_TIMEOUT_SECS)),
            );
        for (name, value) in &resolved.headers {
            builder = builder.header(name, value);
        }
        let response = builder.body(framed).send().await.map_err(|err| Failure {
            message: request_error_message(&err),
            retryable: !err.is_builder(),
        })?;

        let http_status = response.status().as_u16();
        let mut headers = joined_headers(response.headers());
        let content_type = headers.get("content-type").map_or("", String::as_str);
        if http_status != 200 || !content_type.starts_with("application/grpc") {
            let content_type = match content_type {
                "" => "no content type".to_string(),
                known => format!("content type `{known}`"),
            };
            return Err(Failure {
                message: format!(
                    "the server did not answer with gRPC: HTTP status {http_status}, {content_type}"
                ),
                retryable: is_retryable_status(http_status),
            });
        }

        let mut body = http::Response::<reqwest::Body>::from(response).into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|err| Failure {
                message: format!(
                    "failed to read response body: {}",
                    request_error_message(&err)
                ),
                retryable: true,
            })?;
            match frame.into_data() {
                Ok(data) => {
                    if bytes.len() + data.len() > MAX_IN_MEMORY_BODY_BYTES + PREFIX_BYTES {
                        return Err(fatal(body_too_large_message()));
                    }
                    bytes.extend_from_slice(&data);
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        headers.extend(joined_headers(&trailers));
                    }
                }
            }
        }

        let status = headers
            .get("grpc-status")
            .ok_or_else(|| fatal("the response ended without a grpc-status"))?
            .parse()
            .map_err(|_| fatal("the response has an invalid grpc-status"))?;
        if let Some(message) = headers.get_mut("grpc-message")
            && let Some(decoded) = crate::redact::percent_decode(message)
        {
            *message = decoded;
        }
        let body = if status == grpc::OK {
            grpc::decode(method.output(), single_message(&bytes)?).map_err(fatal)?
        } else {
            Vec::new()
        };
        Ok(Reply {
            status,
            headers,
            body,
        })
    }
}

/// The content of the one message that a unary call returns.
fn single_message(bytes: &[u8]) -> Result<&[u8], Failure> {
    let Some((prefix, rest)) = bytes.split_first_chunk::<PREFIX_BYTES>() else {
        return Err(fatal("the response has no message"));
    };
    let [compressed, length @ ..] = *prefix;
    if compressed != 0 {
        return Err(fatal(
            "the response message is compressed, which suzi did not ask for",
        ));
    }
    let length = u32::from_be_bytes(length) as usize;
    match rest.len() {
        got if got == length => Ok(rest),
        got if got > length => Err(fatal("the response has more than one message")),
        _ => Err(fatal("the response message is incomplete")),
    }
}

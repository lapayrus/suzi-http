//! Sending requests, reading bodies, and the live request loop.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;

use super::assertions::{evaluate_assertions, evaluate_response_with_findings};
use super::body::{ResolvedRequest, set_authorization_header};
use super::charset::decode_body_owned;
use super::client::DEFAULT_REDIRECTS;
use super::discovery::normalize_display_path;
use super::download::{DownloadOutcome, DownloadSpec, read_download_body};
use super::execute::failure_result;
use super::grpc::Channel;
use super::oauth::{CachedOAuthToken, OAuthSession, refresh_cached_oauth_token};
use super::redirect::{
    apply_redirect, blocked_redirect_message, followed_redirect_status, redirect_carries_cookies,
    redirect_target, same_origin,
};
use super::results::{
    DownloadResult, MAX_IN_MEMORY_BODY_BYTES, RecordedResponse, RequestResult, RequestTiming,
    ResponseResult, RunFailure, StreamResult, StreamSink,
};
use super::retry::{
    is_retryable_status, parse_retry_after_ms, poll_wait, retry_delay_with_jitter,
    retry_jitter_seed,
};
use super::stream::{
    StreamMode, StreamRead, read_stream_body, sanitize_stream_body, stream_format,
    unsupported_stream_content_type,
};
use super::timing::{HttpClient, millis};
use crate::parser::{Assertion, Request};
use crate::redact::{
    Findings, Redactor, collect_error_credentials, collect_lowercased_values,
    collect_request_credentials, collect_response_credentials, insert_cookie_value,
    redact_contextual_header, redact_contextual_text,
};

struct TargetResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    set_cookies: Vec<String>,
    bytes: Vec<u8>,
    body_len: usize,
    download: Option<DownloadOutcome>,
    stream: Option<StreamResult>,
    read_error: Option<String>,
}

pub(super) enum BodyReadError {
    Io(std::io::Error),
    TooLarge,
}

pub(super) fn body_too_large_message() -> String {
    format!("response body exceeds maximum in-memory size of {MAX_IN_MEMORY_BODY_BYTES} bytes")
}

fn read_capped_body(
    response: &mut reqwest::blocking::Response,
    limit: usize,
) -> Result<Vec<u8>, BodyReadError> {
    let expected = response.content_length().unwrap_or(0);
    let mut bytes = Vec::with_capacity(usize::try_from(expected).unwrap_or(limit).min(limit));
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = match response.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(n) => n,
            Err(err) => return Err(BodyReadError::Io(err)),
        };
        if bytes.len().saturating_add(n) > limit {
            return Err(BodyReadError::TooLarge);
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
}

pub(super) enum TargetSendError {
    Build(String),
    Final {
        status: Option<u16>,
        message: String,
    },
    BlockedRedirect {
        status: Option<u16>,
        origin: String,
    },
    Refused {
        status: Option<u16>,
        message: String,
    },
    Cancelled,
}

/// Headers by lowercase name, repeated ones joined.
pub(super) fn joined_headers(received: &reqwest::header::HeaderMap) -> BTreeMap<String, String> {
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in received {
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        headers
            .entry(name.as_str().to_ascii_lowercase())
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(&value);
            })
            .or_insert(value);
    }
    headers
}

pub(super) fn request_error_message(err: &reqwest::Error) -> String {
    let mut message = format!("request failed: {err}");
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        let detail = cause.to_string();
        if !message.contains(&detail) {
            message.push_str(": ");
            message.push_str(&detail);
        }
        source = std::error::Error::source(cause);
    }
    message
}

#[allow(clippy::too_many_arguments)]
fn send_target_request(
    request: &Request,
    resolved: &ResolvedRequest,
    client: &HttpClient,
    request_timeout: Duration,
    download: Option<DownloadSpec<'_>>,
    record: bool,
    skip_unauthorized_body: bool,
    redirect_limit: usize,
    cookie_jar: &crate::session::SessionCookieJar,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    mut stream: Option<&mut StreamRead<'_>>,
    timing: &mut Option<RequestTiming>,
) -> Result<TargetResponse, TargetSendError> {
    let make_request = |method: &str,
                        url: &str,
                        headers: &[(String, String)],
                        body: Option<&[u8]>,
                        timeout: Duration|
     -> Result<reqwest::blocking::RequestBuilder, String> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| format!("invalid method `{method}`: {e}"))?;
        let mut builder = client.request(method, url);
        for (name, value) in headers {
            let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| format!("invalid header name `{name}`: {e}"))?;
            let header_value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|e| format!("invalid header value for `{name}`: {e}"))?;
            builder = builder.header(header_name, header_value);
        }
        if let Some(body) = body {
            builder = builder.body(body.to_vec());
        }
        builder = builder.timeout(timeout);
        Ok(builder)
    };

    let retry = request.directives.retry.as_ref();
    let attempts = retry.map_or(1, |r| r.attempts);
    let mut last_error: Option<(Option<u16>, String)> = None;
    let mut retry_after_ms: Option<u64> = None;

    'attempts: for attempt in 1..=attempts {
        if attempt > 1 {
            let delay_ms = match retry_after_ms.take() {
                Some(delay_ms) => delay_ms,
                None => retry.map_or(0, |r| {
                    retry_delay_with_jitter(r.delay_ms, r.backoff, attempt, retry_jitter_seed())
                }),
            };
            if delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        }
        let mut method = request.method.clone();
        let mut url = resolved.url.clone();
        let mut headers = resolved.headers.clone();
        let mut body = resolved.body.clone();
        let mut hops = 0usize;
        *timing = None;
        let started = client.start();
        let Some(deadline) = Instant::now().checked_add(request_timeout) else {
            return Err(TargetSendError::Final {
                status: None,
                message: "timeout is too large".to_string(),
            });
        };
        let (mut response, received_at) = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_error = Some((None, "request failed: operation timed out".to_string()));
                continue 'attempts;
            }
            let builder = make_request(&method, &url, &headers, body.as_deref(), remaining)
                .map_err(TargetSendError::Build)?;
            let response = match builder.send() {
                Ok(response) => response,
                Err(err) => {
                    last_error = Some((None, request_error_message(&err)));
                    continue 'attempts;
                }
            };
            let received = Instant::now();
            *timing = Some(client.timing(started, received, &response));
            let status = response.status().as_u16();
            if redirect_limit > 0
                && followed_redirect_status(status)
                && let Some(next) = redirect_target(&response)
            {
                if hops >= redirect_limit {
                    last_error = Some((None, "too many redirects".to_string()));
                    continue 'attempts;
                }
                if !matches!(next.scheme(), "http" | "https") {
                    last_error = Some((
                        None,
                        format!(
                            "redirected to an unsupported URL scheme `{}`",
                            next.scheme()
                        ),
                    ));
                    continue 'attempts;
                }
                let current = response.url().clone();
                let mut next_method = method.clone();
                let mut next_headers = headers.clone();
                let mut next_body = body.clone();
                apply_redirect(
                    status,
                    &current,
                    &next,
                    &mut next_method,
                    &mut next_headers,
                    &mut next_body,
                );
                if let Err(message) = crate::policy::check(
                    next.as_str(),
                    &next_method,
                    &resolved.secrets,
                    secret_hosts,
                ) {
                    return Err(TargetSendError::Refused {
                        status: Some(status),
                        message,
                    });
                }
                let policy_governed = !resolved.secrets.is_empty()
                    && resolved
                        .secrets
                        .iter()
                        .all(|name| crate::policy::is_bound(name, secret_hosts))
                    && !resolved.other_sensitive;
                if !same_origin(&current, &next)
                    && ((!policy_governed && resolved.sensitive)
                        || redirect_carries_cookies(cookie_jar, &current, &next))
                {
                    return Err(TargetSendError::BlockedRedirect {
                        status: Some(status),
                        origin: crate::policy::origin_label(&next),
                    });
                }
                method = next_method;
                headers = next_headers;
                body = next_body;
                url = next.to_string();
                hops += 1;
                continue;
            }
            break (response, received);
        };
        let phases = timing.as_mut().expect("send sets timing");
        let status = response.status().as_u16();
        if attempt < attempts && is_retryable_status(status) {
            retry_after_ms = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| parse_retry_after_ms(value, SystemTime::now()));
            continue 'attempts;
        }
        if status == 401 && skip_unauthorized_body {
            return Ok(TargetResponse {
                status,
                headers: BTreeMap::new(),
                set_cookies: Vec::new(),
                bytes: Vec::new(),
                body_len: 0,
                download: None,
                stream: None,
                read_error: None,
            });
        }

        let mut set_cookies = Vec::new();
        for value in response.headers().get_all(reqwest::header::SET_COOKIE) {
            if let Ok(text) = value.to_str() {
                set_cookies.push(text.to_string());
            }
        }

        let headers = joined_headers(response.headers());

        if let Some(stream_ctx) = stream.as_deref_mut() {
            stream_ctx
                .cookie_jar
                .add_known_values(stream_ctx.known_values);
            for value in &set_cookies {
                add_set_cookie_value(value, stream_ctx.known_values);
            }
        }
        let streamed = if download.is_none() {
            if let Some(stream_ctx) = stream.as_deref_mut() {
                match stream_ctx.mode {
                    StreamMode::Off => None,
                    StreamMode::Auto => {
                        if let Some((format, content_type)) = stream_format(&headers) {
                            Some(read_stream_body(
                                &mut response,
                                format,
                                content_type,
                                &request.name,
                                &headers,
                                stream_ctx,
                            )?)
                        } else {
                            None
                        }
                    }
                    StreamMode::Required => {
                        let Some((format, content_type)) = stream_format(&headers) else {
                            return Err(TargetSendError::Final {
                                status: Some(status),
                                message: unsupported_stream_content_type(&headers),
                            });
                        };
                        Some(read_stream_body(
                            &mut response,
                            format,
                            content_type,
                            &request.name,
                            &headers,
                            stream_ctx,
                        )?)
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some((bytes, stream_result, read_error)) = streamed {
            if read_error.is_none() {
                phases.download_ms = Some(millis(received_at.elapsed()));
            }
            let body_len = bytes.len();
            return Ok(TargetResponse {
                status,
                headers,
                set_cookies,
                bytes,
                body_len,
                download: None,
                stream: Some(stream_result),
                read_error,
            });
        }

        let (bytes, body_len, download_outcome) = if let Some(download) = download {
            match read_download_body(&mut response, download, record) {
                Ok((bytes, body_len, outcome)) => (bytes, body_len, Some(outcome)),
                Err(BodyReadError::Io(err)) => {
                    last_error =
                        Some((Some(status), format!("failed to read response body: {err}")));
                    continue;
                }
                Err(BodyReadError::TooLarge) => {
                    return Err(TargetSendError::Final {
                        status: Some(status),
                        message: body_too_large_message(),
                    });
                }
            }
        } else {
            match read_capped_body(&mut response, MAX_IN_MEMORY_BODY_BYTES) {
                Ok(bytes) => {
                    let body_len = bytes.len();
                    (bytes, body_len, None)
                }
                Err(BodyReadError::Io(err)) => {
                    last_error =
                        Some((Some(status), format!("failed to read response body: {err}")));
                    continue;
                }
                Err(BodyReadError::TooLarge) => {
                    return Err(TargetSendError::Final {
                        status: Some(status),
                        message: body_too_large_message(),
                    });
                }
            }
        };
        phases.download_ms = Some(millis(received_at.elapsed()));
        return Ok(TargetResponse {
            status,
            headers,
            set_cookies,
            bytes,
            body_len,
            download: download_outcome,
            stream: None,
            read_error: None,
        });
    }

    let Some((status, error)) = last_error else {
        unreachable!("retry loop exits only after recording an error");
    };
    let message = if attempts > 1 {
        format!("{error} (after {attempts} attempts)")
    } else {
        error
    };
    Err(TargetSendError::Final { status, message })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_live_resolved(
    file: &crate::parser::RequestFile,
    request: &Request,
    mut resolved: ResolvedRequest,
    client: &HttpClient,
    oauth_client: Option<&reqwest::blocking::Client>,
    oauth: Option<OAuthSession>,
    cookie_jar: &crate::session::SessionCookieJar,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
    sensitive_literals: &BTreeSet<String>,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    timeout_secs: u64,
    root: &Path,
    record: bool,
    confine_download: bool,
    grpc: Option<&Channel<'_>>,
    stream_mode: StreamMode,
    stream_sink: Option<&StreamSink>,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(RequestResult, Option<RecordedResponse>), RunFailure> {
    let base = |url: String| RequestResult {
        file: file.path.clone(),
        name: request.name.clone(),
        row: None,
        method: request.method.clone(),
        url,
        status: None,
        duration_ms: 0,
        timing: None,
        assertions: Vec::new(),
        error: None,
        response: None,
        unasserted: false,
        dry_run_request: None,
    };

    collect_request_credentials(&resolved.url, &resolved.headers, None, known_values);
    if let Ok(url) = url::Url::parse(&resolved.url) {
        collect_lowercased_values(url.host_str().unwrap_or_default(), known_values);
    }
    let request_timeout = Duration::from_secs(request.directives.timeout.unwrap_or(timeout_secs));
    let mut elapsed = Duration::ZERO;
    let mut retried_after_401 = false;
    let unauthorized = if grpc.is_some() {
        crate::grpc::UNAUTHENTICATED
    } else {
        401
    };
    let poll = request.directives.poll.as_ref();
    let mut polls_left = poll.map_or(0, |poll| poll.attempts - 1);
    let poll_interval = Duration::from_millis(poll.map_or(0, |poll| poll.interval_ms));

    loop {
        let pass_start = Instant::now();
        let mut timing = None;
        let can_refresh_401 = !retried_after_401
            && oauth.as_ref().is_some_and(|session| {
                token_cache
                    .get(&session.cache_key)
                    .is_some_and(CachedOAuthToken::can_refresh)
            });
        let download_spec = request
            .directives
            .download
            .as_deref()
            .map(|raw_path| DownloadSpec {
                root,
                raw_path,
                confine: confine_download,
            });
        let sent = if let Some(channel) = grpc {
            channel
                .send(request, &resolved)
                .map(|reply| TargetResponse {
                    status: reply.status,
                    headers: reply.headers,
                    set_cookies: Vec::new(),
                    body_len: reply.body.len(),
                    bytes: reply.body,
                    download: None,
                    stream: None,
                    read_error: None,
                })
        } else {
            let mut stream_ctx = (stream_mode != StreamMode::Off).then_some(StreamRead {
                mode: stream_mode,
                sink: stream_sink,
                known_values: &mut *known_values,
                cookie_jar,
                is_cancelled,
                pending: None,
                next_index: 1,
                cached_redactor: None,
            });
            send_target_request(
                request,
                &resolved,
                client,
                request_timeout,
                download_spec,
                record,
                can_refresh_401,
                usize::from(request.directives.redirects.unwrap_or(DEFAULT_REDIRECTS)),
                cookie_jar,
                secret_hosts,
                stream_ctx.as_mut(),
                &mut timing,
            )
        };
        elapsed += pass_start.elapsed();
        cookie_jar.add_known_values(known_values);

        let mut response = match sent {
            Ok(response) => response,
            Err(TargetSendError::Build(err)) => {
                return Ok((failure_result(&file.path, request, resolved.url, err), None));
            }
            Err(TargetSendError::Final { .. }) if polls_left > 0 => {
                polls_left -= 1;
                poll_wait(poll_interval, is_cancelled)?;
                elapsed = Duration::ZERO;
                continue;
            }
            Err(TargetSendError::Final { status, message }) => {
                let message = super::redirect::redact_origin_with_literals(
                    &message,
                    known_values,
                    sensitive_literals,
                );
                let mut result = base(resolved.url);
                result.status = status;
                result.duration_ms = elapsed.as_millis() as u64;
                result.timing = timing;
                collect_error_credentials(&message, known_values);
                result.error = Some(message);
                return Ok((result, None));
            }
            Err(TargetSendError::BlockedRedirect { status, origin }) => {
                let origin = super::redirect::redact_blocked_origin(
                    &origin,
                    known_values,
                    sensitive_literals,
                );
                let message = blocked_redirect_message(&origin);
                let mut result = base(resolved.url);
                result.status = status;
                result.duration_ms = elapsed.as_millis() as u64;
                result.timing = timing;
                collect_error_credentials(&message, known_values);
                result.error = Some(message);
                return Ok((result, None));
            }
            Err(TargetSendError::Refused { status, message }) => {
                let message = super::redirect::redact_refused_error_message(
                    &message,
                    known_values,
                    sensitive_literals,
                );
                collect_error_credentials(&message, known_values);
                let mut result = base(resolved.url);
                result.status = status;
                result.duration_ms = elapsed.as_millis() as u64;
                result.timing = timing;
                result.error = Some(message);
                return Ok((result, None));
            }
            Err(TargetSendError::Cancelled) => {
                return Err(RunFailure::Config("run cancelled".to_string()));
            }
        };

        if response.status == unauthorized
            && !retried_after_401
            && let Some(session) = oauth.as_ref()
            && let Some(oauth_client) = oauth_client
        {
            let can_refresh = token_cache
                .get(&session.cache_key)
                .is_some_and(CachedOAuthToken::can_refresh);
            if can_refresh {
                retried_after_401 = true;
                match refresh_cached_oauth_token(
                    &session.cache_key,
                    oauth_client,
                    cookie_jar,
                    request_timeout,
                    token_cache,
                    known_values,
                    secret_hosts,
                    &session.secret_names,
                    session.other_sensitive,
                ) {
                    Ok(token) => {
                        set_authorization_header(&mut resolved, &token);
                        continue;
                    }
                    Err(err) => {
                        return Ok((failure_result(&file.path, request, resolved.url, err), None));
                    }
                }
            }
        }

        for value in &response.set_cookies {
            add_set_cookie_value(value, known_values);
        }
        let duration_ms = elapsed.as_millis() as u64;
        if let Some(read_error) = response.read_error {
            let body = String::from_utf8_lossy(&response.bytes).into_owned();
            let mut local = known_values.same_rules();
            if let Some(stream) = &response.stream {
                collect_response_credentials("", &response.headers, &mut local);
                super::stream::collect_stream_credentials(&body, &stream.content_type, &mut local);
            } else {
                collect_response_credentials(&body, &response.headers, &mut local);
            }
            let contextual = local.contextual().to_vec();
            known_values.merge(&local);
            let body = redact_contextual_text(&body, &contextual);
            let body = if let Some(stream) = &response.stream {
                let body =
                    sanitize_stream_body(&body, &stream.content_type, known_values.rules()).0;
                super::stream::sanitize_stream_split_body(
                    &body,
                    &stream.content_type,
                    &stream.events,
                )
            } else {
                body
            };
            let body = Redactor::new(known_values.iter().cloned()).redact_cut_tail(&body);
            let mut headers = response.headers;
            for (name, value) in headers.iter_mut() {
                let redacted = redact_contextual_header(name, value, &contextual);
                if redacted != value {
                    *value = redacted.to_string();
                }
            }
            let mut result = base(resolved.url);
            result.status = Some(response.status);
            result.duration_ms = duration_ms;
            result.timing = timing;
            result.error = Some(read_error);
            result.response = Some(ResponseResult {
                status: response.status,
                headers,
                body,
                download: None,
                stream: response.stream,
                websocket: None,
                body_cut: false,
            });
            return Ok((result, None));
        }
        let record_body = record.then(|| response.bytes.clone());
        let record_headers = record.then(|| response.headers.clone());
        let mut body = decode_body_owned(response.bytes, &response.headers, &*known_values);
        if polls_left > 0 {
            let assertions = &request.directives.assertions;
            let json: Option<Value> = (assertions.iter().any(Assertion::reads_json))
                .then(|| serde_json::from_str(&body).ok())
                .flatten();
            let ready = evaluate_assertions(
                response.status,
                &body,
                json.as_ref(),
                &response.headers,
                duration_ms,
                assertions,
            )
            .iter()
            .all(|assertion| assertion.passed);
            if !ready {
                polls_left -= 1;
                poll_wait(poll_interval, is_cancelled)?;
                elapsed = Duration::ZERO;
                continue;
            }
        }

        let (assertions, capture_error, contextual) = evaluate_response_with_findings(
            response.status,
            &body,
            &response.headers,
            duration_ms,
            &request.directives,
            captures,
            known_values,
        );
        let mut recorded_contextual = contextual.clone();
        let mut headers = response.headers;
        if !contextual.is_empty() {
            body = redact_contextual_text(&body, &contextual);
            for (name, value) in headers.iter_mut() {
                let redacted = redact_contextual_header(name, value, &contextual);
                if redacted != value {
                    *value = redacted.to_string();
                }
            }
        }

        let mut download = None;
        let mut download_error = None;
        if let Some(raw_path) = request.directives.download.as_deref() {
            download = Some(DownloadResult {
                path: normalize_display_path(Path::new(raw_path)),
                bytes: response.body_len,
            });
            match response.download.take() {
                Some(DownloadOutcome::Staged(staged)) => {
                    if let Err(err) = staged.finish() {
                        download_error = Some(err);
                    }
                }
                Some(DownloadOutcome::Failed(err)) => download_error = Some(err),
                None => {}
            }
        }
        let error = match (capture_error, download_error) {
            (Some(capture), Some(download)) => Some(format!("{capture}; {download}")),
            (capture, download) => capture.or(download),
        };
        let stream_result = response.stream;
        let stream_content_type = stream_result
            .as_ref()
            .map(|stream| stream.content_type.clone())
            .or_else(|| {
                super::stream::stream_format(&headers)
                    .map(|(_, content_type)| content_type.to_string())
            });
        if let Some(content_type) = stream_content_type {
            let (sanitized, stream_contextual) =
                sanitize_stream_body(&body, &content_type, known_values.rules());
            body = sanitized;
            recorded_contextual.extend(stream_contextual);
            if let Some(stream) = stream_result.as_ref() {
                body = super::stream::sanitize_stream_split_body(
                    &body,
                    &stream.content_type,
                    &stream.events,
                );
            }
        }
        let mut seen_contextual = BTreeSet::new();
        recorded_contextual.retain(|finding| seen_contextual.insert(finding.clone()));
        let recorded = record_body
            .zip(record_headers)
            .map(|(raw_body, raw_headers)| RecordedResponse {
                raw_body,
                raw_headers,
                contextual: recorded_contextual,
                raw_websocket: None,
            });
        let response_body = if download.is_some() {
            String::new()
        } else {
            body
        };
        let mut result = base(resolved.url);
        result.status = Some(response.status);
        result.duration_ms = duration_ms;
        result.timing = timing;
        result.assertions = assertions;
        result.error = error;
        result.response = Some(ResponseResult {
            status: response.status,
            headers,
            body: response_body,
            download,
            stream: stream_result,
            websocket: None,
            body_cut: false,
        });
        return Ok((result, recorded));
    }
}

pub(super) fn add_cookie_request_values(header_value: &str, known: &mut Findings) {
    for pair in header_value.split(';') {
        if let Some((_, value)) = pair.split_once('=') {
            insert_cookie_value(value, known);
        }
    }
}

pub(super) fn add_set_cookie_value(header_value: &str, known: &mut Findings) {
    let first = header_value.split(';').next().unwrap_or(header_value);
    if let Some((_, value)) = first.split_once('=') {
        insert_cookie_value(value, known);
    }
}

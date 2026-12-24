//! Loopback mock server that answers from fixtures saved by `suzi run --record`.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;

use crate::errors::SuziError;
use crate::output;
use crate::run::{self, Fixture, RunFailure};
use crate::ui::{self, ConnectionGuard, MAX_CONCURRENT_CONNECTIONS};

const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

struct Route {
    method: String,
    path: String,
    query: Vec<String>,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct Reply<'a> {
    status: u16,
    headers: &'a [(String, String)],
    body: std::borrow::Cow<'a, [u8]>,
}

/// Query pairs compare without regard to order.
fn split_target(target: &str) -> (&str, Vec<String>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut pairs: Vec<String> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(str::to_string)
        .collect();
    pairs.sort();
    (path, pairs)
}

/// Framing headers describe the recorded transfer, not the replayed (already decoded) body.
fn is_replayable_header(name: &str, value: &str) -> bool {
    let framing = [
        "connection",
        "content-encoding",
        "content-length",
        "keep-alive",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    !framing.iter().any(|skip| name.eq_ignore_ascii_case(skip))
        && reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
        && reqwest::header::HeaderValue::from_str(value).is_ok()
}

fn route_from_fixture(fixture: Fixture, display: &str) -> Result<Route, RunFailure> {
    let invalid = |reason: String| {
        RunFailure::Config(format!("failed to load fixture `{display}`: {reason}"))
    };
    let body = fixture.raw_body().map_err(&invalid)?;
    // Do not echo the URL: it can hold a recorded credential.
    let url = url::Url::parse(&fixture.url)
        .map_err(|err| invalid(format!("invalid recorded URL: {err}")))?;
    if !(100..=599).contains(&fixture.status) {
        return Err(invalid(format!("invalid status {}", fixture.status)));
    }
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let (path, query) = split_target(&target);
    Ok(Route {
        method: fixture.method,
        path: path.to_string(),
        query,
        status: fixture.status,
        headers: fixture
            .headers
            .into_iter()
            .filter(|(name, value)| is_replayable_header(name, value))
            .collect(),
        body,
    })
}

fn load_routes(dir: &Path) -> Result<Vec<Route>, RunFailure> {
    let routes = run::load_fixtures(dir)?
        .into_iter()
        .map(|(display, fixture)| route_from_fixture(fixture, &display))
        .collect::<Result<Vec<_>, _>>()?;
    if routes.is_empty() {
        return Err(RunFailure::Config(format!(
            "no fixtures found in `{}`; create them with `suzi run --record <DIR>`",
            run::normalize_display_path(dir)
        )));
    }
    Ok(routes)
}

/// Prefer an exact query match, then any fixture for the same method and path.
fn find_reply<'a>(routes: &'a [Route], method: &str, target: &str) -> Reply<'a> {
    let (path, query) = split_target(target);
    let find = |method: &str| {
        let mut candidates = routes
            .iter()
            .filter(|route| route.path == path && route.method.eq_ignore_ascii_case(method));
        let first = candidates.clone().next();
        candidates.find(|route| route.query == query).or(first)
    };
    let route = find(method).or_else(|| (method == "HEAD").then(|| find("GET")).flatten());
    if let Some(route) = route {
        return Reply {
            status: route.status,
            headers: &route.headers,
            body: (&route.body).into(),
        };
    }
    let (status, message) = if routes.iter().any(|route| route.path == path) {
        (405, "no fixture for this method on a recorded path")
    } else {
        (404, "no fixture for this path")
    };
    error_reply(status, message)
}

fn error_reply(status: u16, message: &str) -> Reply<'static> {
    Reply {
        status,
        headers: &[],
        body: json!({ "error": message }).to_string().into_bytes().into(),
    }
}

fn write_reply(stream: &mut TcpStream, reply: &Reply<'_>, head_only: bool) -> std::io::Result<()> {
    let reason = reqwest::StatusCode::from_u16(reply.status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Unknown");
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", reply.status);
    for (name, value) in reply.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if reply.headers.is_empty() {
        out.push_str("content-type: application/json\r\n");
    }
    // 1xx, 204, and 304 responses never carry a body.
    let bodyless = reply.status < 200 || matches!(reply.status, 204 | 304);
    if !bodyless {
        out.push_str(&format!("content-length: {}\r\n", reply.body.len()));
    }
    out.push_str("connection: close\r\n\r\n");
    let mut out = out.into_bytes();
    if !bodyless && !head_only {
        out.extend_from_slice(&reply.body);
    }
    stream.write_all(&out)?;
    stream.flush()
}

fn handle_connection(stream: &mut TcpStream, routes: &[Route], port: u16) -> std::io::Result<()> {
    let request = match ui::read_request(stream) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(response) => {
            return write_reply(stream, &error_reply(response.status, "bad request"), false);
        }
    };
    let head_only = request.method == "HEAD";
    // Rejecting foreign Host values stops DNS-rebinding pages from reading fixtures.
    if !ui::is_loopback_host(&request.headers, port) {
        return write_reply(stream, &error_reply(403, "forbidden host"), head_only);
    }
    let reply = find_reply(routes, &request.method, &request.target);
    write_reply(stream, &reply, head_only)
}

/// Serve fixtures from `dir` on 127.0.0.1 until interrupted. Prints the base URL on stdout.
pub fn serve(dir: &Path, port: u16, quiet: bool) -> Result<(), SuziError> {
    let routes = Arc::new(load_routes(dir).map_err(SuziError::from_run_failure)?);
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|err| SuziError::config(format!("failed to bind 127.0.0.1:{port}: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| SuziError::config(format!("failed to read listening address: {err}")))?
        .port();
    match output::write_stdout(&format!("http://127.0.0.1:{port}\n")) {
        Ok(()) => {}
        Err(err) if err.is_broken_pipe() => return Ok(()),
        Err(err) => {
            return Err(SuziError::io(format!(
                "failed to print listening URL: {err}"
            )));
        }
    }
    if !quiet {
        eprintln!("serving {} fixture(s); press Ctrl-C to stop", routes.len());
    }
    let active = Arc::new(AtomicUsize::new(0));
    for mut stream in listener.incoming().flatten() {
        let guard = ConnectionGuard::new(&active);
        let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
        if active.load(Ordering::Acquire) > MAX_CONCURRENT_CONNECTIONS {
            let _ = write_reply(
                &mut stream,
                &error_reply(503, "too many concurrent connections"),
                false,
            );
            continue;
        }
        let routes = Arc::clone(&routes);
        std::thread::spawn(move || {
            let _guard = guard;
            let _ = handle_connection(&mut stream, &routes, port);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(method: &str, target: &str, status: u16) -> Route {
        let (path, query) = split_target(target);
        Route {
            method: method.to_string(),
            path: path.to_string(),
            query,
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn matches_query_then_path_then_reports_404_or_405() {
        let routes = [
            route("GET", "/a?x=1&y=2", 201),
            route("GET", "/a", 202),
            route("POST", "/b", 203),
        ];
        let status = |method, target| find_reply(&routes, method, target).status;
        assert_eq!(status("GET", "/a?y=2&x=1"), 201);
        assert_eq!(status("GET", "/a"), 202);
        assert_eq!(status("GET", "/a?x=9"), 201);
        assert_eq!(status("HEAD", "/a"), 202);
        assert_eq!(status("GET", "/b"), 405);
        assert_eq!(status("GET", "/c"), 404);
    }

    #[test]
    fn drops_framing_and_invalid_headers() {
        assert!(is_replayable_header("content-type", "text/plain"));
        assert!(!is_replayable_header("Content-Encoding", "gzip"));
        assert!(!is_replayable_header("x-a", "1\r\nx-b: 2"));
    }
}

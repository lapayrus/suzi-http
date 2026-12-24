use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::config;
use crate::errors::SuziError;
use crate::mcp;
use crate::output;
use crate::run::{self, RequestTarget, RunOptions};

pub const INDEX_HTML: &str = include_str!("ui/index.html");
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
struct ServerConfig {
    path: PathBuf,
    root: PathBuf,
    port: u16,
    token: String,
}

pub(crate) struct ConnectionGuard(Arc<AtomicUsize>);

impl ConnectionGuard {
    pub(crate) fn new(active: &Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(active))
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    content_type: &'static str,
    body: String,
    allow: Option<&'static str>,
}

impl HttpResponse {
    fn html(body: String) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body,
            allow: None,
        }
    }

    fn json(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "application/json",
            body,
            allow: None,
        }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, json!({ "error": message.into() }).to_string())
    }

    fn failure(status: u16, error: SuziError) -> Self {
        let mut body = json!({ "error": error.message });
        if let Some(hint) = &error.hint {
            body["hint"] = json!(hint);
        }
        Self::json(status, body.to_string())
    }

    fn method_not_allowed(allow: &'static str) -> Self {
        let mut response = Self::error(405, format!("method not allowed; expected {allow}"));
        response.allow = Some(allow);
        response
    }
}

fn generate_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| format!("failed to generate access token: {err}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn serve(path: &str, port: u16) -> i32 {
    serve_with_error_json(path, port, false)
}

fn emit_ui_error(error_json: bool, error: SuziError) {
    let error = error.with_command("ui");
    if error_json {
        eprintln!("{}", error.envelope_string());
    } else {
        eprintln!("error: {}", error.message);
    }
}

pub fn serve_with_error_json(path: &str, port: u16, error_json: bool) -> i32 {
    let root = match std::env::current_dir() {
        Ok(root) => root,
        Err(err) => {
            emit_ui_error(
                error_json,
                SuziError::config(format!("failed to determine current directory: {err}")),
            );
            return 2;
        }
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => listener,
        Err(err) => {
            emit_ui_error(
                error_json,
                SuziError::config(format!("failed to bind 127.0.0.1:{port}: {err}")),
            );
            return 2;
        }
    };
    let local_addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(err) => {
            emit_ui_error(
                error_json,
                SuziError::config(format!("failed to read listening address: {err}")),
            );
            return 2;
        }
    };
    let token = match generate_token() {
        Ok(token) => token,
        Err(err) => {
            emit_ui_error(error_json, SuziError::io(err));
            return 2;
        }
    };
    let url = format!("http://127.0.0.1:{}/?token={token}\n", local_addr.port());
    match output::write_stdout(&url) {
        Ok(()) => {}
        Err(error) if error.is_broken_pipe() => return 0,
        Err(error) => {
            emit_ui_error(
                error_json,
                SuziError::io(format!("failed to print listening URL: {error}")),
            );
            return 2;
        }
    }
    let config = ServerConfig {
        path: PathBuf::from(path),
        root,
        port: local_addr.port(),
        token,
    };
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let current = active.fetch_add(1, Ordering::AcqRel);
                if current >= MAX_CONCURRENT_CONNECTIONS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    if write_response(
                        &mut stream,
                        &HttpResponse::error(503, "too many concurrent connections"),
                    )
                    .is_ok()
                    {
                        // Flush the 503 to the client and consume its request so closing does not
                        // reset the connection before the response is read. Bounded so rejections
                        // cannot stall the accept loop.
                        let _ = stream.shutdown(Shutdown::Write);
                        let deadline = Instant::now() + Duration::from_millis(100);
                        let mut scratch = [0u8; 4096];
                        loop {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            if remaining.is_zero() {
                                break;
                            }
                            let _ = stream.set_read_timeout(Some(remaining));
                            match stream.read(&mut scratch) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                    }
                    continue;
                }
                let config = config.clone();
                let guard = ConnectionGuard(Arc::clone(&active));
                let spawned = thread::Builder::new()
                    .name("suzi-ui-connection".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                        let _ = handle_connection(&mut stream, &config);
                    });
                if let Err(err) = spawned {
                    emit_ui_error(
                        error_json,
                        SuziError::io(format!("ui connection thread failed: {err}")),
                    );
                }
            }
            Err(err) => emit_ui_error(
                error_json,
                SuziError::io(format!("ui accept failed: {err}")),
            ),
        }
    }
    0
}

fn handle_connection(stream: &mut TcpStream, config: &ServerConfig) -> std::io::Result<()> {
    let request = match read_request(stream) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(response) => {
            write_response(stream, &response)?;
            return Ok(());
        }
    };
    if let Err(response) = validate_host_and_origin(&request.headers, config.port) {
        write_response(stream, &response)?;
        return Ok(());
    }
    if let Err(response) = validate_token(&request.headers, &request.target, &config.token) {
        write_response(stream, &response)?;
        return Ok(());
    }
    let response = route_request(
        &request.method,
        &request.target,
        &request.headers,
        &request.body,
        &config.path,
        &config.root,
    );
    write_response(stream, &response)
}

pub(crate) fn read_request(stream: &mut TcpStream) -> Result<Option<Request>, HttpResponse> {
    let mut buf = Vec::new();
    let header_deadline = Instant::now() + HEADER_READ_TIMEOUT;
    let header_end = loop {
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpResponse::error(400, "request headers too large"));
        }
        let remaining = header_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HttpResponse::error(408, "request header timeout"));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let mut chunk = [0u8; 4096];
        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(HttpResponse::error(400, "incomplete HTTP request"));
            }
            Ok(n) => n,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(HttpResponse::error(408, "request header timeout"));
            }
            Err(_) => return Ok(None),
        };
        buf.extend_from_slice(&chunk[..n]);
    };
    if header_end - 4 > MAX_HEADER_BYTES {
        return Err(HttpResponse::error(400, "request headers too large"));
    }
    let head = std::str::from_utf8(&buf[..header_end - 4])
        .map_err(|_| HttpResponse::error(400, "request headers are not valid UTF-8"))?;
    let (method, target, headers) =
        parse_head(head).map_err(|msg| HttpResponse::error(400, msg))?;
    if headers.contains_key("transfer-encoding") {
        return Err(HttpResponse::error(
            400,
            "chunked transfer encoding is not supported",
        ));
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| HttpResponse::error(400, "invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(HttpResponse::error(413, "request body too large"));
    }
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let mut body = Vec::new();
    let available = buf.len().saturating_sub(header_end);
    let initial = available.min(content_length);
    body.extend_from_slice(&buf[header_end..header_end + initial]);
    while body.len() < content_length {
        let mut chunk = [0u8; 8192];
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => return Err(HttpResponse::error(400, "incomplete request body")),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(HttpResponse::error(400, "failed to read request body")),
        }
    }
    Ok(Some(Request {
        method,
        target,
        headers,
        body,
    }))
}

pub(crate) fn is_loopback_host(headers: &BTreeMap<String, String>, port: u16) -> bool {
    let host = headers
        .get("host")
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

fn validate_host_and_origin(
    headers: &BTreeMap<String, String>,
    port: u16,
) -> Result<(), HttpResponse> {
    if !is_loopback_host(headers, port) {
        return Err(HttpResponse::error(403, "forbidden host"));
    }
    if let Some(origin) = headers.get("origin") {
        let origin = origin.to_ascii_lowercase();
        let allowed_origins = [
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
        ];
        if !allowed_origins.contains(&origin) {
            return Err(HttpResponse::error(403, "forbidden origin"));
        }
    }
    Ok(())
}

fn request_token<'a>(headers: &'a BTreeMap<String, String>, target: &'a str) -> Option<&'a str> {
    if let Some(token) = headers.get("x-suzi-token") {
        return Some(token.as_str());
    }
    target.split_once('?').and_then(|(_, query)| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("token="))
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b) {
        diff |= left ^ right;
    }
    diff == 0
}

fn validate_token(
    headers: &BTreeMap<String, String>,
    target: &str,
    expected: &str,
) -> Result<(), HttpResponse> {
    match request_token(headers, target) {
        Some(token) if constant_time_eq(token.as_bytes(), expected.as_bytes()) => Ok(()),
        Some(_) => Err(HttpResponse::error(401, "invalid token")),
        None => Err(HttpResponse::error(401, "missing token")),
    }
}

fn is_json_content_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .map(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
        .unwrap_or(false)
}

fn parse_head(head: &str) -> Result<(String, String, BTreeMap<String, String>), String> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| "empty request".to_string())?;
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3 {
        return Err("malformed request line".to_string());
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if !version.starts_with("HTTP/1.") || target.is_empty() {
        return Err("malformed request line".to_string());
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed header line".to_string())?;
        let name = name.trim();
        if !is_header_name(name) {
            return Err("malformed header name".to_string());
        }
        let key = name.to_ascii_lowercase();
        let value = value.trim().to_string();
        match headers.get_mut(&key) {
            Some(existing) if matches!(key.as_str(), "host" | "origin" | "content-type") => {
                existing.push_str(", ");
                existing.push_str(&value);
            }
            _ => {
                headers.insert(key, value);
            }
        }
    }
    Ok((method.to_string(), target.to_string(), headers))
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RunBody {
    dry_run: bool,
    tags: Vec<String>,
    request_names: Vec<String>,
    request_targets: Vec<RequestTarget>,
    env: Option<String>,
    with_deps: bool,
    fail_on_status: bool,
    vars: BTreeMap<String, String>,
    record: Option<String>,
    replay: Option<String>,
}

type JsonObject = serde_json::Map<String, serde_json::Value>;

fn parse_bool(object: &JsonObject, field: &str) -> Result<bool, String> {
    match object.get(field) {
        None => Ok(false),
        Some(serde_json::Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("`{field}` must be a boolean")),
    }
}

fn parse_optional_string(object: &JsonObject, field: &str) -> Result<Option<String>, String> {
    match object.get(field) {
        None => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("`{field}` must be a string")),
    }
}

/// Plain variable overrides, as `--var`. Errors never echo a name or value.
fn parse_vars(object: &JsonObject) -> Result<BTreeMap<String, String>, String> {
    let malformed = || "`vars` must be an object of string values".to_string();
    let Some(value) = object.get("vars") else {
        return Ok(BTreeMap::new());
    };
    let mut vars = BTreeMap::new();
    for (name, value) in value.as_object().ok_or_else(malformed)? {
        run::validate_var_name(name).map_err(|message| format!("`vars`: {message}"))?;
        let value = value.as_str().ok_or_else(malformed)?;
        vars.insert(name.clone(), value.to_string());
    }
    Ok(vars)
}

/// Resolve a fixture folder from the browser. Stricter than the CLI and MCP: only a relative path
/// below `root`, without `..` or symlinks.
fn fixture_dir(root: &Path, raw: &str, field: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err(format!("`{field}` must name a folder"));
    }
    let mut dir = std::fs::canonicalize(root)
        .map_err(|err| format!("failed to resolve the project folder: {err}"))?;
    let mut exists = true;
    for component in Path::new(raw).components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(name) => dir.push(name),
            _ => {
                return Err(format!(
                    "`{field}` must be a relative path inside the project, without `..`"
                ));
            }
        }
        if !exists {
            continue;
        }
        match std::fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!("`{field}` must not go through a symlink"));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(format!("`{field}` must be a folder"));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => exists = false,
            Err(err) => return Err(format!("failed to check the `{field}` folder: {err}")),
        }
    }
    Ok(dir)
}

/// Refuse to replay through symlinked fixtures, which could point outside the project.
fn reject_symlinked_fixtures(dir: &Path) -> Result<(), String> {
    // A missing or unreadable folder is reported by the run itself.
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
            return Err("the `replay` folder must not contain symlinks".to_string());
        }
    }
    Ok(())
}

fn parse_string_array(object: &JsonObject, field: &str) -> Result<Vec<String>, String> {
    match object.get(field) {
        None => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_json::Value::String(text) => out.push(text.clone()),
                    _ => return Err(format!("`{field}` must be an array of strings")),
                }
            }
            Ok(out)
        }
        Some(_) => Err(format!("`{field}` must be an array of strings")),
    }
}

fn parse_request_targets(object: &JsonObject) -> Result<Vec<RequestTarget>, String> {
    let Some(value) = object.get("targets") else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .ok_or_else(|| "`targets` must be an array of {file, index} objects".to_string())?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let target = item
            .as_object()
            .ok_or_else(|| "`targets` entries must be {file, index} objects".to_string())?;
        let file = match target.get("file") {
            Some(serde_json::Value::String(file)) if !file.is_empty() => file.clone(),
            _ => return Err("`targets` entries must have a non-empty string `file`".to_string()),
        };
        let index = match target.get("index") {
            Some(serde_json::Value::Number(number)) => number
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
                .filter(|value| *value > 0)
                .ok_or_else(|| {
                    "`targets` entries must have a positive integer `index`".to_string()
                })?,
            _ => return Err("`targets` entries must have a positive integer `index`".to_string()),
        };
        out.push(RequestTarget { file, index });
    }
    Ok(out)
}

fn parse_run_body(body: &[u8]) -> Result<RunBody, String> {
    let text = std::str::from_utf8(body)
        .map_err(|_| "request body must be valid UTF-8 JSON".to_string())?;
    if text.trim().is_empty() {
        return Ok(RunBody::default());
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|err| format!("request body must be valid JSON: {err}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "request body must be a JSON object".to_string())?;
    Ok(RunBody {
        dry_run: parse_bool(object, "dry_run")?,
        tags: parse_string_array(object, "tags")?,
        request_names: parse_string_array(object, "request")?,
        request_targets: parse_request_targets(object)?,
        env: parse_optional_string(object, "env")?,
        with_deps: parse_bool(object, "with_deps")?,
        fail_on_status: parse_bool(object, "fail_on_status")?,
        vars: parse_vars(object)?,
        record: parse_optional_string(object, "record")?,
        replay: parse_optional_string(object, "replay")?,
    })
}

fn run_options(body: RunBody, root: &Path) -> Result<RunOptions, String> {
    let mut options = RunOptions::new(root.to_path_buf());
    if let Some(record) = &body.record {
        options.record = Some(fixture_dir(root, record, "record")?);
    }
    if let Some(replay) = &body.replay {
        let dir = fixture_dir(root, replay, "replay")?;
        reject_symlinked_fixtures(&dir)?;
        options.replay = Some(dir);
    }
    options.dry_run = body.dry_run;
    options.tags = body.tags;
    options.request_names = body.request_names;
    options.request_targets = body.request_targets;
    options.env = body.env;
    options.with_deps = body.with_deps;
    options.fail_on_status = body.fail_on_status;
    options.var_overrides = body.vars;
    Ok(options)
}

fn route_request(
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    path: &Path,
    root: &Path,
) -> HttpResponse {
    let route = target.split('?').next().unwrap_or(target);
    match route {
        "/" => {
            if method == "GET" {
                HttpResponse::html(INDEX_HTML.to_string())
            } else {
                HttpResponse::method_not_allowed("GET")
            }
        }
        "/api/requests" => {
            if method != "GET" {
                return HttpResponse::method_not_allowed("GET");
            }
            match mcp::list_requests_for_path(path) {
                Ok(value) => HttpResponse::json(200, value.to_string()),
                Err(err) => HttpResponse::failure(path_error_status(&err.message), err),
            }
        }
        "/api/environments" => {
            if method != "GET" {
                return HttpResponse::method_not_allowed("GET");
            }
            match config::environment_names(root) {
                Ok(environments) => {
                    HttpResponse::json(200, json!({ "environments": environments }).to_string())
                }
                Err(err) => HttpResponse::error(400, err),
            }
        }
        "/api/run" => {
            if method != "POST" {
                return HttpResponse::method_not_allowed("POST");
            }
            let content_type = headers
                .get("content-type")
                .map(String::as_str)
                .unwrap_or("");
            if !is_json_content_type(content_type) {
                return HttpResponse::error(415, "content type must be application/json");
            }
            let options = match parse_run_body(body).and_then(|body| run_options(body, root)) {
                Ok(options) => options,
                Err(err) => return HttpResponse::error(400, err),
            };
            match run::run_path(path, &options) {
                Ok(output) => HttpResponse::json(200, output::render_json(&output)),
                Err(err) => {
                    let error = SuziError::from_run_failure(err);
                    HttpResponse::failure(path_error_status(&error.message), error)
                }
            }
        }
        _ => HttpResponse::error(404, "not found"),
    }
}

fn path_error_status(message: &str) -> u16 {
    if message.starts_with("path not found:")
        || message.starts_with("no .http files found in directory")
    {
        404
    } else if message.starts_with("failed to read directory") {
        500
    } else {
        400
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        401 => "Unauthorized",
        408 => "Request Timeout",
        503 => "Service Unavailable",
        _ => reason_phrase_common(status),
    }
}

fn reason_phrase_common(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

fn format_response(response: &HttpResponse) -> Vec<u8> {
    let body = response.body.as_bytes();
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors 'none'\r\n",
        response.status,
        reason_phrase(response.status),
        response.content_type,
        body.len()
    );
    if let Some(allow) = response.allow {
        head.push_str(&format!("Allow: {allow}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn write_response(stream: &mut TcpStream, response: &HttpResponse) -> std::io::Result<()> {
    stream.write_all(&format_response(response))?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn json_headers() -> BTreeMap<String, String> {
        BTreeMap::from([("content-type".to_string(), "application/json".to_string())])
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("suzi-ui-test-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_head_accepts_request_line_and_headers() {
        let (method, target, headers) =
            parse_head("GET /api/requests?x=1 HTTP/1.1\r\nHost: localhost\r\nX-Test: a:b").unwrap();
        assert_eq!(method, "GET");
        assert_eq!(target, "/api/requests?x=1");
        assert_eq!(headers.get("host").unwrap(), "localhost");
        assert_eq!(headers.get("x-test").unwrap(), "a:b");

        assert!(parse_head("BAD").is_err());
        assert!(parse_head("GET /").is_err());
        assert!(parse_head("GET / HTTPS/1.1").is_err());
        assert!(parse_head("GET / HTTP/1.1\r\nBadHeader").is_err());
        assert!(parse_head("GET / HTTP/1.1\r\nBad Header: x").is_err());
    }

    #[test]
    fn parse_run_body_defaults_and_validates_fields() {
        let default = |dry_run| RunBody {
            dry_run,
            ..RunBody::default()
        };
        assert_eq!(parse_run_body(b"").unwrap(), default(false));
        assert_eq!(parse_run_body(b" \n\t").unwrap(), default(false));
        assert_eq!(parse_run_body(b"{}").unwrap(), default(false));
        assert_eq!(
            parse_run_body(br#"{"dry_run": true}"#).unwrap(),
            default(true)
        );
        assert_eq!(
            parse_run_body(br#"{"dry_run": false}"#).unwrap(),
            default(false)
        );
        assert_eq!(parse_run_body(br#"{"tags": []}"#).unwrap(), default(false));
        assert_eq!(
            parse_run_body(
                br#"{"dry_run": true, "tags": ["smoke", "auth"], "request": ["login"], "targets": [{"file": "a.http", "index": 2}], "env": "dev", "with_deps": true, "fail_on_status": true, "vars": {"base_url": "http://x"}, "record": "fixtures", "replay": "old", "unknown": 1}"#
            )
            .unwrap(),
            RunBody {
                dry_run: true,
                tags: vec!["smoke".to_string(), "auth".to_string()],
                request_names: vec!["login".to_string()],
                request_targets: vec![RequestTarget {
                    file: "a.http".to_string(),
                    index: 2,
                }],
                env: Some("dev".to_string()),
                with_deps: true,
                fail_on_status: true,
                vars: BTreeMap::from([("base_url".to_string(), "http://x".to_string())]),
                record: Some("fixtures".to_string()),
                replay: Some("old".to_string()),
            }
        );
        for bad in [
            "[]",
            r#"{"dry_run": "true"}"#,
            r#"{"dry_run": null}"#,
            r#"{"tags": "smoke"}"#,
            r#"{"tags": null}"#,
            r#"{"tags": [1]}"#,
            r#"{"tags": ["ok", 2]}"#,
            r#"{"request": "login"}"#,
            r#"{"request": [null]}"#,
            r#"{"targets": "a.http"}"#,
            r#"{"targets": [null]}"#,
            r#"{"targets": [1]}"#,
            r#"{"targets": [{}]}"#,
            r#"{"targets": [{"file": "", "index": 1}]}"#,
            r#"{"targets": [{"file": 1, "index": 1}]}"#,
            r#"{"targets": [{"file": "a.http", "index": 0}]}"#,
            r#"{"targets": [{"file": "a.http", "index": -1}]}"#,
            r#"{"targets": [{"file": "a.http", "index": "1"}]}"#,
            r#"{"targets": [{"file": "a.http", "index": 1.5}]}"#,
            r#"{"env": 5}"#,
            r#"{"env": null}"#,
            r#"{"env": ["dev"]}"#,
            r#"{"with_deps": "true"}"#,
            r#"{"with_deps": null}"#,
            r#"{"fail_on_status": 1}"#,
            r#"{"vars": null}"#,
            r#"{"vars": ["a=b"]}"#,
            r#"{"vars": {"a": 1}}"#,
            r#"{"vars": {"": "x"}}"#,
            r#"{"vars": {"1a": "x"}}"#,
            r#"{"vars": {"a-b": "x"}}"#,
            r#"{"record": true}"#,
            r#"{"replay": null}"#,
            "{bad",
        ] {
            assert!(
                parse_run_body(bad.as_bytes()).is_err(),
                "should reject {bad}"
            );
        }
        assert!(parse_run_body(&[0xff]).is_err());
    }

    #[test]
    fn validate_host_and_origin_enforces_loopback_and_port() {
        let headers = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect::<BTreeMap<String, String>>()
        };
        for host in ["127.0.0.1:8080", "localhost:8080", "LOCALHOST:8080"] {
            assert!(validate_host_and_origin(&headers(&[("host", host)]), 8080).is_ok());
        }
        for host in [
            "",
            "127.0.0.1",
            "127.0.0.1:8081",
            "localhost:8080.",
            "localhost.:8080",
            "example.com:8080",
            "127.0.0.2:8080",
        ] {
            let response = validate_host_and_origin(&headers(&[("host", host)]), 8080).unwrap_err();
            assert_eq!(response.status, 403, "host: {host}");
            assert_eq!(response.content_type, "application/json");
        }
        let response = validate_host_and_origin(&headers(&[]), 8080).unwrap_err();
        assert_eq!(response.status, 403, "missing host");

        for origin in ["http://127.0.0.1:8080", "http://localhost:8080"] {
            let map = headers(&[("host", "127.0.0.1:8080"), ("origin", origin)]);
            assert!(validate_host_and_origin(&map, 8080).is_ok());
        }
        for origin in [
            "null",
            "http://127.0.0.1:8081",
            "https://127.0.0.1:8080",
            "http://127.0.0.1:8080/",
            "http://localhost:8080/path",
            "http://example.com:8080",
            "http://127.0.0.1:8080.evil",
        ] {
            let map = headers(&[("host", "127.0.0.1:8080"), ("origin", origin)]);
            let response = validate_host_and_origin(&map, 8080).unwrap_err();
            assert_eq!(response.status, 403, "origin: {origin}");
            assert_eq!(response.content_type, "application/json");
        }
    }

    #[test]
    fn validate_token_requires_matching_header_or_query_token() {
        let expected = "abc123";
        let mut headers = BTreeMap::new();
        let response = validate_token(&headers, "/api/requests", expected).unwrap_err();
        assert_eq!(response.status, 401);
        let response = validate_token(&headers, "/api/requests?token=wrong", expected).unwrap_err();
        assert_eq!(response.status, 401);
        let response =
            validate_token(&headers, "/api/requests?x=token=abc123", expected).unwrap_err();
        assert_eq!(response.status, 401);
        assert!(validate_token(&headers, "/api/requests?token=abc123", expected).is_ok());
        assert!(validate_token(&headers, "/?x=1&token=abc123", expected).is_ok());
        headers.insert("x-suzi-token".to_string(), "wrong".to_string());
        let response = validate_token(&headers, "/?token=abc123", expected).unwrap_err();
        assert_eq!(response.status, 401);
        headers.insert("x-suzi-token".to_string(), expected.to_string());
        assert!(validate_token(&headers, "/", expected).is_ok());
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    #[test]
    fn json_content_type_ignores_parameters_and_case() {
        for value in [
            "application/json",
            "Application/JSON",
            " application/json ; charset=utf-8",
            "application/json;charset=UTF-8",
        ] {
            assert!(is_json_content_type(value), "value: {value}");
        }
        for value in [
            "",
            "text/plain",
            "application/jsonx",
            "application/x-www-form-urlencoded",
        ] {
            assert!(!is_json_content_type(value), "value: {value}");
        }

        let dir = temp_dir("contenttype");
        let missing = dir.join("missing");
        let mut headers = BTreeMap::new();
        let response = route_request("POST", "/api/run", &headers, b"", &missing, &dir);
        assert_eq!(response.status, 415);
        headers.insert("content-type".to_string(), "text/plain".to_string());
        let response = route_request("POST", "/api/run", &headers, b"", &missing, &dir);
        assert_eq!(response.status, 415);
        headers.insert(
            "content-type".to_string(),
            "application/json; charset=utf-8".to_string(),
        );
        let response = route_request("POST", "/api/run", &headers, b"", &missing, &dir);
        assert_eq!(response.status, 404);
        let response = route_request("GET", "/api/run", &BTreeMap::new(), b"", &missing, &dir);
        assert_eq!(response.status, 405);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_response_sets_headers_without_cors() {
        let html = HttpResponse::html("<p>hi</p>".to_string());
        let text = String::from_utf8(format_response(&html)).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(text.contains("Content-Length: 9\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(text.contains("X-Frame-Options: DENY\r\n"));
        assert!(text.contains("Content-Security-Policy: frame-ancestors 'none'\r\n"));
        assert!(!text.to_ascii_lowercase().contains("access-control"));
        assert!(!text.contains("Allow:"));
        assert!(text.ends_with("\r\n\r\n<p>hi</p>"));

        let mut response = HttpResponse::method_not_allowed("POST");
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        assert!(parsed["error"].is_string());
        response.allow = Some("POST");
        let text = String::from_utf8(format_response(&response)).unwrap();
        assert!(text.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Allow: POST\r\n"));
        assert!(!text.to_ascii_lowercase().contains("access-control"));
    }

    #[test]
    fn index_html_is_self_contained_and_renders_with_text_content() {
        for needle in [
            "id=\"dry-run\"",
            "id=\"run\"",
            "id=\"filter-text\"",
            "id=\"filter-tag\"",
            "id=\"environment\"",
            "id=\"with-deps\"",
            "Dry-run",
            "Run",
            "Tags",
            "/api/requests",
            "/api/environments",
            "/api/run",
            "textContent",
            "X-Suzi-Token",
            "sessionStorage",
            "payload.targets",
            "with_deps: withDeps.checked",
            "fail_on_status: failOnStatus.checked",
            "payload.vars",
            "payload.record",
            "payload.replay",
        ] {
            assert!(INDEX_HTML.contains(needle), "index.html missing `{needle}`");
        }
        for forbidden in [
            "http://",
            "https://",
            "<link",
            "<script src",
            "src=",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "localStorage",
            "history.",
        ] {
            assert!(
                !INDEX_HTML.contains(forbidden),
                "index.html contains external/unsafe `{forbidden}`"
            );
        }
    }

    #[test]
    fn index_html_stores_only_the_token() {
        let stored: Vec<&str> = INDEX_HTML
            .match_indices("sessionStorage.setItem(")
            .map(|(at, _)| INDEX_HTML[at..].split(')').next().unwrap())
            .collect();
        assert_eq!(stored, [r#"sessionStorage.setItem("suzi-ui-token", token"#]);
    }

    #[test]
    fn fixture_dir_stays_inside_root() {
        let dir = temp_dir("fixture-dir");
        let root = std::fs::canonicalize(&dir).unwrap();
        std::fs::create_dir_all(dir.join("fixtures")).unwrap();
        std::fs::write(dir.join("file"), "x").unwrap();
        for (raw, expected) in [
            ("fixtures", "fixtures"),
            ("./fixtures/new/deep", "fixtures/new/deep"),
        ] {
            assert_eq!(
                fixture_dir(&dir, raw, "record").unwrap(),
                root.join(expected)
            );
        }
        let absolute = root.join("fixtures").display().to_string();
        for raw in [
            "",
            "  ",
            "..",
            "../x",
            "fixtures/../fixtures",
            "missing/../../x",
            "/tmp",
            &absolute,
            "file",
            "file/x",
            "a\0b",
        ] {
            assert!(
                fixture_dir(&dir, raw, "record").is_err(),
                "should reject {raw:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_handles_methods_and_errors() {
        let dir = temp_dir("errors");
        let missing = dir.join("missing");

        let response = route_request("GET", "/", &BTreeMap::new(), b"", &missing, &dir);
        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "text/html; charset=utf-8");
        assert!(response.body.contains("Dry-run"));

        let response = route_request("POST", "/", &BTreeMap::new(), b"", &missing, &dir);
        assert_eq!(response.status, 405);
        assert_eq!(response.allow, Some("GET"));

        let response = route_request("GET", "/api/run", &BTreeMap::new(), b"", &missing, &dir);
        assert_eq!(response.status, 405);
        assert_eq!(response.allow, Some("POST"));

        let response = route_request(
            "GET",
            "/api/requests",
            &BTreeMap::new(),
            b"",
            &missing,
            &dir,
        );
        assert_eq!(response.status, 404);
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        assert!(parsed["error"].as_str().unwrap().contains("path not found"));

        let response = route_request("POST", "/api/run", &json_headers(), b"{bad", &missing, &dir);
        assert_eq!(response.status, 400);
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        assert!(parsed["error"].is_string());

        let response = route_request(
            "POST",
            "/api/run",
            &json_headers(),
            br#"{"dry_run":true}"#,
            &missing,
            &dir,
        );
        assert_eq!(response.status, 404);
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        assert!(parsed["error"].as_str().unwrap().contains("path not found"));

        let response = route_request("GET", "/nope", &BTreeMap::new(), b"", &missing, &dir);
        assert_eq!(response.status, 404);
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(parsed, json!({"error": "not found"}));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_lists_requests_and_dry_runs() {
        let dir = temp_dir("routes");
        std::fs::write(
            dir.join("a.http"),
            "# @name ping\n# @tag smoke\nGET https://example.invalid/ping\n###\n# @name secret\n# @tag auth\n# @tag smoke\nGET https://example.invalid/secret?t={{secret:tok}}\n",
        )
        .unwrap();

        let response = route_request(
            "GET",
            "/api/requests?path=/ignored",
            &BTreeMap::new(),
            b"",
            &dir,
            &dir,
        );
        assert_eq!(response.status, 200);
        let listed: Value = serde_json::from_str(&response.body).unwrap();
        let items = listed.as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["name"], "ping");
        assert_eq!(items[0]["index"], 1);
        assert_eq!(items[0]["url"], "https://example.invalid/ping");
        assert_eq!(items[0]["tags"], json!(["smoke"]));
        assert_eq!(items[1]["name"], "secret");
        assert_eq!(items[1]["index"], 2);
        assert_eq!(items[1]["url"], "https://example.invalid/secret?t=***");
        assert_eq!(items[1]["tags"], json!(["auth", "smoke"]));

        let response = route_request(
            "POST",
            "/api/run",
            &json_headers(),
            br#"{"dry_run":true}"#,
            &dir,
            &dir,
        );
        assert_eq!(response.status, 200);
        let run: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(run["summary"]["total"], 2);
        assert_eq!(run["summary"]["passed"], 1);
        assert_eq!(run["summary"]["failed"], 1);
        assert!(
            run["results"][0]["url"]
                .as_str()
                .unwrap()
                .contains("example.invalid/ping")
        );
        assert!(run["results"][1]["error"].as_str().unwrap().contains("tok"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_lists_environments_and_validates_config() {
        let dir = temp_dir("environments");
        let headers = BTreeMap::new();
        let response = route_request("GET", "/api/environments", &headers, b"", &dir, &dir);
        assert_eq!(response.status, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&response.body).unwrap(),
            json!({"environments": []})
        );

        std::fs::write(
            dir.join("suzi.toml"),
            "[environments.prod]\nbase_url = \"https://prod.invalid\"\n\n[environments.dev]\nbase_url = \"https://dev.invalid\"\n",
        )
        .unwrap();
        let response = route_request("GET", "/api/environments", &headers, b"", &dir, &dir);
        assert_eq!(response.status, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&response.body).unwrap(),
            json!({"environments": ["dev", "prod"]})
        );

        let response = route_request("POST", "/api/environments", &headers, b"", &dir, &dir);
        assert_eq!(response.status, 405);
        assert_eq!(response.allow, Some("GET"));

        std::fs::write(dir.join("suzi.toml"), "[environments.dev]\nbase_url = 5\n").unwrap();
        std::fs::write(dir.join("a.http"), "GET https://example.invalid/one\n").unwrap();
        let response = route_request("GET", "/api/environments", &headers, b"", &dir, &dir);
        assert_eq!(response.status, 400);
        assert_eq!(response.content_type, "application/json");
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        assert!(
            parsed["error"]
                .as_str()
                .unwrap()
                .contains("must be a string")
        );
        let response = route_request(
            "POST",
            "/api/run",
            &json_headers(),
            br#"{"env":"dev"}"#,
            &dir,
            &dir,
        );
        assert_eq!(response.status, 400);
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        assert!(
            parsed["error"]
                .as_str()
                .unwrap()
                .contains("must be a string")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_runs_filtered_selection_with_env_and_validates() {
        let dir = temp_dir("selection");
        std::fs::write(
            dir.join("suzi.toml"),
            "[environments.dev]\nenv_base = \"https://dev.invalid\"\n\n[environments.prod]\nenv_base = \"https://prod.invalid\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("a.http"),
            "# @name ping\n# @tag smoke\nGET https://example.invalid/one\n###\n# @name login\n# @tag auth\nGET https://example.invalid/login\n###\n# @name env\n# @tag auth\nGET {{env_base}}/env\n",
        )
        .unwrap();

        let run = |body: &str| {
            route_request(
                "POST",
                "/api/run",
                &json_headers(),
                body.as_bytes(),
                &dir,
                &dir,
            )
        };

        let response = run(r#"{"dry_run":true,"tags":["smoke"]}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            doc["summary"],
            json!({"total": 1, "passed": 1, "failed": 0})
        );
        assert_eq!(doc["results"][0]["name"], "ping");

        let response = run(r#"{"dry_run":true,"request":["login"]}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(doc["summary"]["total"], 1);
        assert_eq!(doc["results"][0]["name"], "login");

        let response = run(r#"{"dry_run":true,"tags":["auth"],"request":["env"],"env":"dev"}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(doc["summary"]["total"], 1);
        assert_eq!(doc["results"][0]["name"], "env");
        assert_eq!(doc["results"][0]["url"], "https://dev.invalid/env");

        let response = run(r#"{"dry_run":true,"tags":["auth"],"env":"prod"}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(doc["summary"]["total"], 2);
        assert_eq!(doc["results"][0]["name"], "login");
        assert_eq!(doc["results"][1]["name"], "env");
        assert_eq!(doc["results"][1]["url"], "https://prod.invalid/env");

        let response = run(r#"{"dry_run":true,"tags":[],"request":[],"unknown":42}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(doc["summary"]["total"], 3);
        assert_eq!(doc["summary"]["failed"], 1);

        let response = run(r#"{"dry_run":true,"request":["env"]}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            doc["summary"],
            json!({"total": 1, "passed": 0, "failed": 1})
        );

        for body in [
            r#"{"dry_run":true,"env":"missing"}"#,
            r#"{"dry_run":true,"tags":["nope"]}"#,
            r#"{"dry_run":true,"request":["nope"]}"#,
            r#"{"dry_run":true,"tags":"smoke"}"#,
            r#"{"dry_run":true,"request":[1]}"#,
            r#"{"dry_run":true,"env":5}"#,
        ] {
            let response = run(body);
            assert_eq!(response.status, 400, "{body} -> {}", response.body);
            assert_eq!(response.content_type, "application/json");
            let parsed: Value = serde_json::from_str(&response.body).unwrap();
            assert!(parsed["error"].is_string(), "{body} -> {}", response.body);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_runs_with_deps_and_surfaces_warnings() {
        let dir = temp_dir("with-deps-routes");
        std::fs::write(
            dir.join("a.http"),
            "# @name login\n# @capture token = jsonpath $.access_token\nPOST https://example.invalid/login\n###\n# @name me\nGET https://example.invalid/me?t={{token}}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b.http"),
            "# @name get-users\nGET https://example.invalid/users?t={{token}}\n",
        )
        .unwrap();

        let run = |body: &str| {
            route_request(
                "POST",
                "/api/run",
                &json_headers(),
                body.as_bytes(),
                &dir,
                &dir,
            )
        };

        let response = run(r#"{"dry_run":true,"request":["me"],"with_deps":true}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            doc["results"].as_array().unwrap().len(),
            2,
            "{}",
            response.body
        );
        assert_eq!(doc["results"][0]["name"], "login");
        assert_eq!(doc["results"][1]["name"], "me");
        assert!(
            doc["warnings"][0]
                .as_str()
                .unwrap()
                .contains("potentially mutating request `login` (method POST)")
        );

        let response = run(r#"{"dry_run":true,"request":["me"]}"#);
        assert_eq!(response.status, 200, "{}", response.body);
        let doc: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            doc["summary"],
            json!({"total": 1, "passed": 0, "failed": 1})
        );
        assert!(doc.get("warnings").is_none());

        let response = run(r#"{"dry_run":true,"request":["get-users"],"with_deps":true}"#);
        assert_eq!(response.status, 400, "{}", response.body);
        let parsed: Value = serde_json::from_str(&response.body).unwrap();
        let error = parsed["error"].as_str().unwrap();
        assert!(error.contains("another file"), "{error}");
        assert!(error.contains("a.http"), "{error}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

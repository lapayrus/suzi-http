use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use jsonpath_rust::JsonPath;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::output::BodyLimit;
use crate::parser::{
    AssertTarget, Assertion, AuthDirective, Capture, CaptureSource, Directives, DurationOp, EqOp,
    FormPart, JsonOp, JsonType, OAuthDirective, OAuthGrant, ParseError, Request, RequestFile,
    confined_file_metadata, read_confined_file,
};
use crate::redact::{
    Redactor, collect_error_credentials, collect_lowercased_values, collect_response_credentials,
    insert_cookie_value,
};
use crate::secrets;
use crate::vars::Vars;

pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_OAUTH_LOGIN_TIMEOUT_SECS: u64 = 300;

/// Reject zero or unrepresentable OAuth login timeout durations before they
/// reach `Instant::now() + timeout`.
pub fn validate_oauth_login_timeout(secs: u64) -> Result<(), String> {
    if secs == 0 {
        return Err("oauth login timeout must be greater than 0 seconds".to_string());
    }
    if Instant::now()
        .checked_add(Duration::from_secs(secs))
        .is_none()
    {
        return Err("oauth login timeout is too large".to_string());
    }
    Ok(())
}
/// Maximum response bytes buffered in memory per request. Larger bodies fail
/// unless `@download` streams them to disk.
pub const MAX_IN_MEMORY_BODY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_REDIRECTS: u8 = 10;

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

    fn emit(&self, event: &EmittedStreamEvent) {
        (self.0)(event);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseResult {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub download: Option<DownloadResult>,
    pub stream: Option<StreamResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Fixture {
    file: String,
    name: String,
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) status: u16,
    pub(crate) headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body_base64: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunRequest {
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestResult {
    pub file: String,
    pub name: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub duration_ms: u64,
    pub assertions: Vec<AssertionResult>,
    pub error: Option<String>,
    pub response: Option<ResponseResult>,
    /// A response arrived but the request has no assertions, so nothing about it was checked.
    pub unasserted: bool,
    /// Request headers/body resolved for human dry-run output; never serialized.
    pub dry_run_request: Option<DryRunRequest>,
}

impl RequestResult {
    pub fn passed(&self) -> bool {
        self.error.is_none() && self.assertions.iter().all(|a| a.passed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub results: Vec<RequestResult>,
    pub summary: Summary,
    /// Resolved secret values and captured values known to this run, for redaction.
    pub known_values: BTreeSet<String>,
    pub dry_run: bool,
    /// Resolved response body limit (CLI override > config > default).
    pub body_limit: BodyLimit,
    /// Non-fatal notices, such as dependency expansion adding potentially mutating requests.
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum RunFailure {
    Config(String),
    Parse(ParseError),
}

impl std::fmt::Display for RunFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunFailure::Config(msg) => write!(f, "{msg}"),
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

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub dry_run: bool,
    pub fail_fast: bool,
    /// Fail 4xx/5xx responses of requests that have no assertions.
    pub fail_on_status: bool,
    /// Maximum concurrent independent requests (default 1).
    pub jobs: u64,
    pub timeout_secs: u64,
    /// Working directory; secret store root is `<root>/.suzi/secrets.local.toml`.
    pub root: PathBuf,
    /// Optional PEM CA certificate bundle trusted for HTTPS requests.
    pub cacert: Option<PathBuf>,
    /// Optional dotenv-style file supplying plain variables and `SUZI_SECRET_*` values for this run.
    pub env_file: Option<PathBuf>,
    /// Record completed HTTP responses as JSON fixtures under this directory.
    pub record: Option<PathBuf>,
    /// Replay saved response fixtures from this directory without network calls.
    pub replay: Option<PathBuf>,
    /// Explicit project config path from `--config`; None loads `<root>/suzi.toml` if present.
    pub config: Option<PathBuf>,
    /// Search parent directories for `suzi.toml` when no explicit config is set (opt-in).
    pub discover_config: bool,
    /// Selected `[environments.<NAME>]` from `--env`.
    pub env: Option<String>,
    /// CLI timeout override; precedes config and `timeout_secs`.
    pub timeout_override: Option<u64>,
    /// CLI body-limit override; precedes config and the 4096-byte default.
    pub body_limit_override: Option<BodyLimit>,
    /// CLI env-file override; precedes config and `env_file`.
    pub env_file_override: Option<PathBuf>,
    /// CLI cacert override; precedes config and `cacert`.
    pub cacert_override: Option<PathBuf>,
    /// CLI client certificate override; must be paired with `client_key_override`.
    pub client_cert_override: Option<PathBuf>,
    /// CLI client private key override; must be paired with `client_cert_override`.
    pub client_key_override: Option<PathBuf>,
    /// Only run requests matching any of these tags; empty means no tag filter.
    pub tags: Vec<String>,
    /// Only run requests matching any of these names; empty means no name filter.
    pub request_names: Vec<String>,
    /// Only run requests matching any of these exact file/index targets; empty means no target filter.
    pub request_targets: Vec<RequestTarget>,
    /// Print OAuth authorization URLs without launching a browser.
    pub no_browser: bool,
    /// Allow interactive browser OAuth flows to wait for a callback.
    pub allow_interactive_oauth: bool,
    /// Seconds to wait for the browser OAuth callback.
    pub oauth_login_timeout_secs: u64,
    /// Explicit session name from `--session`; precedes `[defaults] session`.
    pub session_override: Option<String>,
    /// Reject live non-GET requests and `@download` writes unless explicitly allowed (MCP safety guard).
    pub mutation_guard: bool,
    /// Keep caller-supplied paths and `@download` destinations inside `root` (MCP safety guard).
    pub confine_paths_to_root: bool,
    /// Include earlier same-file capture producers required by selected requests, transitively.
    pub with_deps: bool,
    /// Auto-stream recognized `text/event-stream` and `application/x-ndjson` live responses.
    pub stream: bool,
    /// Optional callback receiving redacted stream events incrementally.
    pub stream_sink: Option<StreamSink>,
    /// Literal variable overrides from `--var`; they replace same-named file variables, and only
    /// captures take precedence over them.
    pub var_overrides: BTreeMap<String, String>,
    /// `.http` source used instead of reading the listed files from disk (stdin or inline MCP source).
    pub inline_source: Option<String>,
    /// Search hidden, dependency, and gitignored folders too when running a directory.
    pub no_ignore: bool,
}

impl RunOptions {
    pub fn new(root: PathBuf) -> Self {
        Self {
            dry_run: false,
            fail_fast: false,
            fail_on_status: false,
            jobs: 1,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            root,
            cacert: None,
            env_file: None,
            record: None,
            replay: None,
            config: None,
            discover_config: false,
            env: None,
            timeout_override: None,
            body_limit_override: None,
            env_file_override: None,
            cacert_override: None,
            client_cert_override: None,
            client_key_override: None,
            tags: Vec::new(),
            request_names: Vec::new(),
            request_targets: Vec::new(),
            no_browser: false,
            allow_interactive_oauth: true,
            oauth_login_timeout_secs: DEFAULT_OAUTH_LOGIN_TIMEOUT_SECS,
            session_override: None,
            mutation_guard: false,
            confine_paths_to_root: false,
            with_deps: false,
            stream: false,
            stream_sink: None,
            var_overrides: BTreeMap::new(),
            inline_source: None,
            no_ignore: false,
        }
    }
}

/// Display name for requests supplied through stdin or MCP `source`.
pub const INLINE_FILE_NAME: &str = "stdin.http";

/// Parse one `NAME=VALUE` override. Errors never echo the value.
pub fn parse_var_override(raw: &str) -> Result<(String, String), String> {
    let (name, value) = raw
        .split_once('=')
        .ok_or_else(|| "expected NAME=VALUE".to_string())?;
    validate_var_name(name)?;
    Ok((name.to_string(), value.to_string()))
}

pub fn validate_var_name(name: &str) -> Result<(), String> {
    if crate::parser::is_valid_ident(name) {
        Ok(())
    } else {
        Err("variable name must match [A-Za-z_][A-Za-z0-9_]*".to_string())
    }
}

/// Run `.http` source held in `options.inline_source`; relative file directives resolve from the root.
pub fn run_inline(
    options: &RunOptions,
    is_cancelled: impl Fn() -> bool + Sync,
) -> Result<RunOutput, RunFailure> {
    let path = options.root.join(INLINE_FILE_NAME);
    run_file_groups_with_cancel(
        vec![(INLINE_FILE_NAME.to_string(), path)],
        options,
        is_cancelled,
    )
}

/// Exact 1-based request identity within a parsed `.http` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTarget {
    pub file: String,
    pub index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedRequest {
    pub file: String,
    pub name: String,
    pub method: String,
    pub url: String,
    pub tags: Vec<String>,
}

/// A request matches when it satisfies every supplied filter; within each filter list, any match works.
pub fn selection_matches(request: &Request, tags: &[String], request_names: &[String]) -> bool {
    let tag_ok = tags.is_empty() || request.tags.iter().any(|tag| tags.contains(tag));
    let name_ok = request_names.is_empty() || request_names.contains(&request.name);
    tag_ok && name_ok
}

fn selection_description(
    tags: &[String],
    request_names: &[String],
    request_targets: &[RequestTarget],
) -> String {
    let mut parts: Vec<String> = tags.iter().map(|tag| format!("--tag `{tag}`")).collect();
    parts.extend(
        request_names
            .iter()
            .map(|name| format!("--request `{name}`")),
    );
    parts.extend(
        request_targets
            .iter()
            .map(|target| format!("target `{}#{}`", target.file, target.index)),
    );
    parts.join(", ")
}

fn expand_file_dependencies(
    parsed_files: &[RequestFile],
    file_idx: usize,
    selected: &BTreeSet<usize>,
) -> Result<BTreeSet<usize>, String> {
    let file = &parsed_files[file_idx];
    let mut needed = selected.clone();
    let mut processed = BTreeSet::new();
    let mut queue: std::collections::VecDeque<usize> = selected.iter().copied().collect();
    while let Some(index) = queue.pop_front() {
        if !processed.insert(index) {
            continue;
        }
        let request = &file.requests[index - 1];
        for name in request_requires(request, &file.file_vars) {
            let providers: Vec<usize> = file
                .requests
                .iter()
                .enumerate()
                .filter_map(|(offset, candidate)| {
                    request_provides(candidate)
                        .contains(&name)
                        .then_some(offset + 1)
                })
                .collect();
            if let Some(&earlier) = providers.iter().filter(|provider| **provider < index).max() {
                if needed.insert(earlier) {
                    queue.push_back(earlier);
                }
                continue;
            }
            if providers.contains(&index) {
                return Err(format!(
                    "cannot resolve dependency `{{{{{name}}}}}` for request `{}` (#{index}) in `{}`: a request cannot consume a capture it produces itself (cycle); fix the dependency",
                    request.name, file.path
                ));
            }
            if let Some(&later) = providers.first() {
                let producer = &file.requests[later - 1];
                return Err(format!(
                    "cannot resolve dependency `{{{{{name}}}}}` for request `{}` (#{index}) in `{}`: capture producer `{}` (#{later}) only occurs later in the file (dependency ordering conflict or cycle); --with-deps only prepends earlier requests — reorder the requests so the producer runs first",
                    request.name, file.path, producer.name
                ));
            }
            for (other_idx, other) in parsed_files.iter().enumerate() {
                if other_idx == file_idx {
                    continue;
                }
                for (offset, candidate) in other.requests.iter().enumerate() {
                    if request_provides(candidate).contains(&name) {
                        return Err(format!(
                            "cannot resolve dependency `{{{{{name}}}}}` for request `{}` (#{index}) in `{}`: it is captured by `{}` (#{}) in another file `{}`; dependency captures do not cross file boundaries and --with-deps only pulls earlier requests from the same file — run the producing request explicitly or move it before this request in the same file",
                            request.name,
                            file.path,
                            candidate.name,
                            offset + 1,
                            other.path
                        ));
                    }
                }
            }
            // No capture producer anywhere: treat it as an external environment/config variable.
        }
    }
    Ok(needed)
}

fn select_requests(
    parsed_files: &mut [RequestFile],
    options: &RunOptions,
) -> Result<Vec<String>, RunFailure> {
    let filters_active = !options.tags.is_empty()
        || !options.request_names.is_empty()
        || !options.request_targets.is_empty();
    if !filters_active {
        return Ok(Vec::new());
    }
    let selected: Vec<BTreeSet<usize>> = parsed_files
        .iter()
        .map(|file| {
            file.requests
                .iter()
                .enumerate()
                .filter_map(|(offset, request)| {
                    let index = offset + 1;
                    let target_ok = options.request_targets.is_empty()
                        || options
                            .request_targets
                            .iter()
                            .any(|target| target.file == file.path && target.index == index);
                    (target_ok && selection_matches(request, &options.tags, &options.request_names))
                        .then_some(index)
                })
                .collect()
        })
        .collect();
    let total: usize = selected.iter().map(BTreeSet::len).sum();
    if total == 0 {
        return Err(RunFailure::Config(format!(
            "no requests match selection: {}",
            selection_description(
                &options.tags,
                &options.request_names,
                &options.request_targets
            )
        )));
    }
    let mut expanded = selected.clone();
    let mut warnings = Vec::new();
    if options.with_deps {
        for file_idx in 0..parsed_files.len() {
            expanded[file_idx] =
                expand_file_dependencies(parsed_files, file_idx, &selected[file_idx])
                    .map_err(RunFailure::Config)?;
        }
        for (file_idx, file) in parsed_files.iter().enumerate() {
            for index in expanded[file_idx].difference(&selected[file_idx]) {
                let request = &file.requests[index - 1];
                if let Some(reason) = mutation_reason(request) {
                    warnings.push(format!(
                        "dependency expansion added potentially mutating request `{}` ({reason}) in `{}`",
                        request.name, file.path
                    ));
                }
            }
        }
    }
    for (file_idx, file) in parsed_files.iter_mut().enumerate() {
        let needed = &expanded[file_idx];
        let mut index = 0;
        file.requests.retain(|_| {
            index += 1;
            needed.contains(&index)
        });
    }
    Ok(warnings)
}

fn visit_selected(
    path: &Path,
    tags: &[String],
    request_names: &[String],
    no_ignore: bool,
    mut visit: impl FnMut(&str, usize, &BTreeMap<String, String>, &Request),
) -> Result<(), RunFailure> {
    let sources = if path == Path::new("-") {
        vec![(INLINE_FILE_NAME.to_string(), None)]
    } else {
        collect_http_files_with(path, no_ignore)?
            .into_iter()
            .map(|path| (normalize_display_path(&path), Some(path)))
            .collect()
    };
    for (display, path) in sources {
        let content = match path {
            Some(path) => fs::read_to_string(&path),
            None => std::io::read_to_string(std::io::stdin().lock()),
        }
        .map_err(|e| RunFailure::Config(format!("failed to read `{display}`: {e}")))?;
        let file = crate::parser::parse_str(&display, &content)?;
        for (offset, request) in file.requests.iter().enumerate() {
            if selection_matches(request, tags, request_names) {
                visit(&display, offset + 1, &file.file_vars, request);
            }
        }
    }
    Ok(())
}

/// List matching requests without resolving variables or sending HTTP.
pub fn list_path(
    path: &Path,
    tags: &[String],
    request_names: &[String],
    no_ignore: bool,
) -> Result<Vec<ListedRequest>, RunFailure> {
    let mut out = Vec::new();
    visit_selected(
        path,
        tags,
        request_names,
        no_ignore,
        |display, _, _, request| {
            out.push(ListedRequest {
                file: display.to_string(),
                name: request.name.clone(),
                method: request.method.clone(),
                url: crate::vars::mask_secret_refs(&request.url_template),
                tags: request.tags.clone(),
            });
        },
    )?;
    Ok(out)
}

/// List matching requests with masked structured metadata; never resolves or prints secret values.
pub fn list_detailed_path(
    path: &Path,
    tags: &[String],
    request_names: &[String],
    no_ignore: bool,
) -> Result<Value, RunFailure> {
    let mut out = Vec::new();
    visit_selected(
        path,
        tags,
        request_names,
        no_ignore,
        |display, index, file_vars, request| {
            out.push(request_detail(display, index, file_vars, request));
        },
    )?;
    Ok(Value::Array(out))
}

fn masked(input: &str) -> String {
    crate::vars::mask_secret_refs(input)
}

fn sensitive_optional(value: &Option<String>) -> Value {
    if value.is_some() {
        Value::String("***".to_string())
    } else {
        Value::Null
    }
}

fn auth_detail(auth: &AuthDirective) -> Value {
    json!({
        "scheme": "basic",
        "user": masked(&auth.user),
        "password": "***",
    })
}

fn oauth_detail(oauth: &OAuthDirective) -> Value {
    match &oauth.grant {
        OAuthGrant::ClientCredentials {
            client_id, scope, ..
        } => json!({
            "flow": "client_credentials",
            "token_url": masked(&oauth.token_url),
            "client_id": masked(client_id),
            "client_secret": "***",
            "scope": scope.as_deref().map(masked),
        }),
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            scope,
            ..
        } => json!({
            "flow": "refresh_token",
            "token_url": masked(&oauth.token_url),
            "client_id": masked(client_id),
            "client_secret": sensitive_optional(client_secret),
            "refresh_token": "***",
            "scope": scope.as_deref().map(masked),
        }),
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            redirect_uri,
            code_verifier,
            scope,
            ..
        } => json!({
            "flow": "authorization_code",
            "token_url": masked(&oauth.token_url),
            "client_id": masked(client_id),
            "client_secret": sensitive_optional(client_secret),
            "code": "***",
            "redirect_uri": masked(redirect_uri),
            "code_verifier": sensitive_optional(code_verifier),
            "scope": scope.as_deref().map(masked),
        }),
        OAuthGrant::Browser {
            authorize_url,
            client_id,
            client_secret,
            scope,
        } => json!({
            "flow": "browser",
            "token_url": masked(&oauth.token_url),
            "authorize_url": masked(authorize_url),
            "client_id": masked(client_id),
            "client_secret": sensitive_optional(client_secret),
            "scope": scope.as_deref().map(masked),
        }),
    }
}

fn capture_detail(capture: &Capture) -> Value {
    let (kind, expr) = match &capture.source {
        CaptureSource::Status => ("status", None),
        CaptureSource::BodyRegex(regex) => ("body_regex", Some(masked(regex.pattern()))),
        CaptureSource::Jsonpath(expr) => ("jsonpath", Some(masked(expr))),
        CaptureSource::Header(name) => ("header", Some(masked(name))),
    };
    json!({"name": capture.name, "kind": kind, "expr": expr})
}

/// Call `visit` with every template-bearing string in a request, including directives.
fn for_each_request_template<'a>(request: &'a Request, mut visit: impl FnMut(&'a str)) {
    visit(&request.url_template);
    for (_, value) in &request.headers {
        visit(value);
    }
    if let Some(body) = &request.body {
        visit(body);
    }
    if let Some(auth) = &request.directives.auth {
        visit(&auth.user);
        visit(&auth.password);
    }
    if let Some(oauth) = &request.directives.oauth {
        visit(&oauth.token_url);
        match &oauth.grant {
            OAuthGrant::ClientCredentials {
                client_id,
                client_secret,
                scope,
            } => {
                visit(client_id);
                visit(client_secret);
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
            OAuthGrant::RefreshToken {
                client_id,
                client_secret,
                refresh_token,
                scope,
            } => {
                visit(client_id);
                visit(refresh_token);
                if let Some(value) = client_secret {
                    visit(value);
                }
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
            OAuthGrant::AuthorizationCode {
                client_id,
                client_secret,
                code,
                redirect_uri,
                code_verifier,
                scope,
            } => {
                visit(client_id);
                visit(code);
                visit(redirect_uri);
                if let Some(value) = client_secret {
                    visit(value);
                }
                if let Some(value) = code_verifier {
                    visit(value);
                }
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
            OAuthGrant::Browser {
                authorize_url,
                client_id,
                client_secret,
                scope,
            } => {
                visit(authorize_url);
                visit(client_id);
                if let Some(value) = client_secret {
                    visit(value);
                }
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
        }
    }
    if let Some(variables) = &request.directives.graphql_variables {
        visit(variables);
    }
    if let Some(operation) = &request.directives.graphql_operation {
        visit(operation);
    }
    for part in &request.directives.form {
        if let FormPart::Field { value, .. } = part {
            visit(value);
        }
    }
}

/// Plain variable names a request needs from earlier captures or the environment.
pub fn request_requires(request: &Request, file_vars: &BTreeMap<String, String>) -> Vec<String> {
    let mut requires = BTreeSet::new();
    for_each_request_template(request, |input| {
        for (name, secret) in crate::vars::template_refs(input) {
            if !secret && !name.starts_with('$') && !file_vars.contains_key(&name) {
                requires.insert(name);
            }
        }
    });
    requires.into_iter().collect()
}

/// Capture names a request produces for later requests in the same file.
pub fn request_provides(request: &Request) -> Vec<String> {
    request
        .directives
        .captures
        .iter()
        .map(|capture| capture.name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn has_authorization_header(request: &Request) -> bool {
    request
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
}

fn mutation_reason(request: &Request) -> Option<String> {
    if !request.method.eq_ignore_ascii_case("GET") {
        return Some(format!("method {}", request.method));
    }
    if request.directives.download.is_some() {
        return Some("@download".to_string());
    }
    if request.directives.oauth.is_some() && !has_authorization_header(request) {
        return Some("OAuth token exchange".to_string());
    }
    None
}

/// Build the masked metadata document for one request; `index` is 1-based within `file`.
pub fn request_detail(
    file: &str,
    index: usize,
    file_vars: &BTreeMap<String, String>,
    request: &Request,
) -> Value {
    let directives = &request.directives;
    let mut required = BTreeSet::new();
    for_each_request_template(request, |input| {
        for (name, secret) in crate::vars::template_refs(input) {
            required.insert((name, secret));
        }
    });

    let mut provided = BTreeSet::new();
    for name in file_vars.keys() {
        provided.insert((name.clone(), "file"));
    }
    for capture in &directives.captures {
        provided.insert((capture.name.clone(), "capture"));
    }
    let requires = request_requires(request, file_vars);
    let provides = request_provides(request);

    let headers: Vec<Value> = request
        .headers
        .iter()
        .map(|(name, value)| json!({"name": masked(name), "value": masked(value)}))
        .collect();
    let assertions: Vec<Value> = directives
        .assertions
        .iter()
        .map(|assertion| json!({"expr": masked(&assertion.expr)}))
        .collect();
    let captures: Vec<Value> = directives.captures.iter().map(capture_detail).collect();
    let form: Vec<Value> = directives
        .form
        .iter()
        .map(|part| match part {
            FormPart::Field { name, value } => {
                json!({"kind": "field", "name": name, "value": masked(value)})
            }
            FormPart::File { name, path } => {
                json!({"kind": "file", "name": name, "path": masked(path)})
            }
        })
        .collect();

    let content_type_json = request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && value.to_ascii_lowercase().contains("json")
    });
    let body_type = if directives.body_file.is_some() {
        "body_file"
    } else if !directives.form.is_empty() {
        "form"
    } else if directives.graphql {
        "graphql"
    } else if let Some(body) = &request.body {
        if content_type_json || serde_json::from_str::<Value>(body).is_ok() {
            "json"
        } else {
            "text"
        }
    } else {
        "none"
    };

    let mutating = mutation_reason(request).is_some();

    json!({
        "file": file,
        "index": index,
        "name": request.name,
        "method": request.method,
        "url": masked(&request.url_template),
        "tags": request.tags,
        "headers": headers,
        "body_type": body_type,
        "body_template": request.body.as_deref().map(masked),
        "required_variables": required
            .into_iter()
            .map(|(name, secret)| json!({"name": name, "secret": secret}))
            .collect::<Vec<_>>(),
        "provided_variables": provided
            .into_iter()
            .map(|(name, source)| json!({"name": name, "source": source}))
            .collect::<Vec<_>>(),
        "requires": requires,
        "provides": provides,
        "assertions": assertions,
        "captures": captures,
        "auth": directives.auth.as_ref().map(auth_detail),
        "oauth": directives.oauth.as_ref().map(oauth_detail),
        "graphql": if directives.graphql {
            json!({
                "variables": directives.graphql_variables.as_deref().map(masked),
                "operation": directives.graphql_operation.as_deref().map(masked),
            })
        } else {
            Value::Null
        },
        "form": form,
        "download": directives.download.as_deref().map(masked),
        "stream": directives.stream,
        "body_file": directives.body_file.as_deref().map(masked),
        "timeout": directives.timeout,
        "redirects": directives.redirects,
        "retry": directives.retry.as_ref().map(|retry| json!({
            "attempts": retry.attempts,
            "delay_ms": retry.delay_ms,
            "backoff": retry.backoff,
        })),
        "poll": directives.poll.as_ref().map(|poll| json!({
            "attempts": poll.attempts,
            "interval_ms": poll.interval_ms,
        })),
        "mutating": mutating,
    })
}

pub fn normalize_display_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    #[cfg(windows)]
    let s = s.replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

/// Resolve the `<path>` argument into the list of `.http` files to run, sorted. Directories are
/// searched with the default skip rules (see [`find_http_files`]).
pub fn collect_http_files(path: &Path) -> Result<Vec<PathBuf>, RunFailure> {
    collect_http_files_with(path, false)
}

/// Like [`collect_http_files`]; `no_ignore` also searches hidden, dependency, and ignored folders.
pub fn collect_http_files_with(path: &Path, no_ignore: bool) -> Result<Vec<PathBuf>, RunFailure> {
    let files = find_http_files(path, no_ignore)?;
    if files.is_empty() {
        let mut message = format!(
            "no .http files found in directory `{}`",
            normalize_display_path(path)
        );
        if !no_ignore && find_http_files(path, true).is_ok_and(|skipped| !skipped.is_empty()) {
            message.push_str(
                "; files in hidden, node_modules, target, or gitignored paths were skipped (name one directly, or pass --no-ignore to `run` or `list`)",
            );
        }
        return Err(RunFailure::Config(message));
    }
    Ok(files)
}

/// `.http` files at or under `path`, sorted and without symlink duplicates; may be empty.
///
/// Below a directory, hidden folders, `node_modules`, `target`, and (inside a git repository)
/// `.gitignore` matches are skipped unless `no_ignore`. The rules never apply to `path` itself, so
/// an explicitly named file or folder is always used. Only `.gitignore` files count, not a user's
/// global or `.git/info/exclude` rules, so every checkout finds the same files.
pub fn find_http_files(path: &Path, no_ignore: bool) -> Result<Vec<PathBuf>, RunFailure> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        return Err(RunFailure::Config(format!(
            "path not found: `{}`",
            normalize_display_path(path)
        )));
    }
    let mut walk = ignore::WalkBuilder::new(path);
    walk.standard_filters(false)
        .follow_links(false)
        .git_ignore(!no_ignore)
        .parents(!no_ignore);
    if !no_ignore {
        walk.filter_entry(|entry| {
            let is_dir = entry.file_type().is_some_and(|kind| kind.is_dir());
            entry.depth() == 0 || !is_dir || !is_skipped_dir_name(entry.file_name())
        });
    }
    let mut files = Vec::new();
    for entry in walk.build() {
        let entry = entry.map_err(|e| {
            let reason = e
                .io_error()
                .map_or_else(|| e.to_string(), |io| io.to_string());
            RunFailure::Config(format!(
                "failed to read directory `{}`: {reason}",
                normalize_display_path(path)
            ))
        })?;
        let candidate = entry.path();
        if candidate.extension().and_then(|e| e.to_str()) == Some("http") && candidate.is_file() {
            files.push(entry.into_path());
        }
    }
    files.sort_by_key(|p| normalize_display_path(p));
    let mut seen = std::collections::HashSet::new();
    files.retain(|p| {
        let key = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        seen.insert(key)
    });
    Ok(files)
}

fn is_skipped_dir_name(name: &std::ffi::OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b".") || name == "node_modules" || name == "target"
}

/// Run a file or directory path.
pub fn run_path(path: &Path, options: &RunOptions) -> Result<RunOutput, RunFailure> {
    let paths = collect_http_files_with(path, options.no_ignore)?;
    let files: Vec<(String, PathBuf)> = paths
        .into_iter()
        .map(|p| {
            let display = normalize_display_path(&p);
            (display, p)
        })
        .collect();
    run_file_groups(files, options)
}

struct ExecutionContext<'a> {
    options: &'a RunOptions,
    store: &'a BTreeMap<String, String>,
    config_vars: &'a BTreeMap<String, String>,
    env_file: &'a BTreeMap<String, String>,
    keyring_root: Option<&'a Path>,
    timeout_secs: u64,
    cacerts: &'a [reqwest::Certificate],
    client_identity: Option<&'a ClientIdentity>,
    record_fixtures: bool,
    replay_dir: Option<&'a Path>,
    confine: bool,
    stream_sink: Option<&'a StreamSink>,
    is_cancelled: &'a (dyn Fn() -> bool + Sync),
}

struct RequestState {
    captures: BTreeMap<String, String>,
    known_values: BTreeSet<String>,
    token_cache: BTreeMap<String, CachedOAuthToken>,
    cookie_jar: Arc<crate::session::SessionCookieJar>,
    clients: BTreeMap<u8, reqwest::blocking::Client>,
}

impl RequestState {
    fn isolated(known_values: BTreeSet<String>) -> Self {
        Self {
            captures: BTreeMap::new(),
            known_values,
            token_cache: BTreeMap::new(),
            cookie_jar: Arc::new(crate::session::SessionCookieJar::new()),
            clients: BTreeMap::new(),
        }
    }

    /// Forget everything the previous request learned, keeping only its open connections.
    fn reset(&mut self, known_values: BTreeSet<String>) {
        self.captures.clear();
        self.token_cache.clear();
        self.cookie_jar.clear();
        self.known_values = known_values;
    }
}

fn ensure_client(
    clients: &mut BTreeMap<u8, reqwest::blocking::Client>,
    redirect_limit: u8,
    timeout_secs: u64,
    cacerts: &[reqwest::Certificate],
    client_identity: Option<&ClientIdentity>,
    cookie_jar: &Arc<crate::session::SessionCookieJar>,
) -> Result<(), RunFailure> {
    if let std::collections::btree_map::Entry::Vacant(entry) = clients.entry(redirect_limit) {
        let client = build_client(
            timeout_secs,
            cacerts,
            client_identity,
            redirect_limit,
            cookie_jar,
        )?;
        entry.insert(client);
    }
    Ok(())
}
type ExecutedRequest = (RequestResult, Option<Vec<u8>>, Vec<String>);

#[allow(clippy::too_many_arguments)]
fn fixture_from_result(
    request: &Request,
    result: &RequestResult,
    raw_body: Option<&[u8]>,
    recorded_auth_values: &[String],
    record_fixtures: bool,
) -> Option<Fixture> {
    if !record_fixtures {
        return None;
    }
    let response = result.response.as_ref()?;
    let raw = raw_body?;
    let sanitized_raw;
    let raw = if recorded_auth_values.is_empty() {
        raw
    } else {
        sanitized_raw = sanitize_fixture_bytes(raw, recorded_auth_values);
        &sanitized_raw
    };
    let needs_base64 = request.directives.download.is_some() || std::str::from_utf8(raw).is_err();
    let (body, body_base64) = if needs_base64 {
        (String::new(), Some(STANDARD.encode(raw)))
    } else {
        (String::from_utf8_lossy(raw).into_owned(), None)
    };
    let mut fixture = Fixture {
        file: result.file.clone(),
        name: result.name.clone(),
        method: result.method.clone(),
        url: result.url.clone(),
        status: response.status,
        headers: response.headers.clone(),
        body,
        body_base64,
    };
    if !recorded_auth_values.is_empty() {
        let redactor = Redactor::new(recorded_auth_values.iter().cloned());
        fixture.url = redactor.redact(&fixture.url);
        for value in fixture.headers.values_mut() {
            *value = redactor.redact(value);
        }
    }
    Some(fixture)
}

/// Flag a response nobody asserted on, and fail it on 4xx/5xx when the caller opted in.
fn mark_unasserted(result: &mut RequestResult, request: &Request, fail_on_status: bool) {
    let Some(response) = &result.response else {
        return;
    };
    result.unasserted = request.directives.assertions.is_empty();
    if fail_on_status && result.unasserted && result.error.is_none() && response.status >= 400 {
        result.error = Some(format!(
            "unexpected status {} (fail-on-status is set and the request has no assertions)",
            response.status
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_request(
    ctx: &ExecutionContext<'_>,
    file: &RequestFile,
    request: &Request,
    state: &mut RequestState,
) -> Result<ExecutedRequest, RunFailure> {
    let options = ctx.options;
    let mut recorded_auth_values: Vec<String> = Vec::new();
    let (mut result, raw_body) = if let Some(replay_dir) = ctx.replay_dir {
        let (resolved, fatal) = {
            let vars = Vars::new(&state.captures, &file.file_vars, ctx.store)
                .with_config_vars(ctx.config_vars)
                .with_env_file(ctx.env_file);
            let vars = match ctx.keyring_root {
                Some(root) => vars.with_keyring_root(root),
                None => vars,
            };
            let resolved = resolve_request(
                request,
                &file.base_dir,
                &vars,
                &mut state.known_values,
                BodyMode::Replay,
            );
            (resolved, vars.fatal_error())
        };
        if let Some(message) = fatal {
            return Err(RunFailure::Config(message));
        }
        match resolved {
            Ok(resolved) => (
                replay_response(
                    file,
                    request,
                    resolved,
                    replay_dir,
                    &mut state.captures,
                    &mut state.known_values,
                ),
                None,
            ),
            Err((err, url)) => (failure_result(&file.path, request, url, err), None),
        }
    } else if options.dry_run {
        let (result, fatal) = {
            let vars = Vars::new(&state.captures, &file.file_vars, ctx.store)
                .with_config_vars(ctx.config_vars)
                .with_env_file(ctx.env_file);
            let vars = match ctx.keyring_root {
                Some(root) => vars.with_keyring_root(root),
                None => vars,
            };
            let result = run_dry(file, request, &vars, &mut state.known_values);
            (result, vars.fatal_error())
        };
        if let Some(message) = fatal {
            return Err(RunFailure::Config(message));
        }
        (result, None)
    } else {
        let (prepared, fatal) = {
            let vars = Vars::new(&state.captures, &file.file_vars, ctx.store)
                .with_config_vars(ctx.config_vars)
                .with_env_file(ctx.env_file);
            let vars = match ctx.keyring_root {
                Some(root) => vars.with_keyring_root(root),
                None => vars,
            };
            let prepared = match resolve_request(
                request,
                &file.base_dir,
                &vars,
                &mut state.known_values,
                BodyMode::Live,
            ) {
                Ok(mut resolved) => {
                    let oauth_result = match request.directives.oauth.as_ref() {
                        Some(oauth) => {
                            ensure_client(
                                &mut state.clients,
                                DEFAULT_REDIRECTS,
                                ctx.timeout_secs,
                                ctx.cacerts,
                                ctx.client_identity,
                                &state.cookie_jar,
                            )?;
                            let oauth_client = state
                                .clients
                                .get(&DEFAULT_REDIRECTS)
                                .expect("default redirect client built");
                            apply_oauth(
                                oauth,
                                &mut resolved,
                                &vars,
                                oauth_client,
                                request.directives.timeout.map(Duration::from_secs),
                                &mut state.token_cache,
                                &mut state.known_values,
                                options.no_browser,
                                options.oauth_login_timeout_secs,
                            )
                        }
                        None => Ok(None),
                    };
                    match oauth_result {
                        Ok(oauth) => Ok((resolved, oauth)),
                        Err(err) => Err((err, resolved.url)),
                    }
                }
                Err(err) => Err(err),
            };
            (prepared, vars.fatal_error())
        };
        if let Some(message) = fatal {
            return Err(RunFailure::Config(message));
        }
        match prepared {
            Ok((resolved, oauth)) => {
                recorded_auth_values = resolved.auth_values.clone();
                let redirect_limit = request.directives.redirects.unwrap_or(DEFAULT_REDIRECTS);
                ensure_client(
                    &mut state.clients,
                    DEFAULT_REDIRECTS,
                    ctx.timeout_secs,
                    ctx.cacerts,
                    ctx.client_identity,
                    &state.cookie_jar,
                )?;
                ensure_client(
                    &mut state.clients,
                    redirect_limit,
                    ctx.timeout_secs,
                    ctx.cacerts,
                    ctx.client_identity,
                    &state.cookie_jar,
                )?;
                let target_client = state
                    .clients
                    .get(&redirect_limit)
                    .expect("redirect client built");
                let oauth_client = state
                    .clients
                    .get(&DEFAULT_REDIRECTS)
                    .expect("default redirect client built");
                let stream_mode = if request.directives.download.is_some() {
                    StreamMode::Off
                } else if request.directives.stream {
                    StreamMode::Required
                } else if options.stream {
                    StreamMode::Auto
                } else {
                    StreamMode::Off
                };
                run_live_resolved(
                    file,
                    request,
                    resolved,
                    target_client,
                    oauth_client,
                    oauth,
                    &state.cookie_jar,
                    &mut state.token_cache,
                    &mut state.captures,
                    &mut state.known_values,
                    &options.root,
                    ctx.record_fixtures,
                    ctx.confine,
                    stream_mode,
                    ctx.stream_sink,
                    ctx.is_cancelled,
                )?
            }
            Err((err, url)) => (failure_result(&file.path, request, url, err), None),
        }
    };
    mark_unasserted(&mut result, request, options.fail_on_status);
    Ok((result, raw_body, recorded_auth_values))
}

/// Run `work` for every index in `0..count` on up to `jobs` threads, each taking the next index as
/// soon as it is free, and return the values in index order.
///
/// Each thread also owns an `S`, starting at its default, that `work` can use to carry resources from
/// one index to the next.
///
/// After cancellation, an error, or a panic no further index starts; work already in flight finishes
/// and the error with the lowest index is returned.
fn run_queue<S: Default, T: Send>(
    count: usize,
    jobs: usize,
    is_cancelled: &(dyn Fn() -> bool + Sync),
    work: impl Fn(&mut S, usize) -> Result<T, RunFailure> + Sync,
) -> Result<Vec<T>, RunFailure> {
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let worker = || {
        let mut own = S::default();
        let mut done = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= count {
                break;
            }
            let outcome = if is_cancelled() {
                Err(RunFailure::Config("run cancelled".to_string()))
            } else {
                catch_unwind(AssertUnwindSafe(|| work(&mut own, index))).unwrap_or_else(|_| {
                    Err(RunFailure::Config(
                        "parallel request worker panicked".to_string(),
                    ))
                })
            };
            if outcome.is_err() {
                stop.store(true, Ordering::Relaxed);
            }
            done.push((index, outcome));
        }
        done
    };
    let mut outcomes: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..jobs.min(count)).map(|_| scope.spawn(worker)).collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().expect("worker catches panics"))
            .collect()
    });
    outcomes.sort_unstable_by_key(|(index, _)| *index);
    outcomes.into_iter().map(|(_, outcome)| outcome).collect()
}

/// Run explicit `(display_path, filesystem_path)` groups. Parses every file before any send.
pub fn run_file_groups(
    files: Vec<(String, PathBuf)>,
    options: &RunOptions,
) -> Result<RunOutput, RunFailure> {
    run_file_groups_with_cancel(files, options, || false)
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

pub(crate) fn confine_path_to_root(
    root: &Path,
    path: &Path,
    label: &str,
) -> Result<PathBuf, String> {
    let display = normalize_display_path(path);
    let outside = || format!("{label} `{display}` is outside the server root");
    let canonical_root = fs::canonicalize(root).map_err(|err| {
        format!(
            "failed to resolve server root `{}`: {err}",
            normalize_display_path(root)
        )
    })?;
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canonical_root.join(path)
    };
    let candidate = lexical_normalize_path(&candidate);
    match fs::canonicalize(&candidate) {
        Ok(canonical) => {
            if canonical.starts_with(&canonical_root) {
                Ok(canonical)
            } else {
                Err(outside())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut existing = candidate;
            let mut missing = Vec::new();
            loop {
                match fs::canonicalize(&existing) {
                    Ok(canonical) => {
                        if !canonical.starts_with(&canonical_root) {
                            return Err(outside());
                        }
                        let mut resolved = canonical;
                        for component in missing.iter().rev() {
                            resolved.push(component);
                        }
                        return Ok(resolved);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        let Some(name) = existing.file_name() else {
                            return Err(outside());
                        };
                        missing.push(name.to_os_string());
                        if !existing.pop() {
                            return Err(outside());
                        }
                    }
                    Err(err) => {
                        return Err(format!("failed to resolve {label} `{display}`: {err}"));
                    }
                }
            }
        }
        Err(err) => Err(format!("failed to resolve {label} `{display}`: {err}")),
    }
}

/// Like [`run_file_groups`], checking `is_cancelled` before each live/dry/replay request.
pub fn run_file_groups_with_cancel(
    files: Vec<(String, PathBuf)>,
    options: &RunOptions,
    is_cancelled: impl Fn() -> bool + Sync,
) -> Result<RunOutput, RunFailure> {
    let confine = options.confine_paths_to_root;
    let confine_option = |path: &Path, label: &str| -> Result<PathBuf, RunFailure> {
        if confine {
            confine_path_to_root(&options.root, path, label).map_err(RunFailure::Config)
        } else {
            Ok(path.to_path_buf())
        }
    };
    let config_path = match options.config.as_deref() {
        Some(path) => Some(confine_option(path, "--config")?),
        None => None,
    };
    let config = crate::config::load_with_discovery(
        config_path.as_deref(),
        &options.root,
        options.env.as_deref(),
        options.discover_config,
        confine,
    )
    .map_err(RunFailure::Config)?;
    let record = match options.record.as_deref() {
        Some(dir) => Some(confine_option(dir, "--record")?),
        None => None,
    };
    let replay = match options.replay.as_deref() {
        Some(dir) => Some(confine_option(dir, "--replay")?),
        None => None,
    };
    let secret_backend = config.secret_backend;
    let body_limit = options
        .body_limit_override
        .or(config.body_limit)
        .unwrap_or_default();
    let timeout_secs = options
        .timeout_override
        .or(config.timeout_secs)
        .unwrap_or(options.timeout_secs);
    if timeout_secs == 0 {
        return Err(RunFailure::Config(
            "timeout must be greater than 0 seconds".to_string(),
        ));
    }
    let session_name = options.session_override.clone().or(config.session.clone());
    if let Some(name) = session_name.as_deref()
        && !crate::session::is_valid_name(name)
    {
        return Err(RunFailure::Config(crate::session::invalid_name_message(
            name,
        )));
    }
    let live_session = !options.dry_run && replay.is_none();
    let client_identity_paths = resolve_client_identity_paths(options, &config)?;
    let client_identity_paths = match client_identity_paths {
        Some((cert, key)) => Some((
            confine_option(&cert, "--client-cert")?,
            confine_option(&key, "--client-key")?,
        )),
        None => None,
    };
    if record.is_some() && replay.is_some() {
        return Err(RunFailure::Config(
            "--record and --replay cannot be combined".to_string(),
        ));
    }
    if replay.is_some() && options.dry_run {
        return Err(RunFailure::Config(
            "--replay and --dry-run cannot be combined".to_string(),
        ));
    }
    if let Some(dir) = &replay {
        validate_replay_dir(dir)?;
    }
    let env_file_path = options
        .env_file_override
        .clone()
        .or(config.env_file)
        .or_else(|| options.env_file.clone());
    let env_file = match env_file_path {
        Some(path) => {
            let path = confine_option(&path, "--env-file")?;
            let display = normalize_display_path(&path);
            let content = fs::read_to_string(&path).map_err(|e| {
                RunFailure::Config(format!("failed to read env file `{display}`: {e}"))
            })?;
            crate::vars::parse_env_file(&display, &content).map_err(RunFailure::Config)?
        }
        None => BTreeMap::new(),
    };
    let cacert_path = options
        .cacert_override
        .clone()
        .or(config.cacert)
        .or_else(|| options.cacert.clone());
    let cacert_path = match cacert_path {
        Some(path) => Some(confine_option(&path, "--cacert")?),
        None => None,
    };
    let cacerts = if replay.is_some() {
        Vec::new()
    } else {
        match &cacert_path {
            Some(path) => load_cacerts(path)?,
            None => Vec::new(),
        }
    };
    let client_identity = if replay.is_some() {
        None
    } else {
        match client_identity_paths.as_ref() {
            Some((cert_path, key_path)) => Some(load_client_identity(cert_path, key_path)?),
            None => None,
        }
    };
    let config_vars = config.env_vars;

    // Read and parse all files up front so parse errors abort before any request is sent.
    let mut parsed_files = Vec::with_capacity(files.len());
    for (display, path) in files {
        let content = match &options.inline_source {
            Some(source) => source.clone(),
            None => fs::read_to_string(&path)
                .map_err(|e| RunFailure::Config(format!("failed to read `{display}`: {e}")))?,
        };
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut file = crate::parser::parse_str_at(&display, &base_dir, &content)?;
        file.file_vars.extend(options.var_overrides.clone());
        parsed_files.push(file);
    }

    for file in &parsed_files {
        for request in &file.requests {
            if request.directives.stream && request.directives.download.is_some() {
                return Err(RunFailure::Config(format!(
                    "request `{}` cannot combine @stream with @download",
                    request.name
                )));
            }
        }
    }

    let warnings = select_requests(&mut parsed_files, options)?;

    if options.jobs == 0 {
        return Err(RunFailure::Config(
            "jobs must be greater than 0".to_string(),
        ));
    }
    let parallel = options.jobs > 1 && !options.fail_fast;
    if parallel {
        if session_name.is_some() {
            return Err(RunFailure::Config(
                "--jobs greater than 1 cannot be combined with sessions (`--session` or `[defaults] session`); run sequentially"
                    .to_string(),
            ));
        }
        let mut downloads: Vec<(PathBuf, String, &str, &str)> = Vec::new();
        let mut file_reads: Vec<(PathBuf, &str, &str, &str)> = Vec::new();
        for file in &parsed_files {
            for request in &file.requests {
                if request.directives.oauth.is_some() {
                    return Err(RunFailure::Config(
                        "--jobs greater than 1 cannot run requests with `@oauth`; run sequentially"
                            .to_string(),
                    ));
                }
                if !request.directives.captures.is_empty() {
                    return Err(RunFailure::Config(
                        "--jobs greater than 1 cannot run requests with `@capture` dependencies; run sequentially"
                            .to_string(),
                    ));
                }
                for (raw_path, label) in request
                    .directives
                    .body_file
                    .as_deref()
                    .map(|path| (path, "@body-file"))
                    .into_iter()
                    .chain(
                        request
                            .directives
                            .form
                            .iter()
                            .filter_map(|part| match part {
                                FormPart::File { path, .. } => Some((path.as_str(), "@form-file")),
                                FormPart::Field { .. } => None,
                            }),
                    )
                {
                    let candidate = file.base_dir.join(raw_path);
                    let key = resolved_path_key(&candidate)
                        .map_err(|err| {
                            RunFailure::Config(format!(
                                "--jobs greater than 1: failed to resolve {label} `{raw_path}` in `{}`: {err}",
                                file.path
                            ))
                        })?;
                    file_reads.push((key, raw_path, file.path.as_str(), request.name.as_str()));
                }
                if let Some(raw_path) = request.directives.download.as_deref() {
                    let destination = download_destination(
                        &options.root,
                        raw_path,
                        options.confine_paths_to_root,
                    )
                    .map_err(|err| RunFailure::Config(format!("--jobs greater than 1: {err}")))?;
                    let display = normalize_display_path(&destination);
                    let key = resolved_path_key(&destination).map_err(|err| {
                        RunFailure::Config(format!(
                            "--jobs greater than 1: failed to resolve download destination `{display}`: {err}"
                        ))
                    })?;
                    for (previous_key, previous_display, previous_file, previous_name) in &downloads
                    {
                        if key == *previous_key {
                            return Err(RunFailure::Config(format!(
                                "--jobs greater than 1 cannot run requests with duplicate @download destination `{display}` (`{previous_name}` in `{previous_file}` and `{}` in `{}`); run sequentially",
                                request.name, file.path
                            )));
                        }
                        if key.starts_with(previous_key) || previous_key.starts_with(&key) {
                            return Err(RunFailure::Config(format!(
                                "--jobs greater than 1 cannot run requests with overlapping @download destinations `{previous_display}` (`{previous_name}` in `{previous_file}`) and `{display}` (`{}` in `{}`); run sequentially",
                                request.name, file.path
                            )));
                        }
                    }
                    downloads.push((key, display, file.path.as_str(), request.name.as_str()));
                }
            }
        }
        for (download_key, download_display, download_file, download_name) in &downloads {
            for (read_key, read_path, read_file, read_name) in &file_reads {
                if download_key.starts_with(read_key) || read_key.starts_with(download_key) {
                    return Err(RunFailure::Config(format!(
                        "--jobs greater than 1 cannot run @download destination `{download_display}` (`{download_name}` in `{download_file}`) concurrently with file input `{read_path}` (`{read_name}` in `{read_file}`); run sequentially"
                    )));
                }
            }
        }
    }

    if !options.dry_run && replay.is_none() {
        for file in &parsed_files {
            for request in &file.requests {
                if options.mutation_guard
                    && (!request.method.eq_ignore_ascii_case("GET")
                        || request.directives.download.is_some())
                {
                    let message = if request.method.eq_ignore_ascii_case("GET") {
                        format!(
                            "live request with @download `{}` is blocked; pass allow_mutating=true or use dry_run=true",
                            request.name
                        )
                    } else {
                        format!(
                            "live non-GET request `{}` ({}) is blocked; pass allow_mutating=true or use dry_run=true",
                            request.name, request.method
                        )
                    };
                    return Err(RunFailure::Config(message));
                }
                let has_auth = request
                    .headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("authorization"));
                if !options.allow_interactive_oauth
                    && !has_auth
                    && request
                        .directives
                        .oauth
                        .as_ref()
                        .is_some_and(|oauth| matches!(&oauth.grant, OAuthGrant::Browser { .. }))
                {
                    return Err(RunFailure::Config(
                        "interactive browser OAuth is disabled; pass no_browser=false to allow it"
                            .to_string(),
                    ));
                }
                if options.mutation_guard && !has_auth && request.directives.oauth.is_some() {
                    return Err(RunFailure::Config(format!(
                        "live request with OAuth token exchange `{}` is blocked; pass allow_mutating=true or use dry_run=true",
                        request.name
                    )));
                }
            }
        }
    }

    if record.is_some() || replay.is_some() {
        validate_fixture_keys(&parsed_files)?;
    }
    if let Some(dir) = &record
        && !options.dry_run
    {
        ensure_fixture_dir(dir)?;
    }

    let file_store = match secret_backend {
        crate::config::SecretBackend::File => {
            let store_dir_absent = matches!(
                fs::symlink_metadata(options.root.join(secrets::STORE_DIR)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            );
            if options.dry_run && store_dir_absent {
                Some(BTreeMap::new())
            } else {
                Some(secrets::load_store(&options.root).map_err(RunFailure::Config)?)
            }
        }
        crate::config::SecretBackend::Keyring => None,
    };
    let empty_store = BTreeMap::new();
    let store = file_store.as_ref().unwrap_or(&empty_store);
    let keyring_root =
        (secret_backend == crate::config::SecretBackend::Keyring).then_some(options.root.as_path());
    let replay_dir = replay.as_deref();
    let session_lock = match (&session_name, live_session) {
        (Some(name), true) => {
            Some(crate::session::lock(&options.root, name).map_err(RunFailure::Config)?)
        }
        _ => None,
    };
    let loaded_session = match (&session_name, live_session) {
        (Some(name), true) => {
            Some(crate::session::load(&options.root, name).map_err(RunFailure::Config)?)
        }
        _ => None,
    };
    let cookie_jar = Arc::new(match &loaded_session {
        Some(state) => crate::session::SessionCookieJar::from_cookies(state.cookies.clone()),
        None => crate::session::SessionCookieJar::new(),
    });
    let mut clients: BTreeMap<u8, reqwest::blocking::Client> = BTreeMap::new();
    if options.dry_run || replay_dir.is_some() {
        if options.dry_run && client_identity.is_some() {
            build_client(
                timeout_secs,
                &cacerts,
                client_identity.as_ref(),
                DEFAULT_REDIRECTS,
                &cookie_jar,
            )?;
        }
    } else {
        clients.insert(
            DEFAULT_REDIRECTS,
            build_client(
                timeout_secs,
                &cacerts,
                client_identity.as_ref(),
                DEFAULT_REDIRECTS,
                &cookie_jar,
            )?,
        );
    }

    let captures: BTreeMap<String, String> = BTreeMap::new();
    let mut known_values: BTreeSet<String> = BTreeSet::new();
    let mut token_cache: BTreeMap<String, CachedOAuthToken> = BTreeMap::new();
    if let Some(state) = &loaded_session {
        cookie_jar.add_known_values(&mut known_values);
        for (key, entry) in &state.oauth {
            if !entry.access_token.is_empty() {
                known_values.insert(entry.access_token.clone());
            }
            if let Some(refresh_token) = &entry.refresh_token
                && !refresh_token.is_empty()
            {
                known_values.insert(refresh_token.clone());
            }
            let grant = cached_grant_from_session(&entry.grant);
            match &grant {
                CachedOAuthGrant::ClientCredentials { client_secret, .. } => {
                    if !client_secret.is_empty() {
                        known_values.insert(client_secret.clone());
                    }
                }
                CachedOAuthGrant::Refreshable {
                    client_secret: Some(client_secret),
                    ..
                } => {
                    if !client_secret.is_empty() {
                        known_values.insert(client_secret.clone());
                    }
                }
                CachedOAuthGrant::Refreshable {
                    client_secret: None,
                    ..
                } => {}
            }
            token_cache.insert(
                key.clone(),
                CachedOAuthToken {
                    access_token: entry.access_token.clone(),
                    expires_at: entry.expires_at,
                    refresh_token: entry.refresh_token.clone(),
                    token_url: entry.token_url.clone(),
                    grant,
                },
            );
        }
    }
    let suppress_incremental_stream = parsed_files
        .iter()
        .flat_map(|file| &file.requests)
        .any(|request| !request.directives.captures.is_empty());
    let stream_sink = (!suppress_incremental_stream)
        .then_some(options.stream_sink.as_ref())
        .flatten();
    if (options.stream
        || parsed_files
            .iter()
            .flat_map(|file| &file.requests)
            .any(|request| request.directives.stream))
        && !options.dry_run
        && replay_dir.is_none()
    {
        // Preload secrets referenced anywhere in the selected requests so an early
        // stream event cannot print a value that a later request resolves.
        let empty_captures: BTreeMap<String, String> = BTreeMap::new();
        for file in &parsed_files {
            let vars = Vars::new(&empty_captures, &file.file_vars, store)
                .with_config_vars(&config_vars)
                .with_env_file(&env_file);
            let vars = match keyring_root {
                Some(root) => vars.with_keyring_root(root),
                None => vars,
            };
            for request in &file.requests {
                for_each_request_template(request, |input| {
                    for (start, end) in crate::parser::template_ranges(input) {
                        let expr = &input[start..end];
                        let refs = crate::vars::template_refs(expr);
                        if !refs.iter().any(|(_, secret)| *secret) {
                            continue;
                        }
                        let _ = vars.resolve(expr, &mut known_values);
                        for (name, secret) in refs {
                            if secret {
                                let _ = secrets::resolve_secret_with_backend(
                                    &name,
                                    store,
                                    Some(&env_file),
                                    keyring_root,
                                    &mut known_values,
                                );
                            }
                        }
                    }
                });
            }
        }
    }
    let mut state = RequestState {
        captures,
        known_values,
        token_cache,
        cookie_jar,
        clients,
    };
    let ctx = ExecutionContext {
        options,
        store,
        config_vars: &config_vars,
        env_file: &env_file,
        keyring_root,
        timeout_secs,
        cacerts: &cacerts,
        client_identity: client_identity.as_ref(),
        record_fixtures: record.is_some() && !options.dry_run && replay_dir.is_none(),
        replay_dir,
        confine,
        stream_sink,
        is_cancelled: &is_cancelled,
    };
    let mut results: Vec<RequestResult> = Vec::new();
    let mut fixtures: Vec<Fixture> = Vec::new();
    let mut stopped = false;

    if parallel {
        let jobs = usize::try_from(options.jobs).unwrap_or(usize::MAX);
        let tasks: Vec<(&RequestFile, &Request)> = parsed_files
            .iter()
            .flat_map(|file| file.requests.iter().map(move |request| (file, request)))
            .collect();
        let known_seed = state.known_values.clone();
        // Each worker keeps its clients, and so its connections, between requests; cookies and
        // everything else are reset.
        let outcomes = run_queue(
            tasks.len(),
            jobs,
            &is_cancelled,
            |reuse: &mut Option<RequestState>, index| {
                let (file, request) = tasks[index];
                let mut state = match reuse.take() {
                    Some(mut state) => {
                        state.reset(known_seed.clone());
                        state
                    }
                    None => RequestState::isolated(known_seed.clone()),
                };
                let (result, raw_body, auth_values) =
                    execute_request(&ctx, file, request, &mut state)?;
                let fixture = fixture_from_result(
                    request,
                    &result,
                    raw_body.as_deref(),
                    &auth_values,
                    ctx.record_fixtures,
                );
                let known = std::mem::take(&mut state.known_values);
                // reqwest may still be finishing a timed-out request in the background, where a late
                // Set-Cookie would land in the next request's jar, so only reuse after a response.
                if result.response.is_some() {
                    *reuse = Some(state);
                }
                Ok((result, fixture, known))
            },
        )?;
        for (result, fixture, known) in outcomes {
            state.known_values.extend(known);
            fixtures.extend(fixture);
            results.push(result);
        }
    } else {
        for file in &parsed_files {
            for request in &file.requests {
                if is_cancelled() {
                    return Err(RunFailure::Config("run cancelled".to_string()));
                }
                let (result, raw_body, recorded_auth_values) =
                    execute_request(&ctx, file, request, &mut state)?;
                if let Some(fixture) = fixture_from_result(
                    request,
                    &result,
                    raw_body.as_deref(),
                    &recorded_auth_values,
                    ctx.record_fixtures,
                ) {
                    fixtures.push(fixture);
                }
                let failed = !result.passed();
                results.push(result);
                if options.fail_fast && failed {
                    stopped = true;
                    break;
                }
            }
            if stopped {
                break;
            }
        }
    }

    if let (Some(name), true) = (&session_name, live_session) {
        let oauth = state
            .token_cache
            .iter()
            .map(|(key, entry)| {
                (
                    key.clone(),
                    crate::session::SessionOAuthEntry {
                        access_token: entry.access_token.clone(),
                        expires_at: entry.expires_at,
                        refresh_token: entry.refresh_token.clone(),
                        token_url: entry.token_url.clone(),
                        grant: session_grant_from_cached(&entry.grant),
                    },
                )
            })
            .collect();
        let session_state = crate::session::SessionState {
            oauth,
            cookies: state.cookie_jar.snapshot(),
        };
        crate::session::save(&options.root, name, &session_state).map_err(RunFailure::Config)?;
    }
    drop(session_lock);
    if let (Some(dir), false) = (&record, options.dry_run) {
        write_fixtures(dir, &fixtures)?;
    }

    let total = results.len();
    let passed = results.iter().filter(|r| r.passed()).count();
    let summary = Summary {
        total,
        passed,
        failed: total - passed,
    };

    Ok(RunOutput {
        results,
        summary,
        known_values: state.known_values,
        dry_run: options.dry_run,
        body_limit,
        warnings,
    })
}

fn validate_replay_dir(dir: &Path) -> Result<(), RunFailure> {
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

fn ensure_fixture_dir(dir: &Path) -> Result<(), RunFailure> {
    fs::create_dir_all(dir).map_err(|err| {
        RunFailure::Config(format!(
            "failed to create fixture directory `{}`: {err}",
            normalize_display_path(dir)
        ))
    })
}

fn validate_fixture_keys(parsed_files: &[RequestFile]) -> Result<(), RunFailure> {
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

fn random_temp_suffix() -> std::io::Result<String> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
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
fn preserve_restrictive_mode(temp: &Path, destination: &Path) -> std::io::Result<()> {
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
fn preserve_restrictive_mode(_temp: &Path, _destination: &Path) -> std::io::Result<()> {
    Ok(())
}

fn write_fixtures(dir: &Path, fixtures: &[Fixture]) -> Result<(), RunFailure> {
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

fn replay_response(
    file: &RequestFile,
    request: &Request,
    resolved: ResolvedRequest,
    replay_dir: &Path,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut BTreeSet<String>,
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
    let lossy_body = String::from_utf8_lossy(&raw_body).into_owned();
    for (name, value) in &fixture.headers {
        if name.eq_ignore_ascii_case("set-cookie") {
            add_set_cookie_value(value, known_values);
        }
    }
    let (assertions, capture_error) = evaluate_response(
        fixture.status,
        &lossy_body,
        &fixture.headers,
        0,
        &request.directives,
        captures,
        known_values,
    );
    let download = request
        .directives
        .download
        .as_deref()
        .map(|path| DownloadResult {
            path: normalize_display_path(Path::new(path)),
            bytes: raw_body.len(),
        });
    let body = if download.is_some() {
        String::new()
    } else {
        lossy_body
    };
    RequestResult {
        file: file.path.clone(),
        name: request.name.clone(),
        method: request.method.clone(),
        url: resolved.url,
        status: Some(fixture.status),
        duration_ms: 0,
        assertions,
        error: capture_error,
        response: Some(ResponseResult {
            status: fixture.status,
            headers: fixture.headers,
            body,
            download,
            stream: None,
        }),
        unasserted: false,
        dry_run_request: None,
    }
}

fn load_cacerts(path: &Path) -> Result<Vec<reqwest::Certificate>, RunFailure> {
    let display = normalize_display_path(path);
    let pem = fs::read(path).map_err(|e| {
        RunFailure::Config(format!(
            "failed to read CA certificate bundle `{display}`: {e}"
        ))
    })?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
        RunFailure::Config(format!("invalid CA certificate bundle `{display}`: {e}"))
    })?;
    if certs.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid CA certificate bundle `{display}`: no certificates found"
        )));
    }
    Ok(certs)
}

struct ClientIdentity {
    cert_path: PathBuf,
    key_path: PathBuf,
    identity: reqwest::Identity,
}

fn resolve_client_identity_paths(
    options: &RunOptions,
    config: &crate::config::ConfigSettings,
) -> Result<Option<(PathBuf, PathBuf)>, RunFailure> {
    if options.client_cert_override.is_some() || options.client_key_override.is_some() {
        return match (&options.client_cert_override, &options.client_key_override) {
            (Some(cert), Some(key)) => Ok(Some((cert.clone(), key.clone()))),
            (Some(cert), None) => Err(RunFailure::Config(format!(
                "--client-cert and --client-key must be provided together: missing --client-key for `{}`",
                normalize_display_path(cert)
            ))),
            (None, Some(key)) => Err(RunFailure::Config(format!(
                "--client-cert and --client-key must be provided together: missing --client-cert for `{}`",
                normalize_display_path(key)
            ))),
            (None, None) => unreachable!(),
        };
    }
    match (&config.client_cert, &config.client_key) {
        (Some(cert), Some(key)) => Ok(Some((cert.clone(), key.clone()))),
        (Some(cert), None) => Err(RunFailure::Config(format!(
            "config client_cert and client_key must be set together: missing client_key for `{}`",
            normalize_display_path(cert)
        ))),
        (None, Some(key)) => Err(RunFailure::Config(format!(
            "config client_cert and client_key must be set together: missing client_cert for `{}`",
            normalize_display_path(key)
        ))),
        (None, None) => Ok(None),
    }
}

fn load_client_identity(cert_path: &Path, key_path: &Path) -> Result<ClientIdentity, RunFailure> {
    let cert_display = normalize_display_path(cert_path);
    let key_display = normalize_display_path(key_path);
    let cert_pem = fs::read(cert_path).map_err(|e| {
        RunFailure::Config(format!(
            "failed to read client certificate `{cert_display}`: {e}"
        ))
    })?;
    if cert_pem.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid client certificate `{cert_display}`: file is empty"
        )));
    }
    let key_pem = fs::read(key_path).map_err(|e| {
        RunFailure::Config(format!(
            "failed to read client private key `{key_display}`: {e}"
        ))
    })?;
    if key_pem.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid client private key `{key_display}`: file is empty"
        )));
    }
    let certs = reqwest::Certificate::from_pem_bundle(&cert_pem).map_err(|e| {
        RunFailure::Config(format!("invalid client certificate `{cert_display}`: {e}"))
    })?;
    if certs.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid client certificate `{cert_display}`: no certificates found"
        )));
    }
    let key_text = String::from_utf8_lossy(&key_pem);
    if ![
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
    ]
    .iter()
    .any(|label| key_text.contains(label))
    {
        return Err(RunFailure::Config(format!(
            "invalid client private key `{key_display}`: no supported private key PEM block found"
        )));
    }
    let mut combined = Vec::with_capacity(cert_pem.len() + key_pem.len() + 1);
    combined.extend_from_slice(&cert_pem);
    combined.push(b'\n');
    combined.extend_from_slice(&key_pem);
    let identity = reqwest::Identity::from_pem(&combined).map_err(|e| {
        RunFailure::Config(format!(
            "invalid client certificate/key identity (`{cert_display}` / `{key_display}`): {e}"
        ))
    })?;
    Ok(ClientIdentity {
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        identity,
    })
}

fn build_client(
    timeout_secs: u64,
    cacerts: &[reqwest::Certificate],
    identity: Option<&ClientIdentity>,
    redirect_limit: u8,
    cookie_jar: &Arc<crate::session::SessionCookieJar>,
) -> Result<reqwest::blocking::Client, RunFailure> {
    let policy = if redirect_limit == 0 {
        reqwest::redirect::Policy::none()
    } else {
        reqwest::redirect::Policy::limited(redirect_limit as usize)
    };
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .cookie_provider(Arc::clone(cookie_jar))
        .redirect(policy);
    for cert in cacerts {
        builder = builder.add_root_certificate(cert.clone());
    }
    if let Some(identity) = identity {
        builder = builder.identity(identity.identity.clone());
    }
    builder.build().map_err(|e| {
        if let Some(identity) = identity {
            RunFailure::Config(format!(
                "invalid client certificate/key identity (`{}` / `{}`): {e}",
                normalize_display_path(&identity.cert_path),
                normalize_display_path(&identity.key_path)
            ))
        } else {
            RunFailure::Config(format!("failed to build HTTP client: {e}"))
        }
    })
}

struct ResolvedRequest {
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    dry_body: Option<String>,
    auth_values: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    Live,
    DryRun,
    Replay,
}

enum ResolvedFormPart {
    Field {
        name: String,
        value: String,
    },
    File {
        name: String,
        path: String,
        filename: String,
        bytes: Option<Vec<u8>>,
        size: u64,
    },
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(header, _)| header.eq_ignore_ascii_case(name))
}

fn apply_basic_auth(
    auth: &AuthDirective,
    headers: &mut Vec<(String, String)>,
    vars: &Vars<'_>,
    known: &mut BTreeSet<String>,
) -> Result<Vec<String>, String> {
    if has_header(headers, "authorization") {
        return Ok(Vec::new());
    }
    let user = vars.resolve(&auth.user, known)?;
    known.insert(user.clone());
    let password = vars.resolve(&auth.password, known)?;
    known.insert(password.clone());
    let token = STANDARD.encode(format!("{user}:{password}"));
    known.insert(token.clone());
    headers.push(("Authorization".to_string(), format!("Basic {token}")));
    Ok(vec![user, password, token])
}

fn sanitize_fixture_bytes(raw: &[u8], values: &[String]) -> Vec<u8> {
    let redactor = Redactor::new(values.iter().cloned());
    if let Ok(text) = std::str::from_utf8(raw) {
        return redactor.redact(text).into_bytes();
    }
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for value in values {
        if value.is_empty() {
            continue;
        }
        let bytes = value.as_bytes();
        needles.push(bytes.to_vec());
        needles.push(STANDARD.encode(bytes).into_bytes());
        needles.push(STANDARD_NO_PAD.encode(bytes).into_bytes());
        needles.push(URL_SAFE.encode(bytes).into_bytes());
        needles.push(URL_SAFE_NO_PAD.encode(bytes).into_bytes());
    }
    needles.sort_by_key(|needle| std::cmp::Reverse(needle.len()));
    let mut out = raw.to_vec();
    for needle in needles {
        out = replace_bytes(&out, &needle, b"***");
    }
    out
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut index = 0;
    while index < haystack.len() {
        if haystack[index..].starts_with(needle) {
            out.extend_from_slice(replacement);
            index += needle.len();
        } else {
            out.push(haystack[index]);
            index += 1;
        }
    }
    out
}

fn set_content_type(headers: &mut Vec<(String, String)>, value: String) {
    let mut replaced = false;
    headers.retain_mut(|(name, current)| {
        if name.eq_ignore_ascii_case("content-type") {
            if replaced {
                return false;
            }
            *name = "Content-Type".to_string();
            *current = value.clone();
            replaced = true;
            true
        } else {
            true
        }
    });
    if !replaced {
        headers.push(("Content-Type".to_string(), value));
    }
}

fn sanitize_form_filename(path: &str) -> String {
    let base = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "file".to_string()
    } else {
        out
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn generate_boundary(parts: &[ResolvedFormPart]) -> Result<String, String> {
    for _ in 0..64 {
        let mut bytes = [0u8; 24];
        getrandom::fill(&mut bytes)
            .map_err(|err| format!("failed to generate multipart boundary: {err}"))?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut boundary = String::with_capacity(5 + bytes.len() * 2);
        boundary.push_str("suzi-");
        for byte in bytes {
            boundary.push(HEX[(byte >> 4) as usize] as char);
            boundary.push(HEX[(byte & 0x0f) as usize] as char);
        }
        let needle = boundary.as_bytes();
        let collision = parts.iter().any(|part| match part {
            ResolvedFormPart::Field { name, value } => {
                contains_bytes(name.as_bytes(), needle) || contains_bytes(value.as_bytes(), needle)
            }
            ResolvedFormPart::File {
                name,
                filename,
                bytes,
                ..
            } => {
                contains_bytes(name.as_bytes(), needle)
                    || contains_bytes(filename.as_bytes(), needle)
                    || bytes
                        .as_deref()
                        .is_some_and(|content| contains_bytes(content, needle))
            }
        });
        if !collision {
            return Ok(boundary);
        }
    }
    Err("failed to generate a non-colliding multipart boundary".to_string())
}

fn build_multipart(boundary: &str, parts: &[ResolvedFormPart]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"\r\n");
        match part {
            ResolvedFormPart::Field { name, value } => {
                out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                );
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            ResolvedFormPart::File {
                name,
                filename,
                bytes,
                ..
            } => {
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\r\n"
                    )
                    .as_bytes(),
                );
                if let Some(content) = bytes {
                    out.extend_from_slice(content);
                }
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    out
}

fn resolve_request(
    request: &Request,
    base_dir: &Path,
    vars: &Vars<'_>,
    known: &mut BTreeSet<String>,
    mode: BodyMode,
) -> Result<ResolvedRequest, (String, String)> {
    // On error, carry the best URL available for the result (raw template if URL failed).
    let url = match vars.resolve(&request.url_template, known) {
        Ok(url) => url,
        Err(err) => return Err((err, request.url_template.clone())),
    };
    let mut headers = Vec::with_capacity(request.headers.len());
    for (name, value) in &request.headers {
        match vars.resolve(value, known) {
            Ok(resolved) => {
                if name.eq_ignore_ascii_case("cookie") {
                    add_cookie_request_values(&resolved, known);
                }
                headers.push((name.clone(), resolved));
            }
            Err(err) => return Err((err, url)),
        }
    }
    let auth_values = if mode == BodyMode::Live
        && let Some(auth) = &request.directives.auth
    {
        apply_basic_auth(auth, &mut headers, vars, known).map_err(|err| (err, url.clone()))?
    } else {
        Vec::new()
    };

    if let Some(path) = &request.directives.body_file {
        if !has_header(&headers, "content-type") {
            headers.push((
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ));
        }
        let mut body = None;
        let mut dry_body = None;
        match mode {
            BodyMode::Live => {
                let bytes = read_confined_file(base_dir, path, "body file")
                    .map_err(|err| (err, url.clone()))?;
                body = Some(bytes);
            }
            BodyMode::DryRun => {
                let (_, size) = confined_file_metadata(base_dir, path, "body file")
                    .map_err(|err| (err, url.clone()))?;
                dry_body = Some(format!("@body-file {path} ({size} bytes)"));
            }
            BodyMode::Replay => {}
        }
        return Ok(ResolvedRequest {
            url,
            headers,
            body,
            dry_body,
            auth_values,
        });
    }

    if !request.directives.form.is_empty() {
        let mut parts = Vec::with_capacity(request.directives.form.len());
        for directive in &request.directives.form {
            match directive {
                FormPart::Field { name, value } => {
                    let resolved = vars
                        .resolve(value, known)
                        .map_err(|err| (err, url.clone()))?;
                    parts.push(ResolvedFormPart::Field {
                        name: name.clone(),
                        value: resolved,
                    });
                }
                FormPart::File { name, path } => {
                    let filename = sanitize_form_filename(path);
                    let (bytes, size) = match mode {
                        BodyMode::Live => {
                            let bytes = read_confined_file(base_dir, path, "form file")
                                .map_err(|err| (err, url.clone()))?;
                            let size = bytes.len() as u64;
                            (Some(bytes), size)
                        }
                        BodyMode::DryRun => {
                            let (_, size) = confined_file_metadata(base_dir, path, "form file")
                                .map_err(|err| (err, url.clone()))?;
                            (None, size)
                        }
                        BodyMode::Replay => (None, 0),
                    };
                    parts.push(ResolvedFormPart::File {
                        name: name.clone(),
                        path: path.clone(),
                        filename,
                        bytes,
                        size,
                    });
                }
            }
        }
        let boundary = generate_boundary(&parts).map_err(|err| (err, url.clone()))?;
        set_content_type(
            &mut headers,
            format!("multipart/form-data; boundary={boundary}"),
        );
        let mut body = None;
        let mut dry_body = None;
        match mode {
            BodyMode::Live => {
                body = Some(build_multipart(&boundary, &parts));
            }
            BodyMode::DryRun => {
                let mut lines = Vec::with_capacity(parts.len());
                for part in &parts {
                    match part {
                        ResolvedFormPart::Field { name, value } => {
                            lines.push(format!("@form-field {name}={value}"));
                        }
                        ResolvedFormPart::File {
                            name, path, size, ..
                        } => {
                            lines.push(format!("@form-file {name}={path} ({size} bytes)"));
                        }
                    }
                }
                dry_body = Some(lines.join("\n"));
            }
            BodyMode::Replay => {}
        }
        return Ok(ResolvedRequest {
            url,
            headers,
            body,
            dry_body,
            auth_values,
        });
    }

    let mut text_body = match &request.body {
        Some(body) => match vars.resolve(body, known) {
            Ok(resolved) => Some(resolved),
            Err(err) => return Err((err, url)),
        },
        None => None,
    };
    if request.directives.graphql {
        let query = text_body.as_deref().unwrap_or("").trim();
        if query.is_empty() {
            return Err(("empty @graphql query body".to_string(), url));
        }
        let variables = match &request.directives.graphql_variables {
            Some(raw) => {
                let resolved = vars.resolve(raw, known).map_err(|err| (err, url.clone()))?;
                let value: Value = serde_json::from_str(&resolved).map_err(|err| {
                    (
                        format!("invalid @graphql-variables JSON: {err}"),
                        url.clone(),
                    )
                })?;
                if !value.is_object() {
                    return Err(("@graphql-variables must be a JSON object".to_string(), url));
                }
                Some(value)
            }
            None => None,
        };
        let operation = match &request.directives.graphql_operation {
            Some(raw) => Some(vars.resolve(raw, known).map_err(|err| (err, url.clone()))?),
            None => None,
        };
        let mut json = format!("{{\"query\":{}", Value::String(query.to_string()));
        if let Some(variables) = variables {
            json.push_str(",\"variables\":");
            json.push_str(&variables.to_string());
        }
        if let Some(operation) = operation {
            json.push_str(",\"operationName\":");
            json.push_str(&Value::String(operation).to_string());
        }
        json.push('}');
        text_body = Some(json);
        if !has_header(&headers, "content-type") {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
    }

    let mut body = None;
    let mut dry_body = None;
    match mode {
        BodyMode::Live => body = text_body.map(String::into_bytes),
        BodyMode::DryRun => dry_body = text_body,
        BodyMode::Replay => {}
    }
    Ok(ResolvedRequest {
        url,
        headers,
        body,
        dry_body,
        auth_values,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OAuthSession {
    cache_key: String,
}

#[derive(Debug, Clone)]
struct CachedOAuthToken {
    access_token: String,
    expires_at: Option<u64>,
    refresh_token: Option<String>,
    token_url: String,
    grant: CachedOAuthGrant,
}

#[derive(Debug, Clone)]
enum CachedOAuthGrant {
    ClientCredentials {
        client_id: String,
        client_secret: String,
        scope: Option<String>,
    },
    Refreshable {
        client_id: String,
        client_secret: Option<String>,
        scope: Option<String>,
    },
}

fn cached_grant_from_session(grant: &crate::session::SessionOAuthGrant) -> CachedOAuthGrant {
    match grant {
        crate::session::SessionOAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => CachedOAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
        crate::session::SessionOAuthGrant::Refreshable {
            client_id,
            client_secret,
            scope,
        } => CachedOAuthGrant::Refreshable {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
    }
}

fn session_grant_from_cached(grant: &CachedOAuthGrant) -> crate::session::SessionOAuthGrant {
    match grant {
        CachedOAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => crate::session::SessionOAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
        CachedOAuthGrant::Refreshable {
            client_id,
            client_secret,
            scope,
        } => crate::session::SessionOAuthGrant::Refreshable {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
    }
}

fn oauth_cache_key(token_url: &str, form_body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token_url.as_bytes());
    hasher.update([0u8]);
    hasher.update(form_body.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

impl CachedOAuthToken {
    fn is_expired(&self) -> bool {
        self.expires_at
            .is_some_and(|expires_at| unix_millis_now() >= expires_at)
    }

    fn can_refresh(&self) -> bool {
        match &self.grant {
            CachedOAuthGrant::ClientCredentials { .. } => true,
            CachedOAuthGrant::Refreshable { .. } => self
                .refresh_token
                .as_deref()
                .is_some_and(|token| !token.is_empty()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_oauth(
    oauth: &OAuthDirective,
    resolved: &mut ResolvedRequest,
    vars: &Vars<'_>,
    client: &reqwest::blocking::Client,
    timeout: Option<Duration>,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut BTreeSet<String>,
    no_browser: bool,
    login_timeout_secs: u64,
) -> Result<Option<OAuthSession>, String> {
    if resolved
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    {
        return Ok(None);
    }
    let token_url = vars.resolve(&oauth.token_url, known_values)?;
    let (token, cache_key) = match &oauth.grant {
        OAuthGrant::Browser {
            authorize_url,
            client_id,
            client_secret,
            scope,
        } => acquire_browser_oauth_token(
            &token_url,
            authorize_url,
            client_id,
            client_secret,
            scope,
            vars,
            client,
            timeout,
            token_cache,
            known_values,
            no_browser,
            login_timeout_secs,
        )?,
        grant => {
            let grant = resolve_oauth_grant(grant, vars, known_values)?;
            acquire_cached_oauth_token(
                &token_url,
                &grant,
                client,
                timeout,
                token_cache,
                known_values,
            )?
        }
    };
    resolved
        .headers
        .push(("Authorization".to_string(), format!("Bearer {token}")));
    Ok(Some(OAuthSession { cache_key }))
}

#[allow(clippy::too_many_arguments)]
fn acquire_browser_oauth_token(
    token_url: &str,
    authorize_url: &str,
    client_id: &str,
    client_secret: &Option<String>,
    scope: &Option<String>,
    vars: &Vars<'_>,
    client: &reqwest::blocking::Client,
    timeout: Option<Duration>,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut BTreeSet<String>,
    no_browser: bool,
    login_timeout_secs: u64,
) -> Result<(String, String), String> {
    let authorize_url_raw = vars.resolve(authorize_url, known_values)?;
    let client_id = vars.resolve(client_id, known_values)?;
    let client_secret = resolve_oauth_optional_sensitive(client_secret, vars, known_values)?;
    let scope = resolve_oauth_optional(scope, vars, known_values)?;
    let token_url = validate_oauth_url(token_url, "token")?;
    let mut authorize_url = validate_oauth_url(&authorize_url_raw, "authorization")?;

    let code_verifier = generate_oauth_random(32)?;
    let state = generate_oauth_random(24)?;
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|err| format!("failed to bind OAuth callback listener: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("failed to determine OAuth callback port: {err}"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    append_authorize_params(
        &mut authorize_url,
        &client_id,
        &redirect_uri,
        &code_challenge,
        &state,
        scope.as_deref(),
    );

    let authorization_url = authorize_url.as_str().to_string();
    {
        let redactor = Redactor::new(known_values.iter().cloned());
        eprintln!("{}", redactor.redact(&authorization_url));
        let _ = std::io::stderr().flush();
    }
    known_values.insert(state.clone());
    known_values.insert(code_verifier.clone());
    if !no_browser {
        open_browser(&authorization_url);
    }

    let code = wait_for_oauth_callback(listener, &state, Duration::from_secs(login_timeout_secs))?;
    known_values.insert(code.clone());

    let grant = OAuthGrant::AuthorizationCode {
        client_id,
        client_secret,
        code,
        redirect_uri,
        code_verifier: Some(code_verifier),
        scope,
    };
    acquire_cached_oauth_token(
        token_url.as_str(),
        &grant,
        client,
        timeout,
        token_cache,
        known_values,
    )
}

fn validate_oauth_url(raw: &str, label: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(raw).map_err(|_| format!("invalid OAuth {label} URL"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none_or(str::is_empty) {
        return Err(format!("OAuth {label} URL must be an absolute http(s) URL"));
    }
    Ok(url)
}

fn append_authorize_params(
    url: &mut url::Url,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
    scope: Option<&str>,
) {
    let mut pairs = url.query_pairs_mut();
    pairs.append_pair("response_type", "code");
    pairs.append_pair("client_id", client_id);
    pairs.append_pair("redirect_uri", redirect_uri);
    pairs.append_pair("code_challenge", code_challenge);
    pairs.append_pair("code_challenge_method", "S256");
    pairs.append_pair("state", state);
    if let Some(scope) = scope {
        pairs.append_pair("scope", scope);
    }
}

fn generate_oauth_random(byte_len: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; byte_len];
    getrandom::fill(&mut bytes)
        .map_err(|err| format!("failed to generate OAuth PKCE randomness: {err}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let command = {
        let mut command = Command::new("open");
        command.arg(url);
        command
    };
    #[cfg(target_os = "windows")]
    let command = {
        let mut command = Command::new("cmd");
        command.args(["/C", "start", "", url]);
        command
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let command = {
        let mut command = Command::new("xdg-open");
        command.arg(url);
        command
    };
    spawn_browser_command(command);
}

fn spawn_browser_command(mut command: Command) {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else {
        return;
    };
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

fn wait_for_oauth_callback(
    listener: TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String, String> {
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("failed to configure OAuth callback listener: {err}"))?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "oauth login timeout is too large".to_string())?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("OAuth login timed out waiting for callback".to_string());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let read_timeout = remaining
                    .min(Duration::from_secs(2))
                    .max(Duration::from_millis(1));
                let _ = stream.set_read_timeout(Some(read_timeout));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                let Some((method, target)) = read_callback_request(&mut stream) else {
                    continue;
                };
                let path = target.split('?').next().unwrap_or("");
                if method != "GET" {
                    write_callback_response(
                        &mut stream,
                        405,
                        "Method Not Allowed",
                        "Method Not Allowed\n",
                        "Allow: GET\r\n",
                    );
                    continue;
                }
                if path != "/callback" {
                    write_callback_response(&mut stream, 404, "Not Found", "Not Found\n", "");
                    continue;
                }
                let query = target.split_once('?').map(|(_, query)| query).unwrap_or("");
                match validate_oauth_callback_query(query, expected_state) {
                    Ok(code) => {
                        write_callback_response(
                            &mut stream,
                            200,
                            "OK",
                            "suzi: OAuth login complete. You can close this window.\n",
                            "",
                        );
                        return Ok(code);
                    }
                    Err(err) => {
                        write_callback_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            "suzi: OAuth login failed. You can close this window.\n",
                            "",
                        );
                        return Err(err);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("OAuth callback listener failed: {err}")),
        }
    }
}

fn read_callback_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|window| window == b"\r\n\r\n") || buf.ends_with(b"\n\n") {
                    break;
                }
                if buf.len() > 16 * 1024 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    Some((method, target))
}

fn write_callback_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    extra_header: &str,
) {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n{extra_header}\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn validate_oauth_callback_query(query: &str, expected_state: &str) -> Result<String, String> {
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = form_decode(raw_key);
        let value = form_decode(raw_value);
        if params.insert(key, value).is_some() {
            return Err("OAuth callback has duplicate parameters".to_string());
        }
    }
    let error = params.get("error").map(String::as_str).unwrap_or("");
    let error_description = params
        .get("error_description")
        .map(String::as_str)
        .unwrap_or("");
    if !error.is_empty() || !error_description.is_empty() {
        return Err(match (error.is_empty(), error_description.is_empty()) {
            (false, false) => {
                format!("OAuth authorization failed: {error}: {error_description}")
            }
            (false, true) => format!("OAuth authorization failed: {error}"),
            (true, false) => format!("OAuth authorization failed: {error_description}"),
            (true, true) => unreachable!(),
        });
    }
    let state = params.get("state").map(String::as_str).unwrap_or("");
    if state.is_empty() {
        return Err("OAuth callback missing `state`".to_string());
    }
    if state != expected_state {
        return Err("OAuth callback state mismatch".to_string());
    }
    let code = params.get("code").map(String::as_str).unwrap_or("");
    if code.is_empty() {
        return Err("OAuth callback missing `code`".to_string());
    }
    Ok(code.to_string())
}

fn form_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                match (hex_value(bytes[index + 1]), hex_value(bytes[index + 2])) {
                    (Some(high), Some(low)) => {
                        out.push((high << 4) | low);
                        index += 3;
                    }
                    _ => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn cached_oauth_grant(grant: &OAuthGrant) -> Result<CachedOAuthGrant, String> {
    match grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => Ok(CachedOAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        }),
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            scope,
            ..
        }
        | OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            scope,
            ..
        } => Ok(CachedOAuthGrant::Refreshable {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        }),
        OAuthGrant::Browser { .. } => {
            Err("browser OAuth flow requires the interactive login path".to_string())
        }
    }
}

fn register_oauth_token_values(response: &OAuthTokenResponse, known_values: &mut BTreeSet<String>) {
    if !response.access_token.is_empty() {
        known_values.insert(response.access_token.clone());
    }
    if let Some(refresh_token) = &response.refresh_token
        && !refresh_token.is_empty()
    {
        known_values.insert(refresh_token.clone());
    }
    known_values.extend(response.id_token.clone());
}

fn request_refreshed_oauth_token(
    token_url: &str,
    grant: &CachedOAuthGrant,
    refresh_token: Option<&str>,
    client: &reqwest::blocking::Client,
    timeout: Option<Duration>,
    known_values: &mut BTreeSet<String>,
) -> Result<OAuthTokenResponse, String> {
    let form_grant = match grant {
        CachedOAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => OAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
        CachedOAuthGrant::Refreshable {
            client_id,
            client_secret,
            scope,
        } => {
            let refresh_token = refresh_token
                .filter(|token| !token.is_empty())
                .ok_or_else(|| "OAuth token expired and cannot be refreshed".to_string())?;
            OAuthGrant::RefreshToken {
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
                refresh_token: refresh_token.to_string(),
                scope: scope.clone(),
            }
        }
    };
    let form = oauth_form_body(&form_grant);
    let response = acquire_oauth_token(token_url, &form, client, timeout)?;
    register_oauth_token_values(&response, known_values);
    Ok(response)
}

fn apply_refreshed_oauth_token(entry: &mut CachedOAuthToken, response: OAuthTokenResponse) {
    entry.access_token = response.access_token;
    entry.expires_at = response.expires_at;
    if let Some(refresh_token) = response.refresh_token {
        entry.refresh_token = Some(refresh_token);
    }
}

fn refresh_cached_oauth_token(
    key: &str,
    client: &reqwest::blocking::Client,
    timeout: Option<Duration>,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut BTreeSet<String>,
) -> Result<String, String> {
    let (token_url, grant, refresh_token) = {
        let entry = token_cache
            .get(key)
            .ok_or_else(|| "OAuth token cache entry is missing".to_string())?;
        (
            entry.token_url.clone(),
            entry.grant.clone(),
            entry.refresh_token.clone(),
        )
    };
    let response = request_refreshed_oauth_token(
        &token_url,
        &grant,
        refresh_token.as_deref(),
        client,
        timeout,
        known_values,
    )?;
    let entry = token_cache
        .get_mut(key)
        .ok_or_else(|| "OAuth token cache entry is missing".to_string())?;
    apply_refreshed_oauth_token(entry, response);
    Ok(entry.access_token.clone())
}

fn acquire_cached_oauth_token(
    token_url: &str,
    grant: &OAuthGrant,
    client: &reqwest::blocking::Client,
    timeout: Option<Duration>,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut BTreeSet<String>,
) -> Result<(String, String), String> {
    let form = oauth_form_body(grant);
    let key = oauth_cache_key(token_url, &form);
    if let Some(entry) = token_cache.get(&key) {
        if !entry.is_expired() {
            return Ok((entry.access_token.clone(), key));
        }
        if !entry.can_refresh() {
            return Err("OAuth token expired and cannot be refreshed".to_string());
        }
        let token = refresh_cached_oauth_token(&key, client, timeout, token_cache, known_values)?;
        return Ok((token, key));
    }
    let cached_grant = cached_oauth_grant(grant)?;
    let initial_refresh_token = match grant {
        OAuthGrant::RefreshToken { refresh_token, .. } => Some(refresh_token.clone()),
        _ => None,
    };
    let acquired = acquire_oauth_token(token_url, &form, client, timeout)?;
    register_oauth_token_values(&acquired, known_values);
    let access_token = acquired.access_token.clone();
    let refresh_token = acquired.refresh_token.or(initial_refresh_token);
    token_cache.insert(
        key.clone(),
        CachedOAuthToken {
            access_token: access_token.clone(),
            expires_at: acquired.expires_at,
            refresh_token,
            token_url: token_url.to_string(),
            grant: cached_grant,
        },
    );
    Ok((access_token, key))
}

fn resolve_oauth_optional(
    raw: &Option<String>,
    vars: &Vars<'_>,
    known_values: &mut BTreeSet<String>,
) -> Result<Option<String>, String> {
    match raw {
        Some(raw) => Ok(Some(vars.resolve(raw, known_values)?)),
        None => Ok(None),
    }
}

fn resolve_oauth_sensitive(
    raw: &str,
    vars: &Vars<'_>,
    known_values: &mut BTreeSet<String>,
) -> Result<String, String> {
    let value = vars.resolve(raw, known_values)?;
    if !value.is_empty() {
        known_values.insert(value.clone());
    }
    Ok(value)
}

fn resolve_oauth_optional_sensitive(
    raw: &Option<String>,
    vars: &Vars<'_>,
    known_values: &mut BTreeSet<String>,
) -> Result<Option<String>, String> {
    match raw {
        Some(raw) => Ok(Some(resolve_oauth_sensitive(raw, vars, known_values)?)),
        None => Ok(None),
    }
}

fn resolve_oauth_grant(
    grant: &OAuthGrant,
    vars: &Vars<'_>,
    known_values: &mut BTreeSet<String>,
) -> Result<OAuthGrant, String> {
    match grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => {
            let client_id = vars.resolve(client_id, known_values)?;
            let client_secret = resolve_oauth_sensitive(client_secret, vars, known_values)?;
            let scope = resolve_oauth_optional(scope, vars, known_values)?;
            Ok(OAuthGrant::ClientCredentials {
                client_id,
                client_secret,
                scope,
            })
        }
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            refresh_token,
            scope,
        } => {
            let client_id = vars.resolve(client_id, known_values)?;
            let client_secret =
                resolve_oauth_optional_sensitive(client_secret, vars, known_values)?;
            let refresh_token = resolve_oauth_sensitive(refresh_token, vars, known_values)?;
            let scope = resolve_oauth_optional(scope, vars, known_values)?;
            Ok(OAuthGrant::RefreshToken {
                client_id,
                client_secret,
                refresh_token,
                scope,
            })
        }
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            scope,
        } => {
            let client_id = vars.resolve(client_id, known_values)?;
            let client_secret =
                resolve_oauth_optional_sensitive(client_secret, vars, known_values)?;
            let code = resolve_oauth_sensitive(code, vars, known_values)?;
            let redirect_uri = vars.resolve(redirect_uri, known_values)?;
            let code_verifier =
                resolve_oauth_optional_sensitive(code_verifier, vars, known_values)?;
            let scope = resolve_oauth_optional(scope, vars, known_values)?;
            Ok(OAuthGrant::AuthorizationCode {
                client_id,
                client_secret,
                code,
                redirect_uri,
                code_verifier,
                scope,
            })
        }
        OAuthGrant::Browser { .. } => {
            Err("browser OAuth flow requires the interactive login path".to_string())
        }
    }
}

fn oauth_form_body(grant: &OAuthGrant) -> String {
    let mut body = String::new();
    let mut push = |key: &str, value: &str| {
        if !body.is_empty() {
            body.push('&');
        }
        body.push_str(key);
        body.push('=');
        body.push_str(&form_encode(value));
    };
    match grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => {
            push("grant_type", "client_credentials");
            push("client_id", client_id);
            push("client_secret", client_secret);
            if let Some(scope) = scope {
                push("scope", scope);
            }
        }
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            refresh_token,
            scope,
        } => {
            push("grant_type", "refresh_token");
            push("client_id", client_id);
            push("refresh_token", refresh_token);
            if let Some(client_secret) = client_secret {
                push("client_secret", client_secret);
            }
            if let Some(scope) = scope {
                push("scope", scope);
            }
        }
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            scope,
        } => {
            push("grant_type", "authorization_code");
            push("client_id", client_id);
            push("code", code);
            push("redirect_uri", redirect_uri);
            if let Some(client_secret) = client_secret {
                push("client_secret", client_secret);
            }
            if let Some(code_verifier) = code_verifier {
                push("code_verifier", code_verifier);
            }
            if let Some(scope) = scope {
                push("scope", scope);
            }
        }
        OAuthGrant::Browser { .. } => {
            unreachable!("browser grant is converted before form encoding")
        }
    }
    body
}

struct OAuthTokenResponse {
    access_token: String,
    id_token: Option<String>,
    refresh_token: Option<String>,
    expires_at: Option<u64>,
}

fn oauth_expires_at(value: &Value) -> Option<u64> {
    let seconds = value.get("expires_in")?.as_f64()?;
    if !seconds.is_finite() {
        return None;
    }
    let remaining = seconds - 30.0;
    let now = unix_millis_now();
    if remaining <= 0.0 {
        return Some(now);
    }
    const MAX_AGE_SECS: f64 = 100.0 * 365.0 * 24.0 * 60.0 * 60.0;
    let millis = (remaining.min(MAX_AGE_SECS) * 1000.0) as u64;
    Some(now.saturating_add(millis))
}

fn acquire_oauth_token(
    token_url: &str,
    form_body: &str,
    client: &reqwest::blocking::Client,
    timeout: Option<Duration>,
) -> Result<OAuthTokenResponse, String> {
    let mut builder = client
        .post(token_url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body.to_string());
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }
    let response = builder
        .send()
        .map_err(|err| format!("OAuth token request failed: {err}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "OAuth token request failed with HTTP {}",
            status.as_u16()
        ));
    }
    let bytes = response
        .bytes()
        .map_err(|err| format!("OAuth token request failed: {err}"))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "OAuth token response is not valid JSON".to_string())?;
    let token = value
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "OAuth token response missing `access_token`".to_string())?;
    if token.trim().is_empty() {
        return Err("OAuth token response has empty `access_token`".to_string());
    }
    let refresh_token = value
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .map(str::to_string);
    let expires_at = oauth_expires_at(&value);
    Ok(OAuthTokenResponse {
        access_token: token.to_string(),
        id_token: value
            .get("id_token")
            .and_then(Value::as_str)
            .map(str::to_string),
        refresh_token,
        expires_at,
    })
}

fn form_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            other => {
                out.push('%');
                out.push(HEX[(other >> 4) as usize] as char);
                out.push(HEX[(other & 0x0f) as usize] as char);
            }
        }
    }
    out
}

fn failure_result(file: &str, request: &Request, url: String, error: String) -> RequestResult {
    RequestResult {
        file: file.to_string(),
        name: request.name.clone(),
        method: request.method.clone(),
        url,
        status: None,
        duration_ms: 0,
        assertions: Vec::new(),
        error: Some(error),
        response: None,
        unasserted: false,
        dry_run_request: None,
    }
}

fn run_dry(
    file: &crate::parser::RequestFile,
    request: &Request,
    vars: &Vars<'_>,
    known: &mut BTreeSet<String>,
) -> RequestResult {
    match resolve_request(request, &file.base_dir, vars, known, BodyMode::DryRun) {
        Ok(resolved) => RequestResult {
            file: file.path.clone(),
            name: request.name.clone(),
            method: request.method.clone(),
            url: resolved.url,
            status: None,
            duration_ms: 0,
            assertions: Vec::new(),
            error: None,
            response: None,
            unasserted: false,
            dry_run_request: Some(DryRunRequest {
                headers: resolved.headers,
                body: resolved.dry_body,
            }),
        },
        Err((err, url)) => failure_result(&file.path, request, url, err),
    }
}

#[derive(Clone, Copy)]
struct DownloadSpec<'a> {
    root: &'a Path,
    raw_path: &'a str,
    confine: bool,
}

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

enum DownloadOutcome {
    Staged(StagedDownload),
    Failed(String),
}

enum BodyReadError {
    Io(std::io::Error),
    TooLarge,
}

fn body_too_large_message() -> String {
    format!("response body exceeds maximum in-memory size of {MAX_IN_MEMORY_BODY_BYTES} bytes")
}

fn read_capped_body(
    response: &mut reqwest::blocking::Response,
    limit: usize,
) -> Result<Vec<u8>, BodyReadError> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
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

enum DownloadSink {
    Active(StagedDownload),
    Failed(String),
}

fn read_download_body(
    response: &mut reqwest::blocking::Response,
    download: DownloadSpec<'_>,
    record: bool,
) -> Result<(Vec<u8>, usize, DownloadOutcome), BodyReadError> {
    let mut prefix = Vec::new();
    let mut total = 0usize;
    let mut sink = match prepare_download(download.root, download.raw_path, download.confine) {
        Ok(staged) => DownloadSink::Active(staged),
        Err(err) => DownloadSink::Failed(err),
    };
    let mut chunk = [0u8; 8192];
    loop {
        let n = match response.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => return Err(BodyReadError::Io(err)),
        };
        if record && total.saturating_add(n) > MAX_IN_MEMORY_BODY_BYTES {
            return Err(BodyReadError::TooLarge);
        }
        total = total.saturating_add(n);
        let keep = n.min(MAX_IN_MEMORY_BODY_BYTES.saturating_sub(prefix.len()));
        prefix.extend_from_slice(&chunk[..keep]);
        let write_error = match &mut sink {
            DownloadSink::Active(staged) => staged.write_all(&chunk[..n]).err(),
            DownloadSink::Failed(_) => None,
        };
        if let Some(err) = write_error {
            let failed = std::mem::replace(&mut sink, DownloadSink::Failed(err));
            drop(failed);
        }
    }
    let outcome = match sink {
        DownloadSink::Active(staged) => DownloadOutcome::Staged(staged),
        DownloadSink::Failed(err) => DownloadOutcome::Failed(err),
    };
    Ok((prefix, total, outcome))
}

enum TargetSendError {
    Build(String),
    Final {
        status: Option<u16>,
        message: String,
    },
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamMode {
    Off,
    Auto,
    Required,
}

struct StreamRead<'a> {
    mode: StreamMode,
    sink: Option<&'a StreamSink>,
    known_values: &'a mut BTreeSet<String>,
    cookie_jar: &'a crate::session::SessionCookieJar,
    is_cancelled: &'a (dyn Fn() -> bool + Sync),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamFormat {
    Sse,
    Ndjson,
}

fn stream_format(headers: &BTreeMap<String, String>) -> Option<(StreamFormat, &'static str)> {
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

fn unsupported_stream_content_type(headers: &BTreeMap<String, String>) -> String {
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
    collect_response_credentials(&data, &empty_headers, stream.known_values);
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

fn read_stream_body(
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

fn request_error_message(err: &reqwest::Error) -> String {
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
    client: &reqwest::blocking::Client,
    request_timeout: Option<Duration>,
    download: Option<DownloadSpec<'_>>,
    record: bool,
    skip_unauthorized_body: bool,
    mut stream: Option<&mut StreamRead<'_>>,
) -> Result<TargetResponse, TargetSendError> {
    let make_request = || -> Result<reqwest::blocking::RequestBuilder, String> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|e| format!("invalid method `{}`: {e}", request.method))?;
        let mut builder = client.request(method, &resolved.url);
        for (name, value) in &resolved.headers {
            let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| format!("invalid header name `{name}`: {e}"))?;
            let header_value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|e| format!("invalid header value for `{name}`: {e}"))?;
            builder = builder.header(header_name, header_value);
        }
        if let Some(body) = &resolved.body {
            builder = builder.body(body.clone());
        }
        if let Some(timeout) = request_timeout {
            builder = builder.timeout(timeout);
        }
        Ok(builder)
    };

    let retry = request.directives.retry.as_ref();
    let attempts = retry.map_or(1, |r| r.attempts);
    let mut last_error: Option<(Option<u16>, String)> = None;
    let mut retry_after_ms: Option<u64> = None;

    for attempt in 1..=attempts {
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
        let builder = make_request().map_err(TargetSendError::Build)?;
        let mut response = match builder.send() {
            Ok(response) => response,
            Err(err) => {
                last_error = Some((None, request_error_message(&err)));
                continue;
            }
        };
        let status = response.status().as_u16();
        if attempt < attempts && is_retryable_status(status) {
            retry_after_ms = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| parse_retry_after_ms(value, SystemTime::now()));
            continue;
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

        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in response.headers() {
            let name = name.as_str().to_ascii_lowercase();
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            headers
                .entry(name)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&value);
                })
                .or_insert(value);
        }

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

fn set_authorization_header(resolved: &mut ResolvedRequest, token: &str) {
    let value = format!("Bearer {token}");
    if let Some((_, existing)) = resolved
        .headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    {
        *existing = value;
    } else {
        resolved.headers.push(("Authorization".to_string(), value));
    }
}

#[allow(clippy::too_many_arguments)]
fn run_live_resolved(
    file: &crate::parser::RequestFile,
    request: &Request,
    mut resolved: ResolvedRequest,
    client: &reqwest::blocking::Client,
    oauth_client: &reqwest::blocking::Client,
    oauth: Option<OAuthSession>,
    cookie_jar: &crate::session::SessionCookieJar,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut BTreeSet<String>,
    root: &Path,
    record: bool,
    confine_download: bool,
    stream_mode: StreamMode,
    stream_sink: Option<&StreamSink>,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(RequestResult, Option<Vec<u8>>), RunFailure> {
    let base = |url: String| RequestResult {
        file: file.path.clone(),
        name: request.name.clone(),
        method: request.method.clone(),
        url,
        status: None,
        duration_ms: 0,
        assertions: Vec::new(),
        error: None,
        response: None,
        unasserted: false,
        dry_run_request: None,
    };

    if let Ok(url) = url::Url::parse(&resolved.url) {
        collect_lowercased_values(url.host_str().unwrap_or_default(), known_values);
    }
    let request_timeout = request.directives.timeout.map(Duration::from_secs);
    let mut elapsed = Duration::ZERO;
    let mut retried_after_401 = false;
    let poll = request.directives.poll.as_ref();
    let mut polls_left = poll.map_or(0, |poll| poll.attempts - 1);
    let poll_interval = Duration::from_millis(poll.map_or(0, |poll| poll.interval_ms));

    loop {
        let pass_start = Instant::now();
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
        let sent = {
            let mut stream_ctx = (stream_mode != StreamMode::Off).then_some(StreamRead {
                mode: stream_mode,
                sink: stream_sink,
                known_values: &mut *known_values,
                cookie_jar,
                is_cancelled,
            });
            send_target_request(
                request,
                &resolved,
                client,
                request_timeout,
                download_spec,
                record,
                can_refresh_401,
                stream_ctx.as_mut(),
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
                let mut result = base(resolved.url);
                result.status = status;
                result.duration_ms = elapsed.as_millis() as u64;
                collect_error_credentials(&message, known_values);
                result.error = Some(message);
                return Ok((result, None));
            }
            Err(TargetSendError::Cancelled) => {
                return Err(RunFailure::Config("run cancelled".to_string()));
            }
        };

        if response.status == 401
            && !retried_after_401
            && let Some(session) = oauth.as_ref()
        {
            let can_refresh = token_cache
                .get(&session.cache_key)
                .is_some_and(CachedOAuthToken::can_refresh);
            if can_refresh {
                retried_after_401 = true;
                match refresh_cached_oauth_token(
                    &session.cache_key,
                    oauth_client,
                    request_timeout,
                    token_cache,
                    known_values,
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
            collect_response_credentials(&body, &response.headers, known_values);
            let body = Redactor::new(known_values.iter().cloned()).redact_cut_tail(&body);
            let mut result = base(resolved.url);
            result.status = Some(response.status);
            result.duration_ms = duration_ms;
            result.error = Some(read_error);
            result.response = Some(ResponseResult {
                status: response.status,
                headers: response.headers,
                body,
                download: None,
                stream: response.stream,
            });
            return Ok((result, None));
        }
        let body = String::from_utf8_lossy(&response.bytes).into_owned();
        if polls_left > 0 {
            let json: Option<Value> = serde_json::from_str(&body).ok();
            let ready = evaluate_assertions(
                response.status,
                &body,
                json.as_ref(),
                &response.headers,
                duration_ms,
                &request.directives.assertions,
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

        let (assertions, capture_error) = evaluate_response(
            response.status,
            &body,
            &response.headers,
            duration_ms,
            &request.directives,
            captures,
            known_values,
        );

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
        let response_body = if download.is_some() {
            String::new()
        } else {
            body
        };

        let stream_result = response.stream;
        let record_body = record.then_some(response.bytes);
        let mut result = base(resolved.url);
        result.status = Some(response.status);
        result.duration_ms = duration_ms;
        result.assertions = assertions;
        result.error = error;
        result.response = Some(ResponseResult {
            status: response.status,
            headers: response.headers,
            body: response_body,
            download,
            stream: stream_result,
        });
        return Ok((result, record_body));
    }
}

/// Sleep between polls in short slices so cancellation stays responsive.
fn poll_wait(
    interval: Duration,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(), RunFailure> {
    let deadline = Instant::now() + interval;
    loop {
        if is_cancelled() {
            return Err(RunFailure::Config("run cancelled".to_string()));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

struct StagedDownload {
    destination: PathBuf,
    temp: PathBuf,
    display: String,
    file: Option<fs::File>,
    committed: bool,
}

impl StagedDownload {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.file
            .as_mut()
            .expect("staged download file is open")
            .write_all(bytes)
            .map_err(|err| format!("failed to write download `{}`: {err}", self.display))
    }

    fn finish(mut self) -> Result<(), String> {
        if let Some(file) = self.file.take() {
            file.sync_all()
                .map_err(|err| format!("failed to write download `{}`: {err}", self.display))?;
        }
        preserve_restrictive_mode(&self.temp, &self.destination)
            .map_err(|err| format!("failed to write download `{}`: {err}", self.display))?;
        if let Err(err) = fs::rename(&self.temp, &self.destination) {
            return Err(format!(
                "failed to replace download `{}`: {err}",
                self.display
            ));
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagedDownload {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.file.take();
            let _ = fs::remove_file(&self.temp);
        }
    }
}

fn resolved_path_key(path: &Path) -> std::io::Result<PathBuf> {
    let mut existing = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(mut resolved) => {
                for component in missing.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name() else {
                    return Err(err);
                };
                missing.push(name.to_os_string());
                if !existing.pop() {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

fn download_destination(root: &Path, raw_path: &str, confine: bool) -> Result<PathBuf, String> {
    let display = normalize_display_path(Path::new(raw_path));
    if confine {
        let confined = confine_path_to_root(root, Path::new(raw_path), "download destination")
            .map_err(|err| format!("failed to download `{display}`: {err}"))?;
        let canonical_root = fs::canonicalize(root).map_err(|err| {
            format!("failed to download `{display}`: failed to resolve server root: {err}")
        })?;
        if confined == canonical_root
            || !confined
                .parent()
                .is_some_and(|parent| parent.starts_with(&canonical_root))
        {
            return Err(format!(
                "failed to download `{display}`: download destination must be inside the server root"
            ));
        }
        Ok(confined)
    } else {
        let path = Path::new(raw_path);
        let destination = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        Ok(lexical_normalize_path(&destination))
    }
}

fn prepare_download(root: &Path, raw_path: &str, confine: bool) -> Result<StagedDownload, String> {
    let display = normalize_display_path(Path::new(raw_path));
    let destination = download_destination(root, raw_path, confine)?;
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&parent)
        .map_err(|err| format!("failed to create directory for download `{display}`: {err}"))?;
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("download");
    let suffix = random_temp_suffix()
        .map_err(|err| format!("failed to name temporary file for download `{display}`: {err}"))?;
    let temp = parent.join(format!(".{file_name}.{}.{suffix}.tmp", std::process::id()));
    let file = match create_private_file(&temp) {
        Ok(file) => file,
        Err(err) => {
            let _ = fs::remove_file(&temp);
            return Err(format!("failed to write download `{display}`: {err}"));
        }
    };
    Ok(StagedDownload {
        destination,
        temp,
        display,
        file: Some(file),
        committed: false,
    })
}

const MAX_RETRY_DELAY_MS: u64 = 60_000;
const RETRY_JITTER_DIVISOR: u64 = 5;

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// Delay before attempt `attempt` (>= 2): `base * factor^(attempt - 2)`, capped at 60s.
fn retry_delay_ms(base_ms: u64, factor: u32, attempt: u32) -> u64 {
    let mut delay = base_ms.min(MAX_RETRY_DELAY_MS);
    for _ in 0..attempt.saturating_sub(2) {
        delay = delay
            .saturating_mul(u64::from(factor))
            .min(MAX_RETRY_DELAY_MS);
    }
    delay
}

/// Backoff delay plus bounded jitter (up to 20%), capped at 60s.
fn retry_delay_with_jitter(base_ms: u64, factor: u32, attempt: u32, jitter_seed: u64) -> u64 {
    let delay = retry_delay_ms(base_ms, factor, attempt);
    let max_extra = delay / RETRY_JITTER_DIVISOR;
    let extra = if max_extra == 0 {
        0
    } else {
        jitter_seed % (max_extra + 1)
    };
    delay.saturating_add(extra).min(MAX_RETRY_DELAY_MS)
}

fn retry_jitter_seed() -> u64 {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map(|()| u64::from_le_bytes(bytes))
        .unwrap_or(0)
}

/// Parse Retry-After (delta-seconds or HTTP-date) into a delay capped at 60s.
fn parse_retry_after_ms(value: &str, now: SystemTime) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        let seconds = value.parse::<u64>().unwrap_or(u64::MAX);
        return Some(seconds.min(MAX_RETRY_DELAY_MS / 1_000) * 1_000);
    }
    let target = parse_http_date_epoch(value)?;
    let now_secs = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    if target <= now_secs {
        return Some(0);
    }
    Some(((target - now_secs) as u64).min(MAX_RETRY_DELAY_MS / 1_000) * 1_000)
}

fn parse_http_date_epoch(value: &str) -> Option<i64> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    let (year, month, day, time) = match parts.as_slice() {
        [weekday, day, month, year, time, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            if year.len() != 4 {
                return None;
            }
            let year = parse_http_number(year, 4)? as i64;
            let month = http_month(month)?;
            let day = parse_http_number(day, 2)?;
            (year, month, day, *time)
        }
        [weekday, date, time, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            let mut date_parts = date.split('-');
            let day = parse_http_number(date_parts.next()?, 2)?;
            let month = http_month(date_parts.next()?)?;
            let year_token = date_parts.next()?;
            if date_parts.next().is_some() || year_token.len() != 2 {
                return None;
            }
            let short_year = parse_http_number(year_token, 2)?;
            let year = 1900 + i64::from(short_year) + if short_year >= 70 { 0 } else { 100 };
            (year, month, day, *time)
        }
        [weekday_token, month, day, time, year]
            if weekday_token.len() == 3 && !weekday_token.ends_with(',') =>
        {
            if year.len() != 4 {
                return None;
            }
            let year = parse_http_number(year, 4)? as i64;
            let month = http_month(month)?;
            let day = parse_http_number(day, 2)?;
            (year, month, day, *time)
        }
        _ => return None,
    };
    let (hour, minute, second) = parse_http_time(time)?;
    if !valid_http_date(year, month, day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let epoch = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    Some(epoch)
}

fn parse_http_number(token: &str, max_len: usize) -> Option<u32> {
    if token.is_empty() || token.len() > max_len || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<u32>().ok()
}

fn parse_http_time(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split(':');
    let hour = parse_http_number(parts.next()?, 2)?;
    let minute = parse_http_number(parts.next()?, 2)?;
    let second = parse_http_number(parts.next()?, 2)?;
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second))
}

fn http_month(value: &str) -> Option<u32> {
    for (index, month) in [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .enumerate()
    {
        if value.eq_ignore_ascii_case(month) {
            return Some(index as u32 + 1);
        }
    }
    None
}

fn valid_http_date(year: i64, month: u32, day: u32) -> bool {
    if year < 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let days = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Evaluate assertions in order, then captures regardless of assertion outcomes.
/// Returns assertion results and the first capture error (stops further captures).
pub fn evaluate_response(
    status: u16,
    body: &str,
    headers: &BTreeMap<String, String>,
    duration_ms: u64,
    directives: &Directives,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut BTreeSet<String>,
) -> (Vec<AssertionResult>, Option<String>) {
    collect_response_credentials(body, headers, known_values);
    let json: Result<Value, _> = serde_json::from_str(body);
    let assertions = evaluate_assertions(
        status,
        body,
        json.as_ref().ok(),
        headers,
        duration_ms,
        &directives.assertions,
    );

    let mut capture_error = None;
    for capture in &directives.captures {
        match evaluate_capture(status, body, &json, headers, capture) {
            Ok(value) => {
                if !value.is_empty() {
                    known_values.insert(value.clone());
                }
                captures.insert(capture.name.clone(), value);
            }
            Err(err) => {
                capture_error = Some(format!("capture `{}` failed: {err}", capture.name));
                break;
            }
        }
    }
    (assertions, capture_error)
}

pub fn evaluate_assertions(
    status: u16,
    body: &str,
    json: Option<&Value>,
    headers: &BTreeMap<String, String>,
    duration_ms: u64,
    assertions: &[Assertion],
) -> Vec<AssertionResult> {
    let match_actual = |passed: bool| if passed { "match" } else { "no match" }.to_string();
    assertions
        .iter()
        .map(|assertion| {
            let (passed, actual) = match &assertion.target {
                AssertTarget::Status { op, code } => {
                    let actual = status.to_string();
                    let passed = match op {
                        EqOp::Eq => status == *code,
                        EqOp::Ne => status != *code,
                    };
                    (passed, actual)
                }
                AssertTarget::Jsonpath { expr, op, literal } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                        };
                    };
                    let Some(value) = query_first(json, expr) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                        };
                    };
                    let actual = render_json_value(value);
                    let passed = match op {
                        JsonOp::Eq => actual == *literal,
                        JsonOp::Ne => actual != *literal,
                        JsonOp::Contains => actual.contains(literal),
                    };
                    (passed, actual)
                }
                AssertTarget::JsonpathMatches { expr, regex } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                        };
                    };
                    let Some(value) = query_first(json, expr) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                        };
                    };
                    let passed = regex.is_match(&render_json_value(value));
                    (passed, match_actual(passed))
                }
                AssertTarget::JsonpathExists { expr } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                        };
                    };
                    match query_first(json, expr) {
                        Some(_) => (true, "present".to_string()),
                        None => (false, "<missing>".to_string()),
                    }
                }
                AssertTarget::JsonpathType { expr, expected } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                        };
                    };
                    let Some(value) = query_first(json, expr) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                        };
                    };
                    let actual_type = JsonType::of(value);
                    (actual_type == *expected, actual_type.as_str().to_string())
                }
                AssertTarget::Schema { schema } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                        };
                    };
                    let errors = crate::jsonschema::validate(schema, json);
                    if errors.is_empty() {
                        (true, "valid".to_string())
                    } else {
                        (false, errors.join("; "))
                    }
                }
                AssertTarget::Header { name, op, literal } => {
                    let Some(actual) = header_value(headers, name) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                        };
                    };
                    let passed = match op {
                        JsonOp::Eq => actual == *literal,
                        JsonOp::Ne => actual != *literal,
                        JsonOp::Contains => actual.contains(literal),
                    };
                    (passed, actual)
                }
                AssertTarget::HeaderMatches { name, regex } => {
                    let Some(value) = header_value(headers, name) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                        };
                    };
                    let passed = regex.is_match(&value);
                    (passed, match_actual(passed))
                }
                AssertTarget::BodyContains { literal } => {
                    let passed = body.contains(literal);
                    (passed, match_actual(passed))
                }
                AssertTarget::BodyMatches { regex } => {
                    let passed = regex.is_match(body);
                    (passed, match_actual(passed))
                }
                AssertTarget::Duration { op, ms } => {
                    let passed = match op {
                        DurationOp::Lt => duration_ms < *ms,
                        DurationOp::Le => duration_ms <= *ms,
                        DurationOp::Gt => duration_ms > *ms,
                        DurationOp::Ge => duration_ms >= *ms,
                    };
                    (passed, format!("{duration_ms}ms"))
                }
            };
            AssertionResult {
                expr: assertion.expr.clone(),
                passed,
                actual,
            }
        })
        .collect()
}

fn evaluate_capture(
    status: u16,
    body: &str,
    json: &Result<Value, serde_json::Error>,
    headers: &BTreeMap<String, String>,
    capture: &Capture,
) -> Result<String, String> {
    match &capture.source {
        CaptureSource::Status => Ok(status.to_string()),
        CaptureSource::BodyRegex(regex) => {
            let caps = regex
                .regex()
                .captures(body)
                .ok_or_else(|| format!("body regex `{}` matched nothing", regex.pattern()))?;
            if regex.regex().captures_len() > 1 {
                caps.get(1).map(|m| m.as_str().to_string()).ok_or_else(|| {
                    format!(
                        "body regex `{}` capture group 1 did not participate",
                        regex.pattern()
                    )
                })
            } else {
                Ok(caps[0].to_string())
            }
        }
        CaptureSource::Jsonpath(expr) => {
            let json = json
                .as_ref()
                .map_err(|_| "response body is not JSON".to_string())?;
            let value = query_first(json, expr)
                .ok_or_else(|| format!("jsonpath `{expr}` matched nothing"))?;
            Ok(render_json_value(value))
        }
        CaptureSource::Header(name) => {
            header_value(headers, name).ok_or_else(|| format!("header `{name}` not found"))
        }
    }
}

fn header_value(headers: &BTreeMap<String, String>, name: &str) -> Option<String> {
    let mut values = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str());
    let first = values.next()?;
    let mut joined = first.to_string();
    for value in values {
        joined.push_str(", ");
        joined.push_str(value);
    }
    Some(joined)
}

fn add_cookie_request_values(header_value: &str, known: &mut BTreeSet<String>) {
    for pair in header_value.split(';') {
        if let Some((_, value)) = pair.split_once('=') {
            insert_cookie_value(value, known);
        }
    }
}

fn add_set_cookie_value(header_value: &str, known: &mut BTreeSet<String>) {
    let first = header_value.split(';').next().unwrap_or(header_value);
    if let Some((_, value)) = first.split_once('=') {
        insert_cookie_value(value, known);
    }
}

pub fn render_json_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| other.to_string()),
    }
}

fn query_first<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    value.query(path).ok()?.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_str;

    fn collect_dirs_and_empty() {
        let base = std::env::temp_dir().join(format!("suzi-run-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("b.http"), "GET https://x/b\n").unwrap();
        fs::write(base.join("a.http"), "GET https://x/a\n").unwrap();
        fs::write(base.join("sub/c.http"), "GET https://x/c\n").unwrap();
        fs::write(base.join("ignored.txt"), "GET https://x/d\n").unwrap();
        let files = collect_http_files(&base).unwrap();
        let displays: Vec<String> = files.iter().map(|p| normalize_display_path(p)).collect();
        let suffix: Vec<String> = displays
            .iter()
            .map(|d| d.rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(suffix, vec!["a.http", "b.http", "c.http"]);
        let empty = base.join("empty");
        fs::create_dir_all(&empty).unwrap();
        let err = collect_http_files(&empty).unwrap_err();
        assert!(err.to_string().contains("no .http files found"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_files_and_empty_dir_error() {
        collect_dirs_and_empty();
    }

    #[test]
    #[cfg(unix)]
    fn collect_dedupes_symlink_aliases_by_canonical_path() {
        use std::os::unix::fs::symlink;

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("suzi-run-dedupe-test-{pid}"));
        let outside = std::env::temp_dir().join(format!("suzi-run-dedupe-outside-{pid}"));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(base.join("a.http"), "GET https://x/a\n").unwrap();
        fs::write(outside.join("target.http"), "GET https://x/ext\n").unwrap();
        symlink(base.join("a.http"), base.join("link.http")).unwrap();

        let suffixes = |files: &[PathBuf]| -> Vec<String> {
            files
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect()
        };

        let files = collect_http_files(&base).unwrap();
        assert_eq!(suffixes(&files), vec!["a.http"]);

        fs::write(base.join("b.http"), "GET https://x/b\n").unwrap();
        symlink(base.join("a.http"), base.join("0-alias.http")).unwrap();
        symlink(outside.join("target.http"), base.join("ext-a.http")).unwrap();
        symlink(outside.join("target.http"), base.join("ext-b.http")).unwrap();
        let files = collect_http_files(&base).unwrap();
        assert_eq!(
            suffixes(&files),
            vec!["0-alias.http", "b.http", "ext-a.http"]
        );

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn status_assertions_and_actual() {
        let src = "\
# @assert status == 200
# @assert status != 404
# @assert status == 404
GET https://x/ping
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let results = evaluate_assertions(200, "", None, &BTreeMap::new(), 0, &d.assertions);
        assert_eq!(results.len(), 3);
        assert!(results[0].passed);
        assert_eq!(results[0].actual, "200");
        assert!(results[1].passed);
        assert!(!results[2].passed);
        assert_eq!(results[2].expr, "status == 404");
        assert_eq!(results[2].actual, "200");
    }

    #[test]
    fn jsonpath_assertions_and_rendering() {
        let src = "\
# @assert jsonpath $.data[0].id == u1
# @assert jsonpath $.data[0].id != u2
# @assert jsonpath $.data[0].id contains u
# @assert jsonpath $.data[0].id contains z
# @assert jsonpath $.data[0].n == 5
# @assert jsonpath $.data[0].b == true
# @assert jsonpath $.data[0].arr == [1,2]
# @assert jsonpath $.data[0].obj == {\"k\":\"v\"}
# @assert jsonpath $.data[0].missing == x
# @assert jsonpath $.data[0].missing != x
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(
            r#"{"data":[{"id":"u1","n":5,"b":true,"arr":[1,2],"obj":{"k":"v"}}]}"#,
        )
        .unwrap();
        let results = evaluate_assertions(200, "", Some(&json), &BTreeMap::new(), 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![
                true, true, true, false, true, true, true, true, false, false
            ]
        );
        assert_eq!(results[0].actual, "u1");
        assert_eq!(results[2].actual, "u1");
        assert_eq!(results[4].actual, "5");
        assert_eq!(results[5].actual, "true");
        assert_eq!(results[6].actual, "[1,2]");
        assert_eq!(results[7].actual, "{\"k\":\"v\"}");
        assert_eq!(results[8].actual, "<missing>");
        assert_eq!(results[9].actual, "<missing>");
    }

    #[test]
    fn exists_type_and_schema_assertions_evaluate() {
        let src = r#"# @assert jsonpath $.nil exists
# @assert jsonpath $.str type string
# @assert jsonpath $.num type number
# @assert jsonpath $.flag type boolean
# @assert jsonpath $.arr type array
# @assert jsonpath $.obj type object
# @assert jsonpath $.nil type null
# @assert jsonpath $.missing exists
# @assert jsonpath $.str type number
# @assert jsonpath $.missing type string
# @assert schema {"type":"object","required":["missing"],"properties":{"str":{"type":"number"}}}
GET https://x/x
"#;
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(
            r#"{"str":"top-secret","num":5,"flag":true,"arr":[1],"obj":{"id":"u1"},"nil":null}"#,
        )
        .unwrap();
        let results = evaluate_assertions(200, "", Some(&json), &BTreeMap::new(), 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![
                true, true, true, true, true, true, true, false, false, false, false
            ]
        );
        assert_eq!(results[0].actual, "present");
        assert_eq!(results[1].actual, "string");
        assert_eq!(results[6].actual, "null");
        assert_eq!(results[7].actual, "<missing>");
        assert_eq!(results[8].actual, "string");
        assert_eq!(results[9].actual, "<missing>");
        assert!(
            results[10]
                .actual
                .contains("$.str: expected number, got string")
        );
        assert!(
            results[10]
                .actual
                .contains("$.missing: required property is missing")
        );
        assert!(!results[10].actual.contains("top-secret"));
        let missing_json =
            evaluate_assertions(200, "", None, &BTreeMap::new(), 0, &d.assertions[..1]);
        assert!(!missing_json[0].passed);
        assert_eq!(missing_json[0].actual, "not JSON");
    }

    #[test]
    fn non_json_body_status_still_works_jsonpath_fails() {
        let src = "\
# @assert status == 200
# @assert jsonpath $.x != y
# @assert jsonpath $.x contains nothing
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let results = evaluate_assertions(200, "", None, &BTreeMap::new(), 0, &d.assertions);
        assert!(results[0].passed);
        assert!(!results[1].passed);
        assert_eq!(results[1].actual, "not JSON");
        assert!(!results[2].passed);
        assert_eq!(results[2].actual, "not JSON");
    }

    #[test]
    fn captures_render_scalars_and_composites() {
        let src = "\
# @capture token = jsonpath $.token
# @capture num = jsonpath $.num
# @capture flag = jsonpath $.flag
# @capture arr = jsonpath $.arr
# @capture obj = jsonpath $.obj
# @capture nested = jsonpath $.nested.x
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let body = r#"{"token":"abc","num":42,"flag":false,"arr":[1,2],"obj":{"k":"v"},"nested":{"x":"y"}}"#;
        let (assertions, err) =
            evaluate_response(200, body, &BTreeMap::new(), 0, d, &mut captures, &mut known);
        assert!(assertions.is_empty());
        assert_eq!(err, None);
        assert_eq!(captures.get("token").unwrap(), "abc");
        assert_eq!(captures.get("num").unwrap(), "42");
        assert_eq!(captures.get("flag").unwrap(), "false");
        assert_eq!(captures.get("arr").unwrap(), "[1,2]");
        assert_eq!(captures.get("obj").unwrap(), "{\"k\":\"v\"}");
        assert_eq!(captures.get("nested").unwrap(), "y");
        assert!(known.contains("abc"));
        assert!(known.contains("[1,2]"));
    }

    #[test]
    fn capture_after_failed_assert_still_runs() {
        let src = "\
# @assert status == 500
# @capture token = jsonpath $.token
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let (assertions, err) = evaluate_response(
            200,
            r#"{"token":"abc"}"#,
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        assert!(!assertions[0].passed);
        assert_eq!(err, None);
        assert_eq!(captures.get("token").unwrap(), "abc");
    }

    #[test]
    fn capture_failure_stops_later_captures_keeps_earlier() {
        let src = "\
# @capture first = jsonpath $.a
# @capture second = jsonpath $.missing
# @capture third = jsonpath $.b
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let (_, err) = evaluate_response(
            200,
            r#"{"a":"one","b":"two"}"#,
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"));
        assert!(err.contains("matched nothing"));
        assert_eq!(captures.get("first").unwrap(), "one");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));

        // Non-JSON body fails capture too.
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let (_, err) = evaluate_response(
            200,
            "not json",
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        assert!(err.unwrap().contains("response body is not JSON"));
    }

    #[test]
    fn header_assertions_case_insensitive_and_duplicate_join() {
        let src = "\
# @assert header X-Dup == \"one, two\"
# @assert header x-token != other
# @assert header X-Token contains hdr
# @assert header X-Missing == x
# @assert header X-Missing != x
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let headers = BTreeMap::from([
            ("x-dup".to_string(), "one, two".to_string()),
            ("x-token".to_string(), "hdr-abc".to_string()),
        ]);
        let results = evaluate_assertions(200, "", None, &headers, 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(checks, vec![true, true, true, false, false]);
        assert_eq!(results[0].actual, "one, two");
        assert_eq!(results[3].actual, "<missing>");
        assert_eq!(results[4].actual, "<missing>");

        let duplicate_keys = BTreeMap::from([
            ("X-Dup".to_string(), "one".to_string()),
            ("x-dup".to_string(), "two".to_string()),
        ]);
        let results = evaluate_assertions(
            200,
            "",
            None,
            &duplicate_keys,
            0,
            &[d.assertions[0].clone()],
        );
        assert!(results[0].passed);
        assert_eq!(results[0].actual, "one, two");
    }

    #[test]
    fn header_captures_work_without_json_and_failure_stops_later() {
        let src = "\
# @assert header X-Token contains hdr
# @capture first = header X-Token
# @capture second = header X-Missing
# @capture third = header X-Dup
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let headers = BTreeMap::from([
            ("x-token".to_string(), "hdr-abc".to_string()),
            ("x-dup".to_string(), "one, two".to_string()),
        ]);
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let (assertions, err) =
            evaluate_response(200, "not json", &headers, 0, d, &mut captures, &mut known);
        assert!(assertions[0].passed);
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"), "{err}");
        assert!(err.contains("header `X-Missing` not found"), "{err}");
        assert_eq!(captures.get("first").unwrap(), "hdr-abc");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));
        assert!(known.contains("hdr-abc"));
    }

    #[test]
    fn status_and_body_regex_captures_work_without_json() {
        let src = "\
# @capture code = status
# @capture full = body regex token=[^;]+
# @capture group = body regex token=([^;]+)
# @capture first = body regex (token)=([^;]+)
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let (assertions, err) = evaluate_response(
            201,
            "token=abc-123; other=zzz",
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        assert!(assertions.is_empty());
        assert_eq!(err, None);
        assert_eq!(captures.get("code").unwrap(), "201");
        assert_eq!(captures.get("full").unwrap(), "token=abc-123");
        assert_eq!(captures.get("group").unwrap(), "abc-123");
        assert_eq!(captures.get("first").unwrap(), "token");
        for value in ["201", "token=abc-123", "abc-123", "token"] {
            assert!(known.contains(value), "missing known value {value}");
        }
    }

    #[test]
    fn body_regex_capture_errors_stop_later_captures_without_body_leak() {
        let src = "\
# @capture first = status
# @capture second = body regex ^absent$
# @capture third = status
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let body = "other=SECRET_BODY_1234";
        let (_, err) =
            evaluate_response(200, body, &BTreeMap::new(), 0, d, &mut captures, &mut known);
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"), "{err}");
        assert!(err.contains("matched nothing"), "{err}");
        assert!(!err.contains("SECRET_BODY_1234"), "{err}");
        assert_eq!(captures.get("first").unwrap(), "200");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));

        let src = "\
# @capture first = status
# @capture second = body regex (never)|line
# @capture third = status
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let body = "line=SECRET_BODY_5678";
        let (_, err) =
            evaluate_response(200, body, &BTreeMap::new(), 0, d, &mut captures, &mut known);
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"), "{err}");
        assert!(err.contains("capture group 1 did not participate"), "{err}");
        assert!(!err.contains("SECRET_BODY_5678"), "{err}");
        assert_eq!(captures.get("first").unwrap(), "200");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));
    }

    #[test]
    fn body_and_matches_assertions_render_match_actuals() {
        let src = r#"
# @assert body contains "id":"u1"
# @assert body contains absent
# @assert body matches ^\{"data":\[\{"id":"u[0-9]"\}\]\}$
# @assert body matches ^nope
# @assert jsonpath $.data[0].id matches ^u[0-9]$
# @assert jsonpath $.data[0].id matches ^x
# @assert jsonpath $.data[0].id matches ^u1-ish$
# @assert header X-Dup matches ^one, two$
# @assert header X-Dup matches ^one$
# @assert header X-Missing matches .
GET https://x/x
"#;
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(r#"{"data":[{"id":"u1"}]}"#).unwrap();
        let body = r#"{"data":[{"id":"u1"}]}"#;
        let headers = BTreeMap::from([("x-dup".to_string(), "one, two".to_string())]);
        let results = evaluate_assertions(200, body, Some(&json), &headers, 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![
                true, false, true, false, true, false, false, true, false, false
            ]
        );
        for index in [0, 2, 4, 7] {
            assert_eq!(results[index].actual, "match", "assertion {index}");
        }
        for index in [1, 3, 5, 6, 8] {
            assert_eq!(results[index].actual, "no match", "assertion {index}");
        }
        assert_eq!(results[9].actual, "<missing>");

        let results = evaluate_assertions(
            200,
            "not json",
            None,
            &BTreeMap::new(),
            0,
            &[d.assertions[4].clone(), d.assertions[5].clone()],
        );
        assert!(!results[0].passed);
        assert_eq!(results[0].actual, "not JSON");
        assert_eq!(results[1].actual, "not JSON");
    }

    #[test]
    fn jsonpath_matches_uses_scalar_rendering_and_missing_actual() {
        let src = "\
# @assert jsonpath $.n matches ^5$
# @assert jsonpath $.b matches ^true$
# @assert jsonpath $.arr matches ^\\[1,2\\]$
# @assert jsonpath $.missing matches .
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(r#"{"n":5,"b":true,"arr":[1,2]}"#).unwrap();
        let results = evaluate_assertions(200, "", Some(&json), &BTreeMap::new(), 0, &d.assertions);
        assert!(results[0].passed);
        assert!(results[1].passed);
        assert!(results[2].passed);
        assert!(!results[3].passed);
        assert_eq!(results[3].actual, "<missing>");
    }

    #[test]
    fn duration_assertions_compare_all_operators_and_report_ms() {
        let src = "\
# @assert duration < 43
# @assert duration < 42
# @assert duration <= 42
# @assert duration <= 41
# @assert duration > 41
# @assert duration > 42
# @assert duration >= 42
# @assert duration >= 43
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let results = evaluate_assertions(200, "", None, &BTreeMap::new(), 42, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![true, false, true, false, true, false, true, false]
        );
        assert!(results.iter().all(|r| r.actual == "42ms"));

        let mut captures = BTreeMap::new();
        let mut known = BTreeSet::new();
        let (results, err) = evaluate_response(
            200,
            "ok",
            &BTreeMap::new(),
            42,
            d,
            &mut captures,
            &mut known,
        );
        assert_eq!(err, None);
        assert!(results[2].passed);
        assert_eq!(results[2].actual, "42ms");
    }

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

    #[test]
    fn oauth_form_encode_escapes_reserved_bytes() {
        assert_eq!(form_encode("a b&c=d/%+~-._"), "a+b%26c%3Dd%2F%25%2B~-._");
    }

    #[test]
    fn oauth_form_bodies_cover_all_grants_and_optional_fields() {
        let credentials = OAuthGrant::ClientCredentials {
            client_id: "client id&x".into(),
            client_secret: "s/+=".into(),
            scope: Some("read write".into()),
        };
        assert_eq!(
            oauth_form_body(&credentials),
            "grant_type=client_credentials&client_id=client+id%26x&client_secret=s%2F%2B%3D&scope=read+write"
        );
        let credentials_no_scope = OAuthGrant::ClientCredentials {
            client_id: "c".into(),
            client_secret: "s".into(),
            scope: None,
        };
        assert_eq!(
            oauth_form_body(&credentials_no_scope),
            "grant_type=client_credentials&client_id=c&client_secret=s"
        );

        let refresh = OAuthGrant::RefreshToken {
            client_id: "client id&x".into(),
            client_secret: Some("sec+r=t".into()),
            refresh_token: "refresh tok&en".into(),
            scope: Some("read write".into()),
        };
        assert_eq!(
            oauth_form_body(&refresh),
            "grant_type=refresh_token&client_id=client+id%26x&refresh_token=refresh+tok%26en&client_secret=sec%2Br%3Dt&scope=read+write"
        );
        let refresh_required_only = OAuthGrant::RefreshToken {
            client_id: "c".into(),
            client_secret: None,
            refresh_token: "r".into(),
            scope: None,
        };
        assert_eq!(
            oauth_form_body(&refresh_required_only),
            "grant_type=refresh_token&client_id=c&refresh_token=r"
        );

        let code = OAuthGrant::AuthorizationCode {
            client_id: "c&1".into(),
            client_secret: Some("s 2".into()),
            code: "a+b/c=".into(),
            redirect_uri: "https://app.example/cb?x=1&y=2".into(),
            code_verifier: Some("v~._-".into()),
            scope: Some("openid profile".into()),
        };
        assert_eq!(
            oauth_form_body(&code),
            "grant_type=authorization_code&client_id=c%261&code=a%2Bb%2Fc%3D&redirect_uri=https%3A%2F%2Fapp.example%2Fcb%3Fx%3D1%26y%3D2&client_secret=s+2&code_verifier=v~._-&scope=openid+profile"
        );
        let code_required_only = OAuthGrant::AuthorizationCode {
            client_id: "c".into(),
            client_secret: None,
            code: "x".into(),
            redirect_uri: "u".into(),
            code_verifier: None,
            scope: None,
        };
        assert_eq!(
            oauth_form_body(&code_required_only),
            "grant_type=authorization_code&client_id=c&code=x&redirect_uri=u"
        );
    }

    #[test]
    fn retry_delay_applies_backoff_and_caps_at_60s() {
        assert_eq!(retry_delay_ms(250, 1, 2), 250);
        assert_eq!(retry_delay_ms(250, 2, 2), 250);
        assert_eq!(retry_delay_ms(250, 2, 3), 500);
        assert_eq!(retry_delay_ms(250, 2, 4), 1000);
        assert_eq!(retry_delay_ms(500, 10, 5), 60_000);
        assert_eq!(retry_delay_ms(120_000, 1, 2), 60_000);
        assert_eq!(retry_delay_ms(u64::MAX, 10, 10), 60_000);
    }

    #[test]
    fn retry_jitter_is_bounded_and_deterministic() {
        assert_eq!(retry_delay_with_jitter(250, 2, 3, 0), 500);
        assert_eq!(retry_delay_with_jitter(250, 2, 3, 100), 600);
        for seed in [1, 50, 99, u64::MAX] {
            let delay = retry_delay_with_jitter(250, 2, 3, seed);
            assert!((500..=600).contains(&delay), "seed={seed} delay={delay}");
        }
        assert_eq!(retry_delay_with_jitter(120_000, 1, 2, u64::MAX), 60_000);
        assert_eq!(retry_delay_with_jitter(500, 10, 5, 1), 60_000);
        assert_eq!(retry_delay_with_jitter(1, 1, 2, u64::MAX), 1);
    }

    #[test]
    fn retry_after_parses_seconds_http_dates_caps_and_invalid() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_773);
        assert_eq!(parse_retry_after_ms("5", now), Some(5_000));
        assert_eq!(parse_retry_after_ms(" 0 ", now), Some(0));
        assert_eq!(parse_retry_after_ms("300", now), Some(60_000));
        assert_eq!(
            parse_retry_after_ms("999999999999999999999999999", now),
            Some(60_000)
        );
        assert_eq!(
            parse_retry_after_ms("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(4_000)
        );
        assert_eq!(
            parse_retry_after_ms("Sunday, 06-Nov-94 08:49:37 GMT", now),
            Some(4_000)
        );
        assert_eq!(
            parse_retry_after_ms("Sun Nov  6 08:49:37 1994", now),
            Some(4_000)
        );
        let earlier = UNIX_EPOCH + Duration::from_secs(784_111_700);
        assert_eq!(
            parse_retry_after_ms("Sun, 06 Nov 1994 08:49:37 GMT", earlier),
            Some(60_000)
        );
        let later = UNIX_EPOCH + Duration::from_secs(784_111_800);
        assert_eq!(
            parse_retry_after_ms("Sun, 06 Nov 1994 08:49:37 GMT", later),
            Some(0)
        );
        for invalid in [
            "",
            "abc",
            "-1",
            "5.5",
            "Sun, 32 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 PST",
            "Sun, 06 Nov 94 08:49:37 GMT",
            "Sunday, 06-Nov-1994 08:49:37 GMT",
            "Sun Nov  6 08:49:37",
        ] {
            assert_eq!(
                parse_retry_after_ms(invalid, now),
                None,
                "invalid value {invalid:?}"
            );
        }
    }

    #[test]
    fn retryable_statuses_are_exactly_the_five_contract_codes() {
        for status in [429, 500, 502, 503, 504] {
            assert!(is_retryable_status(status), "{status}");
        }
        for status in [200, 204, 400, 401, 404, 408, 501, 505] {
            assert!(!is_retryable_status(status), "{status}");
        }
    }

    #[test]
    fn keyring_backend_is_lazy_and_unavailable_is_a_config_error() {
        use crate::secrets::keyring_test_support::{self, TestFailure};
        let _guard = keyring_test_support::install();
        let root =
            std::env::temp_dir().join(format!("suzi-run-keyring-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("suzi.toml"), "[secrets]\nbackend = \"keyring\"\n").unwrap();
        keyring_test_support::set_failure(TestFailure::BuildPlatform);
        let mut options = RunOptions::new(root.clone());
        options.dry_run = true;

        // No secret references: keyring availability is not required and no plaintext store is created.
        fs::write(root.join("plain.http"), "GET https://x/plain\n").unwrap();
        let out = run_path(&root.join("plain.http"), &options).unwrap();
        assert_eq!(out.summary.total, 1);
        assert!(out.results[0].error.is_none(), "{:?}", out.results[0].error);
        assert!(!root.join(".suzi").exists());

        // Env-satisfied secret reference: keyring is never consulted.
        unsafe { std::env::set_var("SUZI_SECRET_KEYRING_LAZY_ENV", "env-value-778") };
        fs::write(
            root.join("env.http"),
            "GET https://x/env?t={{secret:keyring_lazy_env}}\n",
        )
        .unwrap();
        let out = run_path(&root.join("env.http"), &options).unwrap();
        assert!(out.results[0].error.is_none(), "{:?}", out.results[0].error);
        assert!(out.known_values.contains("env-value-778"));
        unsafe { std::env::remove_var("SUZI_SECRET_KEYRING_LAZY_ENV") };

        // Keyring lookup resolves when env/env-file do not supply the secret.
        keyring_test_support::set_failure(TestFailure::None);
        secrets::keyring_set_secret(&root, "keyring_live", "keyring-value-991").unwrap();
        fs::write(
            root.join("kr.http"),
            "GET https://x/kr?t={{secret:keyring_live}}\n",
        )
        .unwrap();
        let out = run_path(&root.join("kr.http"), &options).unwrap();
        assert!(out.results[0].error.is_none(), "{:?}", out.results[0].error);
        assert!(out.results[0].url.contains("keyring-value-991"));
        assert!(out.known_values.contains("keyring-value-991"));

        // Missing keyring entry stays an ordinary per-request failure.
        fs::write(
            root.join("missing.http"),
            "GET https://x/m?t={{secret:keyring_absent_name}}\n",
        )
        .unwrap();
        let out = run_path(&root.join("missing.http"), &options).unwrap();
        assert_eq!(out.summary.failed, 1);
        let err = out.results[0].error.as_deref().unwrap();
        assert!(
            err.contains("missing secret `keyring_absent_name`"),
            "{err}"
        );

        // Unavailable keyring surfaces as a config error with a redacted message.
        keyring_test_support::set_failure(TestFailure::BuildPlatform);
        fs::write(
            root.join("unavailable.http"),
            "GET https://x/u?t={{secret:keyring_live}}\n",
        )
        .unwrap();
        let err = run_path(&root.join("unavailable.http"), &options).unwrap_err();
        match err {
            RunFailure::Config(message) => {
                assert!(
                    message.contains("failed to access keyring secret store for project"),
                    "{message}"
                );
                assert!(!message.contains("keyring-value-991"), "{message}");
            }
            other => panic!("expected config error, got {other:?}"),
        }
        assert!(!root.join(".suzi/secrets.local.toml").exists());
        assert!(!root.join(".suzi").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn browser_spawn_reaps_child_process() {
        let pid_file =
            std::env::temp_dir().join(format!("suzi-browser-reaper-{}.pid", std::process::id()));
        let _ = fs::remove_file(&pid_file);
        let script = format!("echo $$ > '{}'; sleep 0.05", pid_file.display());
        let mut command = Command::new("sh");
        command.args(["-c", &script]);
        spawn_browser_command(command);
        let mut pid = None;
        for _ in 0..100 {
            if let Ok(text) = fs::read_to_string(&pid_file)
                && let Ok(value) = text.trim().parse::<u32>()
            {
                pid = Some(value);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid = pid.expect("browser helper did not start");
        let proc_path = PathBuf::from(format!("/proc/{pid}"));
        let mut reaped = false;
        for _ in 0..300 {
            if !proc_path.exists() {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = fs::remove_file(&pid_file);
        assert!(reaped, "browser helper process {pid} was not reaped");
    }

    #[test]
    fn run_queue_keeps_order_and_refills_free_workers() {
        let doubled = run_queue(50, 4, &|| false, |_: &mut (), index| Ok(index * 2)).unwrap();
        assert_eq!(doubled, (0..50).map(|index| index * 2).collect::<Vec<_>>());
        assert!(
            run_queue(0, 4, &|| false, |_: &mut (), index| Ok(index))
                .unwrap()
                .is_empty()
        );

        // Index 0 can only finish once every other index has run, so one worker must take them all.
        let (sender, receiver) = std::sync::mpsc::channel();
        let (sender, receiver) = (
            std::sync::Mutex::new(sender),
            std::sync::Mutex::new(receiver),
        );
        let order = run_queue(6, 2, &|| false, |_: &mut (), index| {
            if index == 0 {
                let receiver = receiver.lock().unwrap();
                for _ in 1..6 {
                    receiver
                        .recv_timeout(Duration::from_secs(10))
                        .map_err(|_| RunFailure::Config("worker waited for a batch".into()))?;
                }
            } else {
                sender.lock().unwrap().send(()).unwrap();
            }
            Ok(index)
        })
        .unwrap();
        assert_eq!(order, [0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn run_queue_stops_on_cancel_error_and_panic() {
        let started = AtomicUsize::new(0);
        let run = |cancel_after: usize, fail: &(dyn Fn(usize) -> Result<(), RunFailure> + Sync)| {
            started.store(0, Ordering::SeqCst);
            let cancelled = || started.load(Ordering::SeqCst) >= cancel_after;
            let outcome = run_queue(1000, 2, &cancelled, |_: &mut (), index| {
                started.fetch_add(1, Ordering::SeqCst);
                fail(index)?;
                std::thread::sleep(Duration::from_millis(1));
                Ok(())
            });
            (
                outcome.unwrap_err().to_string(),
                started.load(Ordering::SeqCst),
            )
        };
        let (error, count) = run(4, &|_| Ok(()));
        assert_eq!(error, "run cancelled");
        assert!(count <= 5, "{count}");

        let (error, count) = run(usize::MAX, &|index| match index {
            0 => {
                std::thread::sleep(Duration::from_millis(20));
                Err(RunFailure::Config("first".into()))
            }
            1 => Err(RunFailure::Config("second".into())),
            _ => Ok(()),
        });
        assert_eq!(error, "first");
        assert!(count < 1000, "{count}");

        let (error, count) = run(usize::MAX, &|index| {
            assert!(index != 3, "expected test panic");
            Ok(())
        });
        assert_eq!(error, "parallel request worker panicked");
        assert!(count < 1000, "{count}");

        // A cancellation that arrives after the last request started does not discard the run.
        let last = AtomicBool::new(false);
        let done = run_queue(
            3,
            1,
            &|| last.load(Ordering::SeqCst),
            |_: &mut (), index| {
                last.store(index == 2, Ordering::SeqCst);
                Ok(index)
            },
        );
        assert_eq!(done.unwrap(), [0, 1, 2]);
    }
}

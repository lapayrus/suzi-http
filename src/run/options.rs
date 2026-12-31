//! Run options and validation of command-line values.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::results::StreamSink;
use super::select::RequestTarget;
use crate::output::BodyLimit;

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
    /// Keep secrets and captured values in recorded fixtures instead of placeholders.
    pub record_raw: bool,
    /// Replay saved response fixtures from this directory without network calls.
    pub replay: Option<PathBuf>,
    /// Write `@snapshot` files instead of comparing with them.
    pub update_snapshots: bool,
    /// OpenAPI document from `--spec` that responses are checked against.
    pub spec: Option<PathBuf>,
    /// Explicit project config path from `--config`; None loads `<root>/suzi.toml` if present.
    pub config: Option<PathBuf>,
    /// Extra per-call redaction rules from MCP (never allow entries).
    pub extra_redaction: Option<crate::redact::RawRedaction>,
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
    /// CSV, JSON, or NDJSON file from `--data`; the selection runs once per row.
    pub data: Option<PathBuf>,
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
            record_raw: false,
            replay: None,
            update_snapshots: false,
            spec: None,
            config: None,
            extra_redaction: None,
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
            data: None,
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

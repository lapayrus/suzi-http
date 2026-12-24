use std::fs;
use std::path::{Path, PathBuf};

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ServerCapabilities, ServerConfig};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, ServerHandler, ServiceExt, schemars, tool, tool_handler, tool_router};
use serde::Deserialize;
use serde_json::json;

use crate::errors::SuziError;
use crate::parser;
use crate::run::{self, RunOptions};
use crate::vars;

const DEFAULT_PATTERN: &str = "**/*.http";
const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn tool_error(tool: &str, error: SuziError) -> CallToolResult {
    CallToolResult::structured_error(error.with_tool(tool).envelope())
}

#[derive(Debug)]
struct ArgumentProblem {
    message: String,
    argument: Option<String>,
}

fn argument_error(tool: &str, problem: ArgumentProblem) -> SuziError {
    let sanitized = replace_quoted_values(&problem.message);
    let error = SuziError::usage(format!("invalid arguments for tool `{tool}`: {sanitized}"))
        .with_tool(tool);
    match problem.argument {
        Some(argument) => error.with_argument(argument),
        None => error,
    }
}

fn replace_quoted_values(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '`' {
            let quote = ch;
            out.push(quote);
            let mut closed = false;
            let mut escaped = false;
            for next in chars.by_ref() {
                if quote == '"' && !escaped && next == '\\' {
                    escaped = true;
                    continue;
                }
                if !escaped && next == quote {
                    closed = true;
                    break;
                }
                escaped = false;
            }
            out.push_str("***");
            if closed {
                out.push(quote);
            } else {
                break;
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn infer_argument(value: &serde_json::Value, message: &str) -> Option<String> {
    for marker in ["missing field `", "duplicate field `"] {
        if let Some(rest) = message.strip_prefix(marker)
            && let Some(end) = rest.find('`')
        {
            return Some(rest[..end].to_string());
        }
    }
    if (message.starts_with("invalid type")
        || message.starts_with("invalid value")
        || message.starts_with("invalid length"))
        && let Some(object) = value.as_object()
        && object.len() == 1
    {
        return object.keys().next().cloned();
    }
    None
}

/// Wraps tool arguments so schema/type errors become MCP tool errors instead of JSON-RPC protocol errors.
#[derive(Debug)]
struct Lenient<T>(Result<T, ArgumentProblem>);

impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for Lenient<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(Self(T::deserialize(&value).map_err(|e| {
            let message = e.to_string();
            let argument = infer_argument(&value, &message);
            ArgumentProblem { message, argument }
        })))
    }
}

impl<T: schemars::JsonSchema> schemars::JsonSchema for Lenient<T> {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        T::schema_name()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        T::json_schema(generator)
    }
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct ListRequestsArgs {
    /// Glob pattern for .http files. The default, `**/*.http`, skips hidden folders, node_modules, target, and .gitignore matches; name such a folder in the pattern to include it
    #[serde(default)]
    pattern: Option<String>,
    /// Only list requests matching any listed tag; empty or omitted means no tag filter
    #[serde(default)]
    tags: Option<Vec<String>>,
    /// Only list requests whose name equals one listed name; empty or omitted means no name filter
    #[serde(default)]
    request: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct ValidateArgs {
    /// Glob pattern for .http files. The default, `**/*.http`, skips hidden folders, node_modules, target, and .gitignore matches; name such a folder in the pattern to include it
    #[serde(default)]
    pattern: Option<String>,
    /// Inline .http source to check instead of files; cannot combine with pattern, and relative file directives resolve from the server root
    #[serde(default)]
    source: Option<String>,
    /// CSV, JSON, or NDJSON file you will pass to run_requests as data; its columns count as defined variables
    #[serde(default)]
    data: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
struct RunRequestsArgs {
    /// Glob pattern for .http files. The default, `**/*.http`, skips hidden folders, node_modules, target, and .gitignore matches; name such a folder in the pattern to include it
    #[serde(default)]
    pattern: Option<String>,
    /// Inline .http source to run instead of files; cannot combine with pattern, and relative file directives resolve from the server root
    #[serde(default)]
    source: Option<String>,
    /// Plain variable overrides as a name-to-value object; they beat file and environment values (never pass secrets)
    #[serde(default)]
    vars: Option<std::collections::BTreeMap<String, String>>,
    /// CSV file with a header row, JSON array of objects, or NDJSON file inside the server root: run the selection once per row with its columns as variables. Results carry the 1-based `row`. Cells are not redacted (never put secrets there). Cannot combine with session, record, replay, or @download
    #[serde(default)]
    data: Option<String>,
    /// Resolve variables and print requests without sending HTTP (default false)
    #[serde(default)]
    dry_run: Option<bool>,
    /// Only run requests matching any listed tag; empty or omitted means no tag filter
    #[serde(default)]
    tags: Option<Vec<String>>,
    /// Only run requests whose name equals one listed name; empty or omitted means no name filter
    #[serde(default)]
    request: Option<Vec<String>>,
    /// Include earlier same-file capture dependencies of selected requests transitively (default false)
    #[serde(default)]
    with_deps: Option<bool>,
    /// Named environment from `suzi.toml`
    #[serde(default)]
    env: Option<String>,
    /// Explicit config path (relative paths resolve from the current directory)
    #[serde(default)]
    config: Option<String>,
    /// Search parent directories for suzi.toml when config is omitted (confined to the server root; default false)
    #[serde(default)]
    discover_config: Option<bool>,
    /// Stop after the first failed request (default false)
    #[serde(default)]
    fail_fast: Option<bool>,
    /// Fail 4xx/5xx responses of requests that have no assertions (default false; such results carry `unasserted: true` either way)
    #[serde(default)]
    fail_on_status: Option<bool>,
    /// Stream recognized SSE and NDJSON responses as redacted events in the returned JSON aggregate (default false)
    #[serde(default)]
    stream: Option<bool>,
    /// Maximum concurrent requests (default 1; requests wait for the captures they use; >1 rejects OAuth, sessions)
    #[serde(default)]
    jobs: Option<u64>,
    /// Dotenv-style env file providing plain variables and secrets
    #[serde(default)]
    env_file: Option<String>,
    /// Session name for cookies and OAuth tokens
    #[serde(default)]
    session: Option<String>,
    /// Request timeout override in seconds (must be greater than 0)
    #[serde(default)]
    timeout: Option<u64>,
    /// Response (and dry-run request) body display limit in bytes or `full`
    #[serde(default)]
    body_limit: Option<String>,
    /// Shorten passing requests to status, timing, and an assertion count; failures keep full detail (default false; recommended unless you need a passing response)
    #[serde(default)]
    compact: Option<bool>,
    /// PEM CA certificate bundle trusted for HTTPS requests
    #[serde(default)]
    cacert: Option<String>,
    /// Client certificate path (requires client_key)
    #[serde(default)]
    client_cert: Option<String>,
    /// Client private key path (requires client_cert)
    #[serde(default)]
    client_key: Option<String>,
    /// Record completed responses as fixtures under this directory, with placeholders for known secrets and captured values
    #[serde(default)]
    record: Option<String>,
    /// Replay saved fixtures from this directory without network calls
    #[serde(default)]
    replay: Option<String>,
    /// Save responses of requests with `# @snapshot` as their new snapshots instead of comparing (default false; needs allow_mutating)
    #[serde(default)]
    update_snapshots: Option<bool>,
    /// OpenAPI document (YAML or JSON) to check each response against: status, content type, and JSON body schema become ordinary assertions; anything not checked is listed in `warnings`
    #[serde(default)]
    spec: Option<String>,
    /// Disable launching a browser for OAuth (default true; browser OAuth fails unless false)
    #[serde(default)]
    no_browser: Option<bool>,
    /// Seconds to wait for an OAuth browser callback (must be greater than 0)
    #[serde(default)]
    oauth_login_timeout: Option<u64>,
    /// Allow live non-GET requests, `@download` writes, and OAuth token exchanges (default false; live runs are GET-only without OAuth token acquisition by default)
    #[serde(default)]
    allow_mutating: Option<bool>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct ListEnvironmentsArgs {}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct ListSecretsArgs {}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct ListSessionsArgs {}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct GetSchemaArgs {}

#[derive(Debug, Clone)]
pub struct SuziServer {
    tool_router: ToolRouter<Self>,
}

impl SuziServer {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }
}

impl Default for SuziServer {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router]
impl SuziServer {
    #[tool(
        name = "list_requests",
        description = "List requests from .http files matching a glob pattern, optionally filtered by tags or exact request names. Secret placeholders are shown as *** and other placeholders stay literal.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_requests(
        &self,
        Parameters(args): Parameters<Lenient<ListRequestsArgs>>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, String> {
        let args = match args.0 {
            Ok(args) => args,
            Err(problem) => {
                return Ok(tool_error(
                    "list_requests",
                    argument_error("list_requests", problem),
                ));
            }
        };
        let cancelled = context.ct.clone();
        let result = tokio::task::spawn_blocking(move || {
            if cancelled.is_cancelled() {
                return Err(SuziError::cancelled("request cancelled"));
            }
            let root = current_root()?;
            list_requests_impl(&args, &root)
        })
        .await
        .map_err(|e| SuziError::internal(format!("list_requests task failed: {e}")))
        .and_then(|result| result);
        match result {
            Ok(value) => Ok(CallToolResult::structured(value)),
            Err(error) => Ok(tool_error("list_requests", error)),
        }
    }

    #[tool(
        name = "describe_requests",
        description = "Describe requests from .http files matching a glob pattern with masked structured metadata: method, redacted URL, headers, body type/template, tags, assertions, captures, required/provided variables, static requires/provides dependency lists, OAuth/GraphQL/form/download directives, mutating flag, 1-based request index, and file. Secret placeholders are shown as *** and other placeholders stay literal; raw secret values are never resolved or exposed.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn describe_requests(
        &self,
        Parameters(args): Parameters<Lenient<ListRequestsArgs>>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, String> {
        let args = match args.0 {
            Ok(args) => args,
            Err(problem) => {
                return Ok(tool_error(
                    "describe_requests",
                    argument_error("describe_requests", problem),
                ));
            }
        };
        let cancelled = context.ct.clone();
        let result = tokio::task::spawn_blocking(move || {
            if cancelled.is_cancelled() {
                return Err(SuziError::cancelled("request cancelled"));
            }
            let root = current_root()?;
            describe_requests_impl(&args, &root)
        })
        .await
        .map_err(|e| SuziError::internal(format!("describe_requests task failed: {e}")))
        .and_then(|result| result);
        match result {
            Ok(value) => Ok(CallToolResult::structured(value)),
            Err(error) => Ok(tool_error("describe_requests", error)),
        }
    }

    #[tool(
        name = "list_environments",
        description = "List environment names defined under [environments.<name>] in the project suzi.toml. Returns names only, never environment variable values.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_environments(
        &self,
        Parameters(args): Parameters<Lenient<ListEnvironmentsArgs>>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, String> {
        let _args = match args.0 {
            Ok(args) => args,
            Err(problem) => {
                return Ok(tool_error(
                    "list_environments",
                    argument_error("list_environments", problem),
                ));
            }
        };
        let cancelled = context.ct.clone();
        let result = tokio::task::spawn_blocking(move || {
            if cancelled.is_cancelled() {
                return Err(SuziError::cancelled("request cancelled"));
            }
            let root = current_root()?;
            list_environments_impl(&root)
        })
        .await
        .map_err(|e| SuziError::internal(format!("list_environments task failed: {e}")))
        .and_then(|result| result);
        match result {
            Ok(value) => Ok(CallToolResult::structured(value)),
            Err(error) => Ok(tool_error("list_environments", error)),
        }
    }

    #[tool(
        name = "list_secrets",
        description = "List stored secret names from the configured secret backend for the server working-directory root. Returns names only, never values, and does not read secret values.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_secrets(
        &self,
        Parameters(args): Parameters<Lenient<ListSecretsArgs>>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, String> {
        let _args = match args.0 {
            Ok(args) => args,
            Err(problem) => {
                return Ok(tool_error(
                    "list_secrets",
                    argument_error("list_secrets", problem),
                ));
            }
        };
        let cancelled = context.ct.clone();
        let result = tokio::task::spawn_blocking(move || {
            if cancelled.is_cancelled() {
                return Err(SuziError::cancelled("request cancelled"));
            }
            let root = current_root()?;
            list_secrets_impl(&root)
        })
        .await
        .map_err(|e| SuziError::internal(format!("list_secrets task failed: {e}")))
        .and_then(|result| result);
        match result {
            Ok(value) => Ok(CallToolResult::structured(value)),
            Err(error) => Ok(tool_error("list_secrets", error)),
        }
    }

    #[tool(
        name = "list_sessions",
        description = "List persisted session names under the server working-directory root. Returns names only, never session contents.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_sessions(
        &self,
        Parameters(args): Parameters<Lenient<ListSessionsArgs>>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, String> {
        let _args = match args.0 {
            Ok(args) => args,
            Err(problem) => {
                return Ok(tool_error(
                    "list_sessions",
                    argument_error("list_sessions", problem),
                ));
            }
        };
        let cancelled = context.ct.clone();
        let result = tokio::task::spawn_blocking(move || {
            if cancelled.is_cancelled() {
                return Err(SuziError::cancelled("request cancelled"));
            }
            let root = current_root()?;
            list_sessions_impl(&root)
        })
        .await
        .map_err(|e| SuziError::internal(format!("list_sessions task failed: {e}")))
        .and_then(|result| result);
        match result {
            Ok(value) => Ok(CallToolResult::structured(value)),
            Err(error) => Ok(tool_error("list_sessions", error)),
        }
    }

    #[tool(
        name = "get_schema",
        description = "Return the supported .http directives and suzi.toml settings with exact syntax, the same document as `suzi schema --json`. Call this before authoring .http source.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_schema(
        &self,
        Parameters(args): Parameters<Lenient<GetSchemaArgs>>,
    ) -> Result<CallToolResult, String> {
        Ok(match args.0 {
            Ok(_) => CallToolResult::structured(crate::schema::schema_value()),
            Err(problem) => tool_error("get_schema", argument_error("get_schema", problem)),
        })
    }

    #[tool(
        name = "validate",
        description = "Check .http files matching a glob pattern, or inline .http text passed as source, and report every problem at once: the same document as `suzi check --json`. `errors` lists each parse error with file, line, message, and expected syntax; `warnings` lists requests without assertions, undefined variables, and duplicate request names; `ok` is true when there are no errors. Sends no requests and never resolves secrets. Call this after writing .http source and before run_requests.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn validate(
        &self,
        Parameters(args): Parameters<Lenient<ValidateArgs>>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, String> {
        let args = match args.0 {
            Ok(args) => args,
            Err(problem) => {
                return Ok(tool_error("validate", argument_error("validate", problem)));
            }
        };
        let cancelled = context.ct.clone();
        let result = tokio::task::spawn_blocking(move || {
            if cancelled.is_cancelled() {
                return Err(SuziError::cancelled("request cancelled"));
            }
            let root = current_root()?;
            validate_impl(&args, &root)
        })
        .await
        .map_err(|e| SuziError::internal(format!("validate task failed: {e}")))
        .and_then(|result| result);
        match result {
            Ok(value) => Ok(CallToolResult::structured(value)),
            Err(error) => Ok(tool_error("validate", error)),
        }
    }

    #[tool(
        name = "run_requests",
        description = "Run .http files matching a glob pattern, or inline .http text passed as source, and return the same JSON document as `suzi run --json`. Matched files, config/env_file/TLS/record/replay/spec/data paths, and @download destinations must stay inside the server working-directory root. Supports env/config/discover_config/env_file, session, timeout, body_limit, compact (recommended: passing requests omit headers, body, and assertion details, failures keep full detail; leave it off when you need a passing response), TLS (cacert/client_cert/client_key), record/replay, update_snapshots (save responses of requests with @snapshot instead of comparing them; needs allow_mutating=true), spec (check responses against an OpenAPI document), vars (plain variable overrides), data (run once per row of a CSV or JSON file), fail_fast, fail_on_status (fail 4xx/5xx from requests without assertions; recommended), stream (redacted SSE/NDJSON aggregates), jobs, oauth controls, and with_deps to prepend earlier same-file capture producers for selected requests (transitive; fails closed on unresolvable or cross-file dependencies; returned warnings list any added potentially mutating requests). jobs defaults to 1; with jobs greater than 1 a request waits for the earlier requests whose captures it uses and starts with only their cookies (none when it uses no capture), everything else runs in parallel, and results keep file order; jobs greater than 1 rejects sessions, @oauth, duplicate/overlapping or symlink-aliased @download destinations, and @download destinations overlapping @body-file/@form-file inputs; fail_fast runs sequentially and skips parallel-only rejections. discover_config searches parent directories for suzi.toml when config is omitted, confined to the server root (default false). With dry_run=true it resolves variables without sending HTTP or mutating anything, and each result has the redacted request (headers, body), also with compact. Live requests are GET-only and cannot use @download or acquire OAuth tokens unless allow_mutating=true; browser OAuth is disabled unless no_browser=false, otherwise the tool errors instead of blocking.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_requests(
        &self,
        Parameters(args): Parameters<Lenient<RunRequestsArgs>>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, String> {
        let args = match args.0 {
            Ok(args) => args,
            Err(problem) => {
                return Ok(tool_error(
                    "run_requests",
                    argument_error("run_requests", problem),
                ));
            }
        };
        let cancelled = context.ct.clone();
        // reqwest::blocking builds its own Tokio runtime; keep it off the MCP runtime threads.
        let result = tokio::task::spawn_blocking(move || {
            let root = current_root()?;
            run_requests_impl_with_cancel(&args, root, || cancelled.is_cancelled())
        })
        .await
        .map_err(|e| SuziError::internal(format!("run_requests task failed: {e}")))
        .and_then(|result| result);
        match result {
            Ok(value) => Ok(CallToolResult::structured(value)),
            Err(error) => Ok(tool_error("run_requests", error)),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for SuziServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "suzi-http: list, describe, validate, and run requests from .http files, and discover environment, secret, and session names. Secrets are resolved locally and redacted from all output.",
        )
    }
}

fn matching_files(pattern: &str, root: &Path) -> Result<Vec<(String, PathBuf)>, SuziError> {
    let canonical_root = fs::canonicalize(root)
        .map_err(|e| SuziError::config(format!("failed to resolve server root: {e}")))?;
    // The default pattern searches like `suzi run .`; any other pattern matches as written.
    let paths = if pattern == DEFAULT_PATTERN {
        run::find_http_files(Path::new("."), false).map_err(SuziError::from_run_failure)?
    } else {
        glob::glob(pattern)
            .map_err(|e| {
                SuziError::usage(format!("invalid glob pattern `***`: {e}"))
                    .with_argument("pattern")
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                SuziError::io(format!("failed to scan paths matching `***`: {e}"))
                    .with_argument("pattern")
            })?
    };
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for path in paths {
        if path.extension().and_then(|e| e.to_str()) != Some("http") {
            continue;
        }
        let key = match fs::canonicalize(&path) {
            Ok(key) => key,
            Err(_) => continue,
        };
        if !key.starts_with(&canonical_root) || !key.is_file() {
            continue;
        }
        if !seen.insert(key.clone()) {
            continue;
        }
        let display = run::normalize_display_path(&path);
        files.push((display, key));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

type ParsedRequest = (
    String,
    usize,
    std::collections::BTreeMap<String, String>,
    parser::Request,
);

fn parsed_requests(files: Vec<(String, PathBuf)>) -> Result<Vec<ParsedRequest>, SuziError> {
    let mut out = Vec::new();
    for (display, path) in files {
        let content = fs::read_to_string(&path).map_err(|e| {
            SuziError::io(format!("failed to read `{display}`: {e}")).with_file(display.clone())
        })?;
        let parsed = parser::parse_str(&display, &content).map_err(SuziError::parse)?;
        for (index, request) in parsed.requests.into_iter().enumerate() {
            out.push((
                display.clone(),
                index + 1,
                parsed.file_vars.clone(),
                request,
            ));
        }
    }
    Ok(out)
}

fn current_root() -> Result<PathBuf, SuziError> {
    std::env::current_dir()
        .map_err(|e| SuziError::config(format!("failed to determine current directory: {e}")))
}

fn list_environments_impl(root: &Path) -> Result<serde_json::Value, SuziError> {
    let environments = crate::config::environment_names_with_options(None, root, false, true)
        .map_err(SuziError::classify)?;
    Ok(json!({ "environments": environments }))
}

fn list_secrets_impl(root: &Path) -> Result<serde_json::Value, SuziError> {
    let settings = crate::config::load_with_discovery(None, root, None, false, true)
        .map_err(SuziError::classify)?;
    let secrets =
        crate::secrets::list_secret_names_readonly_for_backend(root, settings.secret_backend)
            .map_err(SuziError::classify)?;
    Ok(json!({ "secrets": secrets }))
}

fn list_sessions_impl(root: &Path) -> Result<serde_json::Value, SuziError> {
    let sessions = crate::session::list(root).map_err(SuziError::classify)?;
    Ok(json!({ "sessions": sessions }))
}

fn list_requests_impl(
    args: &ListRequestsArgs,
    root: &Path,
) -> Result<serde_json::Value, SuziError> {
    let pattern = args.pattern.as_deref().unwrap_or(DEFAULT_PATTERN);
    let files = matching_files(pattern, root)?;
    let tags = args.tags.as_deref().unwrap_or(&[]);
    let names = args.request.as_deref().unwrap_or(&[]);
    let mut out = Vec::new();
    for (display, _, _, request) in parsed_requests(files)? {
        if !run::selection_matches(&request, tags, names) {
            continue;
        }
        out.push(json!({
            "file": display,
            "name": request.name,
            "method": request.method,
            "url": vars::mask_secret_refs(&request.url_template),
            "tags": request.tags,
        }));
    }
    Ok(serde_json::Value::Array(out))
}

fn describe_requests_impl(
    args: &ListRequestsArgs,
    root: &Path,
) -> Result<serde_json::Value, SuziError> {
    let pattern = args.pattern.as_deref().unwrap_or(DEFAULT_PATTERN);
    let files = matching_files(pattern, root)?;
    let tags = args.tags.as_deref().unwrap_or(&[]);
    let names = args.request.as_deref().unwrap_or(&[]);
    let mut out = Vec::new();
    for (display, index, file_vars, request) in parsed_requests(files)? {
        if run::selection_matches(&request, tags, names) {
            out.push(run::request_detail(&display, index, &file_vars, &request));
        }
    }
    Ok(serde_json::Value::Array(out))
}

pub(crate) fn list_requests_for_path(path: &Path) -> Result<serde_json::Value, SuziError> {
    let paths = run::collect_http_files(path).map_err(SuziError::from_run_failure)?;
    let files = paths
        .into_iter()
        .map(|p| {
            let display = run::normalize_display_path(&p);
            (display, p)
        })
        .collect();
    let out = parsed_requests(files)?
        .into_iter()
        .map(|(display, index, _, request)| {
            let mut item = json!({
                "file": display,
                "index": index,
                "name": request.name,
                "method": request.method,
                "url": vars::mask_secret_refs(&request.url_template),
                "tags": request.tags,
            });
            if let Some(poll) = &request.directives.poll {
                item["poll"] = json!({
                    "attempts": poll.attempts,
                    "interval_ms": poll.interval_ms,
                });
            }
            item
        })
        .collect();
    Ok(serde_json::Value::Array(out))
}

/// Files for a tool that takes either `pattern` or inline `source`; empty when source is given.
fn requested_files(
    pattern: Option<&str>,
    has_source: bool,
    root: &Path,
) -> Result<Vec<(String, PathBuf)>, SuziError> {
    if has_source {
        if pattern.is_some() {
            return Err(
                SuziError::usage("source cannot be combined with pattern").with_argument("source")
            );
        }
        return Ok(Vec::new());
    }
    let pattern = pattern.unwrap_or(DEFAULT_PATTERN);
    let files = matching_files(pattern, root)?;
    if files.is_empty() {
        let message = if pattern == DEFAULT_PATTERN {
            "no .http files match `***`; hidden, node_modules, target, and gitignored paths are skipped unless another pattern names them"
        } else {
            "no .http files match `***`"
        };
        return Err(SuziError::no_match(message).with_argument("pattern"));
    }
    Ok(files)
}

fn validate_impl(args: &ValidateArgs, root: &Path) -> Result<serde_json::Value, SuziError> {
    let files = requested_files(args.pattern.as_deref(), args.source.is_some(), root)?;
    let data = args.data.as_deref().map(Path::new);
    let report = match &args.source {
        Some(source) => crate::check::check_source(source, root, true, data),
        None => crate::check::check_files(&files, root, true, data),
    };
    Ok(json!(report))
}

#[cfg(test)]
fn run_requests_impl(
    args: &RunRequestsArgs,
    root: PathBuf,
) -> Result<serde_json::Value, SuziError> {
    run_requests_impl_with_cancel(args, root, || false)
}

fn run_requests_impl_with_cancel(
    args: &RunRequestsArgs,
    root: PathBuf,
    is_cancelled: impl Fn() -> bool + Sync,
) -> Result<serde_json::Value, SuziError> {
    let files = requested_files(args.pattern.as_deref(), args.source.is_some(), &root)?;
    let var_overrides = args.vars.clone().unwrap_or_default();
    for name in var_overrides.keys() {
        run::validate_var_name(name)
            .map_err(|message| SuziError::usage(message).with_argument("vars"))?;
    }
    if args
        .session
        .as_deref()
        .is_some_and(|name| !crate::session::is_valid_name(name))
    {
        return Err(
            SuziError::usage("invalid session name `***`: must match [A-Za-z0-9_.-]+")
                .with_argument("session"),
        );
    }
    let no_browser = args.no_browser.unwrap_or(true);
    let oauth_login_timeout = args
        .oauth_login_timeout
        .unwrap_or(run::DEFAULT_OAUTH_LOGIN_TIMEOUT_SECS);
    if let Err(message) = run::validate_oauth_login_timeout(oauth_login_timeout) {
        return Err(SuziError::usage(message).with_argument("oauth_login_timeout"));
    }
    if args.jobs == Some(0) {
        return Err(SuziError::usage("jobs must be greater than 0").with_argument("jobs"));
    }
    let mut options = RunOptions::new(root);
    options.dry_run = args.dry_run.unwrap_or(false);
    options.fail_fast = args.fail_fast.unwrap_or(false);
    options.fail_on_status = args.fail_on_status.unwrap_or(false);
    options.stream = args.stream.unwrap_or(false);
    options.jobs = args.jobs.unwrap_or(1);
    options.tags = args.tags.clone().unwrap_or_default();
    options.request_names = args.request.clone().unwrap_or_default();
    options.with_deps = args.with_deps.unwrap_or(false);
    options.env = args.env.clone();
    options.config = args.config.as_ref().map(PathBuf::from);
    options.discover_config = args.discover_config.unwrap_or(false);
    options.env_file_override = args.env_file.as_ref().map(PathBuf::from);
    options.session_override = args.session.clone();
    options.timeout_override = args.timeout;
    if let Some(value) = &args.body_limit {
        options.body_limit_override =
            Some(crate::output::BodyLimit::parse(value).map_err(|_| {
                SuziError::usage(
                    "invalid body limit: `***` (expected a non-negative integer or `full`)",
                )
                .with_argument("body_limit")
            })?);
    }
    options.cacert_override = args.cacert.as_ref().map(PathBuf::from);
    options.client_cert_override = args.client_cert.as_ref().map(PathBuf::from);
    options.client_key_override = args.client_key.as_ref().map(PathBuf::from);
    options.record = args.record.as_ref().map(PathBuf::from);
    options.replay = args.replay.as_ref().map(PathBuf::from);
    options.update_snapshots = args.update_snapshots.unwrap_or(false);
    options.spec = args.spec.as_ref().map(PathBuf::from);
    options.no_browser = no_browser;
    options.allow_interactive_oauth = !no_browser;
    options.oauth_login_timeout_secs = oauth_login_timeout;
    options.mutation_guard = !args.allow_mutating.unwrap_or(false);
    options.confine_paths_to_root = true;
    options.var_overrides = var_overrides;
    options.data = args.data.as_ref().map(PathBuf::from);
    options.inline_source = args.source.clone();
    let outcome = if options.inline_source.is_some() {
        run::run_inline(&options, is_cancelled)
    } else {
        run::run_file_groups_with_cancel(files, &options, is_cancelled)
    };
    match outcome {
        Ok(output) if args.compact.unwrap_or(false) => {
            Ok(crate::output::to_compact_json_value(&output))
        }
        Ok(output) => Ok(crate::output::to_json_value(&output)),
        Err(err) => {
            let err = SuziError::from_run_failure(err);
            if err.message.starts_with("no requests match selection") {
                let argument = if args.tags.as_deref().is_some_and(|tags| !tags.is_empty()) {
                    Some("tags")
                } else if args
                    .request
                    .as_deref()
                    .is_some_and(|names| !names.is_empty())
                {
                    Some("request")
                } else {
                    None
                };
                let error = SuziError::no_match("no requests match selection").with_hint(err.hint);
                return Err(match argument {
                    Some(argument) => error.with_argument(argument),
                    None => error,
                });
            }
            Err(err)
        }
    }
}

pub fn serve() -> i32 {
    serve_with_error_json(false)
}

pub fn serve_with_error_json(error_json: bool) -> i32 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            let error =
                SuziError::internal(format!("failed to start MCP runtime: {err}")).with_tool("mcp");
            emit_server_error(error_json, &error);
            return 2;
        }
    };
    let code = runtime.block_on(async {
        let server = SuziServer::new();
        match server.serve(rmcp::transport::stdio()).await {
            Ok(running) => match running.waiting().await {
                Ok(_) => 0,
                Err(err) => {
                    let error =
                        SuziError::internal(format!("MCP server stopped unexpectedly: {err}"))
                            .with_tool("mcp");
                    emit_server_error(error_json, &error);
                    2
                }
            },
            Err(err) => {
                let error = SuziError::internal(format!("failed to start MCP server: {err}"))
                    .with_tool("mcp");
                emit_server_error(error_json, &error);
                2
            }
        }
    });
    runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
    code
}

fn emit_server_error(error_json: bool, error: &SuziError) {
    if error_json {
        eprintln!("{}", error.envelope_string());
    } else {
        eprintln!("error: {}", error.message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("suzi-mcp-test-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        dir
    }

    #[test]
    fn list_requests_sorts_masks_secrets_and_keeps_plain_placeholders() {
        let dir = temp_dir("list");
        fs::write(
            dir.join("b.http"),
            "# @name b\nGET https://x/b?t={{secret:tok}}\n",
        )
        .unwrap();
        fs::write(
            dir.join("sub/a.http"),
            "GET {{base_url}}/a\nAuthorization: Bearer {{ secret:api_key }}\n",
        )
        .unwrap();
        fs::write(dir.join("ignored.txt"), "GET https://x/ignore\n").unwrap();
        let pattern = format!("{}/**/*.http", dir.display());
        let args = ListRequestsArgs {
            pattern: Some(pattern.clone()),
            ..Default::default()
        };
        let value = list_requests_impl(&args, &dir).unwrap();
        let items = value.as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0]["file"].as_str().unwrap().ends_with("b.http"));
        assert_eq!(items[0]["name"], "b");
        assert_eq!(items[0]["url"], "https://x/b?t=***");
        assert_eq!(items[0]["tags"], json!([]));
        assert!(items[1]["file"].as_str().unwrap().ends_with("sub/a.http"));
        assert_eq!(items[1]["url"], "{{base_url}}/a");

        let empty = ListRequestsArgs {
            pattern: Some(format!("{}/**/*.nothing", dir.display())),
            ..Default::default()
        };
        assert_eq!(list_requests_impl(&empty, &dir).unwrap(), json!([]));

        let invalid = ListRequestsArgs {
            pattern: Some("[".into()),
            ..Default::default()
        };
        assert!(list_requests_impl(&invalid, &dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_requests_dry_run_returns_json_doc_and_errors_when_no_files() {
        let dir = temp_dir("run");
        fs::write(
            dir.join("a.http"),
            "# @name ping\nGET https://x/ping?t={{secret:mcp_run_tok}}\n",
        )
        .unwrap();
        // SAFETY: unique env var name for this test.
        unsafe { std::env::set_var("SUZI_SECRET_MCP_RUN_TOK", "secret-val-xyz") };
        let args = RunRequestsArgs {
            pattern: Some(format!("{}/**/*.http", dir.display())),
            dry_run: Some(true),
            ..Default::default()
        };
        let value = run_requests_impl(&args, dir.clone()).unwrap();
        assert_eq!(
            value["summary"],
            json!({"total": 1, "passed": 1, "failed": 0})
        );
        assert!(value["results"][0]["error"].is_null());
        assert!(
            value["results"][0]["url"]
                .as_str()
                .unwrap()
                .contains("t=***")
        );
        assert!(value.to_string().contains("***"));
        assert!(!value.to_string().contains("secret-val-xyz"));
        unsafe { std::env::remove_var("SUZI_SECRET_MCP_RUN_TOK") };

        let none = RunRequestsArgs {
            pattern: Some(format!("{}/**/*.none", dir.display())),
            dry_run: None,
            ..Default::default()
        };
        assert!(
            run_requests_impl(&none, dir.clone())
                .unwrap_err()
                .contains("no .http files match")
        );
        let bad = RunRequestsArgs {
            pattern: Some("[".into()),
            dry_run: None,
            ..Default::default()
        };
        assert!(run_requests_impl(&bad, dir.clone()).is_err());
        let zero = RunRequestsArgs {
            pattern: Some(format!("{}/**/*.http", dir.display())),
            jobs: Some(0),
            ..Default::default()
        };
        assert!(
            run_requests_impl(&zero, dir.clone())
                .unwrap_err()
                .contains("jobs must be greater than 0")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_requests_filters_by_tags_and_names_and_includes_tags() {
        let dir = temp_dir("list-filter");
        fs::write(
            dir.join("a.http"),
            "### first\n# @tag smoke\nGET https://x/1?t={{secret:tok}}\n\
             ###\n# @name named\n# @tag smoke\n# @tag auth\nGET https://x/2\n\
             ###\n# @name other\n# @tag auth\nGET https://x/3\n",
        )
        .unwrap();
        let pattern = format!("{}/**/*.http", dir.display());

        let by_tag = ListRequestsArgs {
            pattern: Some(pattern.clone()),
            tags: Some(vec!["smoke".into()]),
            ..Default::default()
        };
        let value = list_requests_impl(&by_tag, &dir).unwrap();
        let items = value.as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["name"], "first");
        assert_eq!(items[0]["url"], "https://x/1?t=***");
        assert_eq!(items[0]["tags"], json!(["smoke"]));
        assert_eq!(items[1]["name"], "named");
        assert_eq!(items[1]["tags"], json!(["smoke", "auth"]));

        let both = ListRequestsArgs {
            pattern: Some(pattern.clone()),
            tags: Some(vec!["auth".into()]),
            request: Some(vec!["named".into()]),
        };
        assert_eq!(
            list_requests_impl(&both, &dir)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let by_name = ListRequestsArgs {
            pattern: Some(pattern),
            request: Some(vec!["named".into(), "other".into()]),
            ..Default::default()
        };
        let names: Vec<serde_json::Value> = list_requests_impl(&by_name, &dir)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["name"].clone())
            .collect();
        assert_eq!(names, vec![json!("named"), json!("other")]);

        let no_tags = ListRequestsArgs {
            pattern: Some(format!("{}/**/*.http", dir.display())),
            tags: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(
            list_requests_impl(&no_tags, &dir)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            3
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_requests_env_config_selection_and_fail_fast() {
        let dir = temp_dir("env-config");
        fs::write(
            dir.join("suzi.toml"),
            "[environments.dev]\nbase_url = \"https://dev.example\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("a.http"),
            "# @name first\n# @tag smoke\nGET {{base_url}}/one?t={{secret:mcp_env_tok}}\n\
             ###\n# @name second\n# @tag other\nGET {{base_url}}/two\n",
        )
        .unwrap();
        unsafe { std::env::set_var("SUZI_SECRET_MCP_ENV_TOK", "secret-val-xyz") };
        let pattern = format!("{}/**/*.http", dir.display());

        let args = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            tags: Some(vec!["smoke".into()]),
            env: Some("dev".into()),
            config: Some("suzi.toml".into()),
            ..Default::default()
        };
        let value = run_requests_impl(&args, dir.clone()).unwrap();
        assert_eq!(
            value["summary"],
            json!({"total": 1, "passed": 1, "failed": 0})
        );
        assert_eq!(value["results"][0]["name"], "first");
        assert_eq!(value["results"][0]["url"], "https://dev.example/one?t=***");
        assert!(!value.to_string().contains("secret-val-xyz"));
        unsafe { std::env::remove_var("SUZI_SECRET_MCP_ENV_TOK") };

        let missing_config = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            config: Some("missing.toml".into()),
            ..Default::default()
        };
        assert!(
            run_requests_impl(&missing_config, dir.clone())
                .unwrap_err()
                .contains("failed to read config")
        );

        let unknown_env = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            env: Some("nope".into()),
            ..Default::default()
        };
        assert!(
            run_requests_impl(&unknown_env, dir.clone())
                .unwrap_err()
                .contains("unknown environment")
        );

        let no_match = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            tags: Some(vec!["nope".into()]),
            ..Default::default()
        };
        assert!(
            run_requests_impl(&no_match, dir.clone())
                .unwrap_err()
                .contains("no requests match selection")
        );

        let fail_fast = RunRequestsArgs {
            pattern: Some(pattern),
            dry_run: Some(true),
            fail_fast: Some(true),
            ..Default::default()
        };
        let failed = run_requests_impl(&fail_fast, dir.clone()).unwrap();
        assert_eq!(
            failed["summary"],
            json!({"total": 1, "passed": 0, "failed": 1})
        );
        assert_eq!(failed["results"][0]["name"], "first");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_argument_types_are_tool_errors() {
        let bad = serde_json::from_value::<Lenient<ListRequestsArgs>>(
            json!({"tags": "smoke", "request": ["a"]}),
        )
        .unwrap();
        assert!(bad.0.is_err());
        let bad_run =
            serde_json::from_value::<Lenient<RunRequestsArgs>>(json!({"fail_fast": "yes"}))
                .unwrap();
        assert!(bad_run.0.is_err());
        let ok = serde_json::from_value::<Lenient<RunRequestsArgs>>(json!({})).unwrap();
        assert!(ok.0.is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn matching_files_deduplicates_symlinked_paths() {
        let dir = temp_dir("dedupe");
        fs::write(dir.join("a.http"), "GET https://x/a\n").unwrap();
        std::os::unix::fs::symlink(dir.join("a.http"), dir.join("link.http")).unwrap();
        let pattern = format!("{}/**/*.http", dir.display());
        let files = matching_files(&pattern, &dir).unwrap();
        assert_eq!(files.len(), 1, "{files:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn matching_files_confines_paths_to_server_root() {
        let dir = temp_dir("traverse-root");
        let outside = temp_dir("traverse-outside");
        fs::write(
            outside.join("outside.http"),
            "GET https://outside.example/leak?m=outside-marker\n",
        )
        .unwrap();
        fs::write(dir.join("inside.http"), "GET https://inside.example/ok\n").unwrap();
        let outside_abs = format!("{}/**/*.http", outside.display());
        let outside_rel = format!(
            "{}/../{}/**/*.http",
            dir.display(),
            outside.file_name().unwrap().to_string_lossy()
        );
        for pattern in [outside_abs, outside_rel] {
            let args = ListRequestsArgs {
                pattern: Some(pattern.clone()),
                ..Default::default()
            };
            assert_eq!(
                list_requests_impl(&args, &dir).unwrap(),
                json!([]),
                "pattern {pattern}"
            );
            let run = RunRequestsArgs {
                pattern: Some(pattern.clone()),
                dry_run: Some(true),
                ..Default::default()
            };
            let err = run_requests_impl(&run, dir.clone()).unwrap_err();
            assert!(err.contains("no .http files match"), "{err}");
            assert!(!err.contains("outside-marker"), "{err}");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("outside.http"), dir.join("link.http")).unwrap();
        let args = ListRequestsArgs {
            pattern: Some(format!("{}/**/*.http", dir.display())),
            ..Default::default()
        };
        let listed = list_requests_impl(&args, &dir).unwrap();
        let items = listed.as_array().unwrap();
        assert_eq!(items.len(), 1, "{listed}");
        assert!(items[0]["file"].as_str().unwrap().ends_with("inside.http"));
        assert!(!listed.to_string().contains("outside-marker"));
        #[cfg(unix)]
        {
            fs::write(
                dir.join("payload.http"),
                "GET https://inside.example/body\n",
            )
            .unwrap();
            let outside_link_dir = outside.join("linkdir");
            fs::create_dir_all(&outside_link_dir).unwrap();
            std::os::unix::fs::symlink(
                dir.join("payload.http"),
                outside_link_dir.join("link.http"),
            )
            .unwrap();
            let pattern = format!("{}/link.http", outside_link_dir.display());
            let files = matching_files(&pattern, &dir).unwrap();
            assert_eq!(files.len(), 1, "{files:?}");
            assert_eq!(
                files[0].1,
                fs::canonicalize(dir.join("payload.http")).unwrap()
            );
            let content = fs::read_to_string(&files[0].1).unwrap();
            assert!(content.contains("inside.example"));
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn mutation_guard_and_browser_oauth_defaults() {
        let dir = temp_dir("guards");
        fs::write(
            dir.join("post.http"),
            "# @name post\nPOST https://example.invalid/change\n",
        )
        .unwrap();
        let pattern = format!("{}/post.http", dir.display());
        let dry = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            ..Default::default()
        };
        let value = run_requests_impl(&dry, dir.clone()).unwrap();
        assert_eq!(value["results"][0]["method"], "POST");

        let live = RunRequestsArgs {
            pattern: Some(pattern),
            ..Default::default()
        };
        let err = run_requests_impl(&live, dir.clone()).unwrap_err();
        assert!(err.contains("live non-GET request"), "{err}");
        assert!(err.contains("allow_mutating=true"), "{err}");
        assert!(err.contains("dry_run=true"), "{err}");

        fs::write(
            dir.join("browser.http"),
            "# @name browser\n\
             # @oauth browser https://example.invalid/token authorize_url=https://example.invalid/auth client_id=c\n\
             GET https://example.invalid/protected\n",
        )
        .unwrap();
        let browser_pattern = format!("{}/browser.http", dir.display());
        let browser_live = RunRequestsArgs {
            pattern: Some(browser_pattern.clone()),
            ..Default::default()
        };
        let err = run_requests_impl(&browser_live, dir.clone()).unwrap_err();
        assert!(
            err.contains("interactive browser OAuth is disabled"),
            "{err}"
        );
        assert!(err.contains("no_browser=false"), "{err}");
        let browser_dry = RunRequestsArgs {
            pattern: Some(browser_pattern.clone()),
            dry_run: Some(true),
            ..Default::default()
        };
        assert!(run_requests_impl(&browser_dry, dir.clone()).is_ok());

        let browser_interactive = RunRequestsArgs {
            pattern: Some(browser_pattern),
            no_browser: Some(false),
            ..Default::default()
        };
        let err = run_requests_impl(&browser_interactive, dir.clone()).unwrap_err();
        assert!(err.contains("OAuth token exchange"), "{err}");
        assert!(err.contains("allow_mutating=true"), "{err}");

        fs::write(
            dir.join("oauth.http"),
            "# @name oauth\n\
             # @oauth client_credentials https://example.invalid/token client_id=c client_secret=s\n\
             GET https://example.invalid/protected\n",
        )
        .unwrap();
        let oauth_pattern = format!("{}/oauth.http", dir.display());
        let oauth_live = RunRequestsArgs {
            pattern: Some(oauth_pattern.clone()),
            ..Default::default()
        };
        let err = run_requests_impl(&oauth_live, dir.clone()).unwrap_err();
        assert!(err.contains("OAuth token exchange"), "{err}");
        assert!(err.contains("allow_mutating=true"), "{err}");
        assert!(err.contains("dry_run=true"), "{err}");
        let oauth_dry = RunRequestsArgs {
            pattern: Some(oauth_pattern),
            dry_run: Some(true),
            ..Default::default()
        };
        assert!(run_requests_impl(&oauth_dry, dir.clone()).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_request_options_are_wired_and_validated() {
        let dir = temp_dir("options");
        let env_file = dir.join("vars.env");
        fs::write(&env_file, "PLAIN_OPT=from-env-file\n").unwrap();
        fs::write(
            dir.join("opts.http"),
            "GET https://example.invalid/x?p={{PLAIN_OPT}}&t={{secret:mcp_opts_tok}}\n",
        )
        .unwrap();
        unsafe { std::env::set_var("SUZI_SECRET_MCP_OPTS_TOK", "mcp-opts-secret") };
        let pattern = format!("{}/opts.http", dir.display());
        let good = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            env_file: Some(env_file.display().to_string()),
            session: Some("opts-session".into()),
            timeout: Some(5),
            body_limit: Some("128".into()),
            oauth_login_timeout: Some(30),
            ..Default::default()
        };
        let value = run_requests_impl(&good, dir.clone()).unwrap();
        let url = value["results"][0]["url"].as_str().unwrap();
        assert_eq!(url, "https://example.invalid/x?p=from-env-file&t=***");
        assert!(!value.to_string().contains("mcp-opts-secret"));
        assert!(!dir.join(".suzi/sessions").exists());
        unsafe { std::env::remove_var("SUZI_SECRET_MCP_OPTS_TOK") };

        let base = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            ..Default::default()
        };
        let bad_limit = RunRequestsArgs {
            body_limit: Some("lots".into()),
            ..base.clone()
        };
        assert!(
            run_requests_impl(&bad_limit, dir.clone())
                .unwrap_err()
                .contains("invalid body limit")
        );
        let zero_timeout = RunRequestsArgs {
            timeout: Some(0),
            ..base.clone()
        };
        assert!(
            run_requests_impl(&zero_timeout, dir.clone())
                .unwrap_err()
                .contains("timeout must be greater than 0")
        );
        let zero_oauth = RunRequestsArgs {
            oauth_login_timeout: Some(0),
            ..base.clone()
        };
        assert!(
            run_requests_impl(&zero_oauth, dir.clone())
                .unwrap_err()
                .contains("oauth login timeout must be greater than 0")
        );
        let huge_oauth = RunRequestsArgs {
            oauth_login_timeout: Some(u64::MAX),
            ..base.clone()
        };
        let err = run_requests_impl(&huge_oauth, dir.clone()).unwrap_err();
        assert!(err.contains("oauth login timeout"), "{err}");
        let missing_key = RunRequestsArgs {
            client_cert: Some("cert.pem".into()),
            ..base.clone()
        };
        let err = run_requests_impl(&missing_key, dir.clone()).unwrap_err();
        assert!(
            err.contains("--client-cert and --client-key must be provided together"),
            "{err}"
        );
        let record_and_replay = RunRequestsArgs {
            record: Some("fixtures".into()),
            replay: Some("fixtures".into()),
            ..base
        };
        let err = run_requests_impl(&record_and_replay, dir.clone()).unwrap_err();
        assert!(
            err.contains("--record and --replay cannot be combined"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_requests_confines_path_options_and_config_paths_to_root() {
        let dir = temp_dir("confine-options");
        let outside = temp_dir("confine-options-outside");
        fs::write(
            dir.join("a.http"),
            "GET https://example.invalid/a?p={{OUTSIDE_PLAIN}}\n",
        )
        .unwrap();
        let outside_env = outside.join("outside.env");
        fs::write(&outside_env, "OUTSIDE_PLAIN=leaked-value\n").unwrap();
        let pattern = format!("{}/a.http", dir.display());
        let base = RunRequestsArgs {
            pattern: Some(pattern.clone()),
            dry_run: Some(true),
            ..Default::default()
        };
        for (label, args) in [
            (
                "--env-file",
                RunRequestsArgs {
                    env_file: Some(outside_env.display().to_string()),
                    ..base.clone()
                },
            ),
            (
                "--config",
                RunRequestsArgs {
                    config: Some(outside.join("suzi.toml").display().to_string()),
                    ..base.clone()
                },
            ),
            (
                "--record",
                RunRequestsArgs {
                    record: Some(outside.join("fixtures").display().to_string()),
                    ..base.clone()
                },
            ),
            (
                "--replay",
                RunRequestsArgs {
                    replay: Some(outside.display().to_string()),
                    ..base.clone()
                },
            ),
            (
                "--cacert",
                RunRequestsArgs {
                    cacert: Some(outside.join("ca.pem").display().to_string()),
                    ..base.clone()
                },
            ),
            (
                "--client-cert",
                RunRequestsArgs {
                    client_cert: Some(outside.join("cert.pem").display().to_string()),
                    client_key: Some(outside.join("key.pem").display().to_string()),
                    ..base.clone()
                },
            ),
        ] {
            let err = run_requests_impl(&args, dir.clone()).unwrap_err();
            assert!(err.contains("outside the server root"), "{label}: {err}");
            assert!(!err.contains("leaked-value"), "{label}: {err}");
        }
        let relative_escape = RunRequestsArgs {
            env_file: Some(format!(
                "../{}/outside.env",
                outside.file_name().unwrap().to_string_lossy()
            )),
            ..base.clone()
        };
        let err = run_requests_impl(&relative_escape, dir.clone()).unwrap_err();
        assert!(err.contains("--env-file"), "{err}");
        assert!(err.contains("outside the server root"), "{err}");

        let config = dir.join("suzi.toml");
        let outside_env_toml = outside_env
            .display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        fs::write(
            &config,
            format!("[defaults]\nenv_file = \"{outside_env_toml}\"\n"),
        )
        .unwrap();
        let via_config = RunRequestsArgs {
            config: Some(config.display().to_string()),
            ..base.clone()
        };
        let err = run_requests_impl(&via_config, dir.clone()).unwrap_err();
        assert!(err.contains("--env-file"), "{err}");
        assert!(err.contains("outside the server root"), "{err}");
        assert!(!err.contains("leaked-value"), "{err}");
        let _ = fs::remove_file(&config);

        let inside_env = dir.join("inside.env");
        fs::write(&inside_env, "OUTSIDE_PLAIN=inside-value\n").unwrap();
        let inside = RunRequestsArgs {
            env_file: Some("inside.env".into()),
            ..base
        };
        let value = run_requests_impl(&inside, dir.clone()).unwrap();
        assert_eq!(
            value["results"][0]["url"],
            "https://example.invalid/a?p=inside-value"
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_env, dir.join("link.env")).unwrap();
            let link = RunRequestsArgs {
                env_file: Some("link.env".into()),
                ..inside.clone()
            };
            let err = run_requests_impl(&link, dir.clone()).unwrap_err();
            assert!(err.contains("outside the server root"), "{err}");
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn mutation_guard_blocks_download_requests() {
        let dir = temp_dir("download-guard");
        fs::write(
            dir.join("download.http"),
            "# @download out.bin\nGET https://example.invalid/file\n",
        )
        .unwrap();
        let args = RunRequestsArgs {
            pattern: Some(format!("{}/download.http", dir.display())),
            ..Default::default()
        };
        let err = run_requests_impl(&args, dir.clone()).unwrap_err();
        assert!(err.contains("@download"), "{err}");
        assert!(err.contains("allow_mutating=true"), "{err}");
        assert!(err.contains("dry_run=true"), "{err}");
        let dry = RunRequestsArgs {
            dry_run: Some(true),
            ..args
        };
        assert!(run_requests_impl(&dry, dir.clone()).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancellation_stops_between_requests() {
        let dir = temp_dir("cancel");
        fs::write(
            dir.join("two.http"),
            "# @name one\nGET https://x/one\n###\n# @name two\nGET https://x/two\n",
        )
        .unwrap();
        let args = RunRequestsArgs {
            pattern: Some(format!("{}/two.http", dir.display())),
            dry_run: Some(true),
            ..Default::default()
        };
        let checks = std::sync::atomic::AtomicUsize::new(0);
        let err = run_requests_impl_with_cancel(&args, dir.clone(), || {
            checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 1
        })
        .unwrap_err();
        assert_eq!(err, "run cancelled");
        assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 2);

        let before = run_requests_impl_with_cancel(&args, dir.clone(), || true).unwrap_err();
        assert_eq!(before, "run cancelled");
        let _ = fs::remove_dir_all(&dir);
    }
}

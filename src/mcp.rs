use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, JsonObject, ServerCapabilities, ServerConfig, object};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, ServerHandler, ServiceExt, schemars, tool, tool_handler, tool_router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::errors::SuziError;
use crate::parser;
use crate::run::{self, RunOptions};
use crate::vars;

const DEFAULT_PATTERN: &str = "**/*.http";
const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How to fix a call that broke a rule. The rules are not in the tool descriptions, which agents carry
/// in every session. Matches fixed message text only, so a hint never repeats input.
fn rule_hint(message: &str) -> Option<&'static str> {
    const HINTS: &[(&str, &str)] = &[
        (
            "source cannot be combined with pattern",
            "pass only one of source and pattern",
        ),
        (
            "live ",
            "pass dry_run=true to inspect the request, or allow_mutating=true if you intend its effects",
        ),
        (
            "interactive browser OAuth is disabled",
            "pass no_browser=false and allow_mutating=true if a user can sign in, or dry_run=true",
        ),
        (
            "update_snapshots writes files",
            "omit update_snapshots to compare, or pass allow_mutating=true to overwrite the snapshots",
        ),
        (
            "--update-snapshots and --dry-run",
            "pass only one of update_snapshots and dry_run",
        ),
        (
            "--record and --replay",
            "pass only one of record and replay",
        ),
        (
            "--replay and --dry-run",
            "pass only one of replay and dry_run",
        ),
        (
            "--data cannot",
            "omit data, or remove what the message names; a session can also come from suzi.toml",
        ),
        ("--jobs greater than 1", "omit jobs or pass jobs=1"),
        ("jobs must be", "omit jobs or pass 1 or more"),
        (
            "--client-cert and --client-key",
            "pass both client_cert and client_key, or neither",
        ),
        (
            "timeout must be",
            "pass timeout as whole seconds, 1 or more",
        ),
        (
            "oauth login timeout",
            "omit oauth_login_timeout or pass fewer whole seconds, 1 or more",
        ),
        (
            "invalid body limit",
            "pass body_limit as a string, such as `4096` or `full`",
        ),
        (
            "invalid session name",
            "use only letters, digits, `_`, `.`, and `-`",
        ),
        (
            "cannot resolve dependency",
            "reorder the requests in the file, or omit with_deps and pass the value in vars",
        ),
        (
            "no .http files match",
            "pass a pattern relative to the server's directory, such as `api/**/*.http`, or pass .http text as source",
        ),
        (
            "invalid glob pattern",
            "pass a pattern such as `api/**/*.http`",
        ),
    ];
    if message.contains("is read-only ([policy.environments.") {
        return Some("select another environment, or change its read-only policy");
    }
    if message.ends_with("is outside the server root") {
        return Some("use a path inside the directory where `suzi mcp` was started");
    }
    HINTS
        .iter()
        .find(|(start, _)| message.starts_with(start))
        .map(|(_, hint)| *hint)
}

fn tool_error(tool: &str, mut error: SuziError) -> CallToolResult {
    if error.hint.is_none() {
        error.hint = rule_hint(&error.message).map(str::to_string);
    }
    CallToolResult::structured_error(error.with_tool(tool).envelope())
}

#[derive(Debug)]
struct ArgumentProblem {
    message: String,
    argument: Option<String>,
}

fn argument_error(tool: &str, problem: ArgumentProblem) -> SuziError {
    let sanitized = match unknown_argument(&problem.message) {
        Some(message) => message,
        None => replace_quoted_values(&problem.message),
    };
    let named = match &problem.argument {
        Some(argument) if is_value_error(&problem.message) => format!("`{argument}`: {sanitized}"),
        _ => sanitized,
    };
    let error =
        SuziError::usage(format!("invalid arguments for tool `{tool}`: {named}")).with_tool(tool);
    match problem.argument {
        Some(argument) => error.with_argument(argument),
        None => error,
    }
}

/// Rewrites serde's "unknown field" message to list the accepted names without repeating the one sent.
/// The last `, expected ` is serde's own, so text after it never contains input.
fn unknown_argument(message: &str) -> Option<String> {
    let rest = message.strip_prefix("unknown field `")?;
    if rest.ends_with("there are no fields") {
        return Some("unknown argument, this tool takes none".to_string());
    }
    let at = rest.rfind(", expected ")?;
    Some(format!("unknown argument{}", &rest[at..]))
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

fn is_value_error(message: &str) -> bool {
    ["invalid type", "invalid value", "invalid length"]
        .iter()
        .any(|start| message.starts_with(start))
}

/// The argument that `message` is about. A name the caller made up is never returned: it fails
/// with "unknown field" instead, both here and in the whole call.
fn infer_argument<T: serde::de::DeserializeOwned>(
    value: &serde_json::Value,
    message: &str,
) -> Option<String> {
    for marker in ["missing field `", "duplicate field `"] {
        if let Some(rest) = message.strip_prefix(marker)
            && let Some(end) = rest.find('`')
        {
            return Some(rest[..end].to_string());
        }
    }
    if !is_value_error(message) {
        return None;
    }
    // serde does not say which argument it was, but the same one fails the same way alone.
    let (name, _) = value.as_object()?.iter().find(|(name, value)| {
        let alone = serde_json::json!({ name.as_str(): value });
        T::deserialize(&alone).is_err_and(|err| err.to_string() == message)
    })?;
    Some(name.clone())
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
            let argument = infer_argument::<T>(&value, &message);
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

// Doc comments here are sent to agents in every session: keep them short, and leave out what the
// argument name already says. Rare rules belong in `rule_hint` and the skill's references/mcp.md.

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListRequestsArgs {
    /// Glob; default **/*.http
    pattern: Option<String>,
    tags: Option<Vec<String>>,
    request: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ValidateArgs {
    /// Glob; default **/*.http
    pattern: Option<String>,
    source: Option<String>,
    /// As in run_requests
    data: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunRequestsArgs {
    /// Glob; default **/*.http
    pattern: Option<String>,
    source: Option<String>,
    /// Plain variables, never secrets
    vars: Option<std::collections::BTreeMap<String, String>>,
    /// CSV, JSON, or NDJSON file; one run per row. Never secrets
    data: Option<String>,
    dry_run: Option<bool>,
    tags: Option<Vec<String>>,
    /// Exact names
    request: Option<Vec<String>>,
    /// Also run earlier requests it needs
    with_deps: Option<bool>,
    env: Option<String>,
    config: Option<String>,
    discover_config: Option<bool>,
    fail_fast: Option<bool>,
    /// Fail 4xx/5xx without assertions
    fail_on_status: Option<bool>,
    /// Return SSE/NDJSON as events
    stream: Option<bool>,
    jobs: Option<u64>,
    env_file: Option<String>,
    session: Option<String>,
    /// Seconds
    timeout: Option<u64>,
    /// Bytes or `full`
    body_limit: Option<String>,
    compact: Option<bool>,
    cacert: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    /// Directory to save fixtures in
    record: Option<String>,
    /// Fixture directory to answer from
    replay: Option<String>,
    update_snapshots: Option<bool>,
    /// OpenAPI file to check against
    spec: Option<String>,
    /// Extra rules; no allow
    redact: Option<serde_json::Map<String, Value>>,
    /// false allows browser OAuth
    no_browser: Option<bool>,
    oauth_login_timeout: Option<u64>,
    allow_mutating: Option<bool>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListEnvironmentsArgs {}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListSecretsArgs {}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListSessionsArgs {}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct GetSchemaArgs {
    /// Such as assert; default all
    directives: Option<Vec<String>>,
}

/// Drop generated keywords that agents do not need. The server still rejects unknown arguments, so
/// `additionalProperties` would only repeat that. `null` stays allowed: strict clients make every
/// argument required and send `null` for the ones they leave out.
fn trim_input_schema(schema: &mut Arc<JsonObject>) {
    let schema = Arc::make_mut(schema);
    schema.remove("$schema");
    schema.remove("additionalProperties");
    let properties = schema.get_mut("properties").and_then(Value::as_object_mut);
    for property in properties.into_iter().flat_map(|map| map.values_mut()) {
        if let Some(property) = property.as_object_mut() {
            property.remove("format");
        }
    }
}

/// Result fields worth knowing before a call. Nothing is `required`, because some clients also check
/// `{"error": ...}` results against this schema and would hide the error if it did not match.
fn output_schema(tool: &str) -> Arc<JsonObject> {
    let objects = |names: &[&str]| {
        let properties: JsonObject = names
            .iter()
            .map(|name| ((*name).to_string(), json!({})))
            .collect();
        json!({"type": "array", "items": {"type": "object", "properties": properties}})
    };
    let strings = json!({"type": "array", "items": {"type": "string"}});
    let properties = match tool {
        "run_requests" => json!({
            "summary": {"type": "object", "properties": {
                "total": {"type": "integer"},
                "passed": {"type": "integer"},
                "failed": {"type": "integer"},
            }},
            "results": objects(&["file", "name", "row", "status", "error", "assertions", "request", "response"]),
            "redactions": {"type": "array", "items": {"type": "object"}},
            "warnings": strings,
        }),
        "validate" => json!({
            "ok": {"type": "boolean"},
            "errors": objects(&["file", "line", "message", "expected", "hint"]),
            "warnings": objects(&["file", "line", "message"]),
        }),
        "list_environments" => json!({"environments": strings}),
        "list_secrets" => json!({"secrets": strings}),
        "list_sessions" => json!({"sessions": strings}),
        _ => unreachable!("no output schema for {tool}"),
    };
    Arc::new(object(json!({"type": "object", "properties": properties})))
}

#[derive(Debug, Clone)]
pub struct SuziServer {
    tool_router: ToolRouter<Self>,
}

impl SuziServer {
    pub fn new() -> Self {
        let mut tool_router = Self::tool_router();
        for route in tool_router.map.values_mut() {
            trim_input_schema(&mut route.attr.input_schema);
        }
        Self { tool_router }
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
        description = "List requests in .http files. Secrets show as ***.",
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
        description = "Show each request's headers, body, variables, assertions, and captures. Secrets show as ***.",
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
        description = "List environment names for env. Never values.",
        output_schema = output_schema("list_environments"),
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
        description = "List secret names for {{secret:NAME}}. Never values.",
        output_schema = output_schema("list_secrets"),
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
        description = "List saved session names. Never contents.",
        output_schema = output_schema("list_sessions"),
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
        description = "Get .http and suzi.toml syntax. Call before writing .http source.",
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
            Ok(args) => {
                match crate::schema::schema_for(args.directives.as_deref().unwrap_or(&[])) {
                    Ok(schema) => CallToolResult::structured(schema),
                    Err(error) => tool_error("get_schema", error.with_argument("directives")),
                }
            }
            Err(problem) => tool_error("get_schema", argument_error("get_schema", problem)),
        })
    }

    #[tool(
        name = "validate",
        description = "Report errors and warnings in .http files, or .http text as source. Sends nothing. Call before run_requests.",
        output_schema = output_schema("validate"),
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
        description = "Run .http files or source. Secrets are never returned: capture only what later requests need. Call validate, then dry_run, then run with fail_on_status. compact omits passing responses: leave it off if you may need a value. Live non-GET, @download, update_snapshots need allow_mutating. Conflicts: source with pattern; replay with record; dry_run with replay/update_snapshots.",
        output_schema = output_schema("run_requests"),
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
    let secrets = match settings.secret_backend {
        crate::config::SecretBackend::Command => settings.secret_commands.into_keys().collect(),
        backend => crate::secrets::list_secret_names_readonly_for_backend(root, backend)
            .map_err(SuziError::classify)?,
    };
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
    if let Some(redact) = &args.redact {
        let raw: crate::redact::RawRedaction =
            serde_json::from_value(Value::Object(redact.clone())).map_err(|_| {
                SuziError::usage(
                    "invalid redact rules: expected keys, headers, variables, packs, and rules; exceptions are not accepted",
                )
                .with_argument("redact")
            })?;
        if let Some(problem) = crate::redact::validate_raw(&raw, false).into_iter().next() {
            return Err(SuziError::usage(format!(
                "invalid redact rules: {}",
                replace_quoted_values(&problem)
            ))
            .with_argument("redact"));
        }
        options.extra_redaction = Some(raw);
    }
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

use std::fs;
use std::path::{Path, PathBuf};

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, ServiceExt, schemars, tool, tool_handler, tool_router};
use serde::Deserialize;
use serde_json::json;

use crate::parser;
use crate::run::{self, RunOptions};
use crate::vars;

const DEFAULT_PATTERN: &str = "**/*.http";

/// Wraps tool arguments so schema/type errors become MCP tool errors instead of JSON-RPC protocol errors.
#[derive(Debug)]
struct Lenient<T>(Result<T, String>);

impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for Lenient<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(Self(
            serde_json::from_value(value).map_err(|e| e.to_string()),
        ))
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
    /// Glob pattern for .http files (default `**/*.http` over the current directory)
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
struct RunRequestsArgs {
    /// Glob pattern for .http files (default `**/*.http` over the current directory)
    #[serde(default)]
    pattern: Option<String>,
    /// Resolve variables and print requests without sending HTTP (default false)
    #[serde(default)]
    dry_run: Option<bool>,
    /// Only run requests matching any listed tag; empty or omitted means no tag filter
    #[serde(default)]
    tags: Option<Vec<String>>,
    /// Only run requests whose name equals one listed name; empty or omitted means no name filter
    #[serde(default)]
    request: Option<Vec<String>>,
    /// Named environment from `suzi.toml`
    #[serde(default)]
    env: Option<String>,
    /// Explicit config path (relative paths resolve from the current directory)
    #[serde(default)]
    config: Option<String>,
    /// Stop after the first failed request (default false)
    #[serde(default)]
    fail_fast: Option<bool>,
}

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
    ) -> Result<CallToolResult, String> {
        let args = args.0?;
        list_requests_impl(&args).map(CallToolResult::structured)
    }

    #[tool(
        name = "run_requests",
        description = "Run .http files matching a glob pattern and return the same JSON document as `suzi run --json`. Optionally filter by tags/request names, select a named env or config path, or fail fast. With dry_run=true it resolves variables and prints requests without sending HTTP or mutating anything; otherwise it sends real HTTP requests.",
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
    ) -> Result<CallToolResult, String> {
        let args = args.0?;
        // reqwest::blocking builds its own Tokio runtime; keep it off the MCP runtime threads.
        let value = tokio::task::spawn_blocking(move || {
            let root = std::env::current_dir()
                .map_err(|e| format!("failed to determine current directory: {e}"))?;
            run_requests_impl(&args, root)
        })
        .await
        .map_err(|e| format!("run_requests task failed: {e}"))??;
        Ok(CallToolResult::structured(value))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for SuziServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "suzi-http: list and run requests from .http files. Secrets are resolved locally and redacted from all output.",
        )
    }
}

fn matching_files(pattern: &str) -> Result<Vec<(String, PathBuf)>, String> {
    let entries =
        glob::glob(pattern).map_err(|e| format!("invalid glob pattern `{pattern}`: {e}"))?;
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("failed to scan paths matching `{pattern}`: {e}"))?;
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("http") {
            continue;
        }
        let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !seen.insert(key) {
            continue;
        }
        let display = run::normalize_display_path(&path);
        files.push((display, path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn parsed_requests(
    files: Vec<(String, PathBuf)>,
) -> Result<Vec<(String, parser::Request)>, String> {
    let mut out = Vec::new();
    for (display, path) in files {
        let content =
            fs::read_to_string(&path).map_err(|e| format!("failed to read `{display}`: {e}"))?;
        let parsed = parser::parse_str(&display, &content).map_err(|e| e.to_string())?;
        for request in parsed.requests {
            out.push((display.clone(), request));
        }
    }
    Ok(out)
}

fn list_requests_impl(args: &ListRequestsArgs) -> Result<serde_json::Value, String> {
    let pattern = args.pattern.as_deref().unwrap_or(DEFAULT_PATTERN);
    let files = matching_files(pattern)?;
    let tags = args.tags.as_deref().unwrap_or(&[]);
    let names = args.request.as_deref().unwrap_or(&[]);
    let mut out = Vec::new();
    for (display, request) in parsed_requests(files)? {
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

pub(crate) fn list_requests_for_path(path: &Path) -> Result<serde_json::Value, String> {
    let paths = run::collect_http_files(path).map_err(|e| e.to_string())?;
    let files = paths
        .into_iter()
        .map(|p| {
            let display = run::normalize_display_path(&p);
            (display, p)
        })
        .collect();
    let out = parsed_requests(files)?
        .into_iter()
        .map(|(display, request)| {
            json!({
                "file": display,
                "name": request.name,
                "method": request.method,
                "url": vars::mask_secret_refs(&request.url_template),
                "tags": request.tags,
            })
        })
        .collect();
    Ok(serde_json::Value::Array(out))
}

fn run_requests_impl(args: &RunRequestsArgs, root: PathBuf) -> Result<serde_json::Value, String> {
    let pattern = args.pattern.as_deref().unwrap_or(DEFAULT_PATTERN);
    let files = matching_files(pattern)?;
    if files.is_empty() {
        return Err(format!("no .http files match `{pattern}`"));
    }
    let mut options = RunOptions::new(root);
    options.dry_run = args.dry_run.unwrap_or(false);
    options.fail_fast = args.fail_fast.unwrap_or(false);
    options.tags = args.tags.clone().unwrap_or_default();
    options.request_names = args.request.clone().unwrap_or_default();
    options.env = args.env.clone();
    options.config = args.config.as_ref().map(PathBuf::from);
    match run::run_file_groups(files, &options) {
        Ok(output) => Ok(crate::output::to_json_value(&output)),
        Err(err) => Err(err.to_string()),
    }
}

pub fn serve() -> i32 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("error: failed to start MCP runtime: {err}");
            return 2;
        }
    };
    runtime.block_on(async {
        let server = SuziServer::new();
        match server.serve(rmcp::transport::stdio()).await {
            Ok(running) => match running.waiting().await {
                Ok(_) => 0,
                Err(err) => {
                    eprintln!("error: MCP server stopped unexpectedly: {err}");
                    2
                }
            },
            Err(err) => {
                eprintln!("error: failed to start MCP server: {err}");
                2
            }
        }
    })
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
        let value = list_requests_impl(&args).unwrap();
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
        assert_eq!(list_requests_impl(&empty).unwrap(), json!([]));

        let invalid = ListRequestsArgs {
            pattern: Some("[".into()),
            ..Default::default()
        };
        assert!(list_requests_impl(&invalid).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_requests_dry_run_returns_json_doc_and_errors_when_no_files() {
        let dir = temp_dir("run");
        fs::write(
            dir.join("a.http"),
            "# @name ping\nGET https://x/ping?t={{secret:mcp_test_tok}}\n",
        )
        .unwrap();
        // SAFETY: unique env var name for this test.
        unsafe { std::env::set_var("SUZI_SECRET_MCP_TEST_TOK", "secret-val-xyz") };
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
        unsafe { std::env::remove_var("SUZI_SECRET_MCP_TEST_TOK") };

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
        let value = list_requests_impl(&by_tag).unwrap();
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
            list_requests_impl(&both).unwrap().as_array().unwrap().len(),
            1
        );

        let by_name = ListRequestsArgs {
            pattern: Some(pattern),
            request: Some(vec!["named".into(), "other".into()]),
            ..Default::default()
        };
        let names: Vec<serde_json::Value> = list_requests_impl(&by_name)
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
            list_requests_impl(&no_tags)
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
            "# @name first\n# @tag smoke\nGET {{base_url}}/one?t={{secret:mcp_test_tok}}\n\
             ###\n# @name second\n# @tag other\nGET {{base_url}}/two\n",
        )
        .unwrap();
        unsafe { std::env::set_var("SUZI_SECRET_MCP_TEST_TOK", "secret-val-xyz") };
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
        unsafe { std::env::remove_var("SUZI_SECRET_MCP_TEST_TOK") };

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
        let files = matching_files(&pattern).unwrap();
        assert_eq!(files.len(), 1, "{files:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}

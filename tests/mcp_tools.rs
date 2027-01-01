//! Tool definitions and rule errors of `suzi mcp`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::{Value, json};
use suzi_http::jsonschema;

const SECRET: &str = "mcp-tools-dummy-secret-4410";
const CAPTURED: &str = "mcp-tools-dummy-capture-5521";

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// One `suzi mcp` session in its own directory. Everything the server prints is kept.
struct Mcp {
    dir: PathBuf,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    printed: String,
}

impl Mcp {
    fn new(files: &[(&str, &str)]) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("suzi-mcp-tools-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (name, content) in files {
            fs::write(dir.join(name), content).unwrap();
        }
        let home = std::env::temp_dir().join(format!("suzi-it-empty-home-{}", std::process::id()));
        fs::create_dir_all(&home).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_suzi"))
            .arg("mcp")
            .current_dir(&dir)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env("SUZI_SECRET_IT_TOOLS", SECRET)
            .env("NO_PROXY", "127.0.0.1")
            .env_remove("SUZI_TRUST")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut mcp = Self {
            dir,
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
            next_id: 1,
            printed: String::new(),
        };
        mcp.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "tools-test", "version": "0"}}),
        );
        mcp
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        self.printed.push_str(&line);
        let mut reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], id, "{reply}");
        assert!(reply["result"].is_object(), "{reply}");
        reply["result"].take()
    }

    fn tools(&mut self) -> Vec<Value> {
        let mut result = self.request("tools/list", json!({}));
        serde_json::from_value(result["tools"].take()).unwrap()
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": tool, "arguments": arguments}))
    }

    /// The error object of a call that must fail.
    fn error(&mut self, tool: &str, arguments: Value) -> Value {
        let mut result = self.call(tool, arguments);
        assert_eq!(result["isError"], true, "{result}");
        result["structuredContent"]["error"].take()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Answers every request with `{"token": CAPTURED}`; `/fail` is a 500 that echoes the request.
fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let (status, body) = if head.starts_with("GET /fail") {
                ("500 Oops", json!({"echo": head}).to_string())
            } else {
                ("200 OK", json!({"token": CAPTURED}).to_string())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

fn find<'a>(tools: &'a [Value], name: &str) -> &'a Value {
    tools.iter().find(|tool| tool["name"] == name).unwrap()
}

/// Agents carry `tools/list` in context for a whole session. Before raising a budget, move the detail
/// into an error hint or the skill's references/mcp.md.
#[test]
fn read_only_and_allow_hosts_policy_apply_to_mcp_and_override_allow_mutating() {
    let base = serve();
    let config = format!(
        "[environments.prod]\nbase_url = \"{base}\"\n\n[policy]\nallow_hosts = [\"127.0.0.1\"]\n\n[policy.environments.prod]\nread_only = true\n"
    );
    let http = "# @name read\n# @assert status == 200\nGET {{base_url}}/ok\n\n###\n# @name write\nPOST {{base_url}}/write\n";
    let browser = format!(
        "# @oauth browser {base}/token authorize_url={base}/authorize client_id=c\nGET {base}/browser\n"
    );
    let mut mcp = Mcp::new(&[
        ("suzi.toml", config.as_str()),
        ("api.http", http),
        ("blocked.http", "GET https://evil.example.test/private\n"),
        ("browser.http", browser.as_str()),
    ]);
    let read = mcp.call(
        "run_requests",
        json!({"pattern": "api.http", "request": ["read"], "env": "prod"}),
    );
    assert_eq!(read["isError"], false, "{read}");

    let error = mcp.error(
        "run_requests",
        json!({"pattern": "api.http", "request": ["write"], "env": "prod", "allow_mutating": true}),
    );
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("read-only") && message.contains("prod"),
        "{error}"
    );
    assert_eq!(error["code"], "config", "{error}");
    let hint = error["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains("another environment") && hint.contains("read-only policy"),
        "{error}"
    );
    assert!(!hint.contains("allow_mutating"), "{error}");

    let snap = mcp.error(
        "run_requests",
        json!({"pattern": "api.http", "request": ["read"], "env": "prod", "update_snapshots": true, "allow_mutating": true}),
    );
    assert_eq!(snap["code"], "config", "{snap}");
    let hint = snap["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains("another environment") && hint.contains("read-only policy"),
        "{snap}"
    );
    assert!(!snap.to_string().contains("--dry-run"), "{snap}");
    assert!(!hint.contains("allow_mutating"), "{snap}");

    let dry = mcp.call(
        "run_requests",
        json!({"pattern": "api.http", "request": ["write"], "env": "prod", "dry_run": true, "allow_mutating": true}),
    );
    assert_eq!(dry["isError"], false, "{dry}");

    let blocked = mcp.call(
        "run_requests",
        json!({"pattern": "blocked.http", "dry_run": true}),
    );
    assert_eq!(blocked["isError"], false, "{blocked}");
    let rendered = blocked.to_string();
    assert!(rendered.contains("[policy] allow_hosts"), "{rendered}");
    assert!(rendered.contains("evil.example.test"), "{rendered}");

    let browser_error = mcp.error(
        "run_requests",
        json!({"pattern": "browser.http", "env": "prod", "allow_mutating": true}),
    );
    let message = browser_error["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("read-only") && message.contains("prod"),
        "{browser_error}"
    );
    assert_eq!(browser_error["code"], "config", "{browser_error}");
    let hint = browser_error["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains("another environment") && hint.contains("read-only policy"),
        "{browser_error}"
    );
    assert!(
        !browser_error.to_string().contains("no_browser=false"),
        "{browser_error}"
    );
}

#[test]
fn mcp_get_with_auth_and_oauth_skips_token_exchange_guard() {
    let base = serve();
    let http = format!(
        "# @auth basic user=me password=pw\n# @oauth client_credentials {base}/token client_id=c client_secret=oauth-client-secret\n# @assert status == 200\nGET {base}/me\n"
    );
    let mut mcp = Mcp::new(&[("api.http", http.as_str())]);
    let result = mcp.call("run_requests", json!({"pattern": "api.http"}));
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        result["structuredContent"]["summary"]["passed"], 1,
        "{result}"
    );
}

#[test]
fn validate_reports_jetbrains_body_syntax() {
    let mut mcp = Mcp::new(&[(
        "bad.http",
        "POST https://x.example/\nContent-Type: application/json\n\n< ./body.json\n",
    )]);
    let result = mcp.call("validate", json!({"pattern": "bad.http"}));
    assert_eq!(result["isError"], false, "{result}");
    let document = &result["structuredContent"];
    assert_eq!(document["ok"], false, "{document}");
    let error = &document["errors"][0];
    assert_eq!(error["code"], "parse", "{document}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("JetBrains file body"),
        "{document}"
    );
    assert!(
        error["hint"]
            .as_str()
            .unwrap()
            .contains("# @body-file path"),
        "{document}"
    );
}

#[test]
fn mcp_cannot_approve_project_command_secrets_and_requires_trust() {
    let mut mcp = Mcp::new(&[
        (
            "suzi.toml",
            "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"/bin/true\"]\n",
        ),
        (
            "api.http",
            "GET https://example.invalid/?t={{secret:api_token}}\n",
        ),
    ]);
    let tools = mcp.tools();
    assert!(
        tools.iter().all(|tool| tool["name"] != "trust"),
        "MCP must not expose a trust approval tool: {tools:?}"
    );
    let error = mcp.error(
        "run_requests",
        json!({"pattern": "api.http", "dry_run": true}),
    );
    assert_eq!(error["code"], "config", "{error}");
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("not trusted") && message.contains("suzi trust"),
        "{error}"
    );
    assert!(!mcp.dir.join("trust.toml").exists());
}

#[test]
fn tool_definitions_stay_small_and_keep_what_agents_need() {
    let mut tools = Mcp::new(&[]).tools();
    let descriptions = |name: &str| {
        find(&tools, name)["description"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let run = descriptions("run_requests");
    for needed in [
        "validate, then dry_run",
        "capture only what later requests need",
        "run with fail_on_status",
        "compact omits passing responses",
        "need allow_mutating",
        "Secrets are never returned",
        "Conflicts: source with pattern",
    ] {
        assert!(run.contains(needed), "missing `{needed}`: {run}");
    }
    assert!(descriptions("validate").contains("before run_requests"));
    assert!(descriptions("get_schema").contains("before writing"));

    let mut output = 0;
    for tool in &mut tools {
        if let Some(schema) = tool.as_object_mut().unwrap().remove("outputSchema") {
            output += schema.to_string().len();
        }
    }
    let list = json!({"tools": tools}).to_string().len();
    assert!(list < 5_000, "tools/list is {list} bytes, budget 5000");
    assert!(
        output < 1_000,
        "output schemas are {output} bytes, budget 1000"
    );
}

#[test]
fn run_requests_redact_adds_rules_for_a_call_and_rejects_exceptions() {
    let mut mcp = Mcp::new(&[]);
    let source = "POST https://x.invalid/\nContent-Type: application/json\n\n        {\"vault_code\":\"432100\",\"ticket\":\"ticket-12345678\",\"email\":\"ops@example.test\"}\n";
    let result = mcp.call(
        "run_requests",
        json!({
            "source": source,
            "dry_run": true,
            "redact": {
                "keys": ["vault_code"],
                "packs": ["pii"],
                "rules": [{"name": "ticket", "pattern": "ticket-[0-9]{8}"}]
            }
        }),
    );
    assert_eq!(result["isError"], false, "{result}");
    let rendered = result.to_string();
    for secret in ["432100", "ticket-12345678", "ops@example.test"] {
        assert!(!rendered.contains(secret), "redact rule leaked");
    }
    let result = mcp.call("run_requests", json!({"source": source, "dry_run": true}));
    assert_eq!(result["isError"], false, "{result}");
    let rendered = result.to_string();
    assert!(
        rendered.contains("432100"),
        "call rules leaked to another call"
    );
    assert!(rendered.contains("ticket-12345678"));
    assert!(rendered.contains("ops@example.test"));

    for redact in [
        json!({"allow": [{"jsonpath": "$.x"}]}),
        json!({"rules": [{"name": "empty", "pattern": "a*"}]}),
        json!({"packs": ["unknown-pack"]}),
    ] {
        let error = mcp.error(
            "run_requests",
            json!({"source": "GET https://x.invalid/\n", "dry_run": true, "redact": redact}),
        );
        let message = error["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("invalid redact rules") || message.contains("invalid arguments"),
            "{error}"
        );
    }
}

#[test]
fn input_schemas_accept_the_same_arguments_as_the_server() {
    let mut mcp = Mcp::new(&[("a.http", "# @name a\nGET https://x.invalid/\n")]);
    let tools = mcp.tools();
    let string = json!("x");
    let list = json!(["a"]);
    let flag = json!(true);
    let number = json!(5);
    let run: Vec<(&str, &Value)> = [
        "pattern",
        "source",
        "data",
        "env",
        "config",
        "env_file",
        "session",
        "body_limit",
        "cacert",
        "client_cert",
        "client_key",
        "record",
        "replay",
        "spec",
    ]
    .map(|name| (name, &string))
    .into_iter()
    .chain(["tags", "request"].map(|name| (name, &list)))
    .chain(["jobs", "timeout", "oauth_login_timeout"].map(|name| (name, &number)))
    .chain(
        [
            "dry_run",
            "with_deps",
            "discover_config",
            "fail_fast",
            "fail_on_status",
            "stream",
            "compact",
            "update_snapshots",
            "no_browser",
            "allow_mutating",
        ]
        .map(|name| (name, &flag)),
    )
    .collect();
    let vars = json!({"k": "v"});
    let redact = json!({"keys": ["pin"], "rules": [{"name": "r", "pattern": "acme_[a-z]+"}]});
    let run = [run, vec![("vars", &vars), ("redact", &redact)]].concat();
    let filters = vec![("pattern", &string), ("tags", &list), ("request", &list)];
    let check = vec![("pattern", &string), ("source", &string), ("data", &string)];
    for (tool, arguments) in [
        ("run_requests", run),
        ("list_requests", filters.clone()),
        ("describe_requests", filters),
        ("validate", check),
        ("get_schema", vec![("directives", &list)]),
    ] {
        let schema = &find(&tools, tool)["inputSchema"];
        assert_eq!(schema["type"], "object");
        assert!(schema.get("required").is_none(), "{schema}");
        let declared: BTreeSet<&str> = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expected: BTreeSet<&str> = arguments.iter().map(|(name, _)| *name).collect();
        assert_eq!(declared, expected, "{tool}");
        for (name, value) in arguments {
            let errors = |value: &Value| jsonschema::validate(schema, &json!({ name: value }));
            assert_eq!(errors(value), [""; 0], "{tool} {name}");
            assert_eq!(errors(&Value::Null), [""; 0], "{tool} {name}");
            assert!(!errors(&json!(1.5)).is_empty(), "{tool} {name}");
        }
        // Strict clients send null for every argument they leave out.
        let mut nulls: Value = declared.iter().map(|name| (*name, Value::Null)).collect();
        if tool == "run_requests" {
            nulls["dry_run"] = json!(true);
        }
        let result = mcp.call(tool, nulls);
        assert_eq!(result["isError"], false, "{tool}: {result}");
    }
}

#[test]
fn real_results_match_the_declared_output_schemas() {
    let base = serve();
    let live = format!(
        "# @name login\n# @capture token = jsonpath $.token\n# @assert status == 200\nGET {base}/login\n\n\
         ###\n# @name use\n# @snapshot\nGET {base}/use?t={{{{token}}}}\n\n\
         ###\n# @name broken\nGET {base}/fail\nX-Key: {{{{secret:IT_TOOLS}}}}\nX-Token: {{{{token}}}}\n"
    );
    let row = format!("# @name row\n# @assert status == 200\nGET {base}/row/{{{{id}}}}\n");
    let mut mcp = Mcp::new(&[
        ("live.http", &live),
        ("row.http", &row),
        (
            "bad.http",
            "# @asert status == 200\nGET https://x.invalid/\n",
        ),
        ("rows.csv", "id\n1\n2\n"),
        ("suzi.toml", "[environments.dev]\nx = \"1\"\n"),
        (
            "deps.http",
            "# @name make\n# @capture t = jsonpath $.t\nPOST https://x.invalid/\n###\n# @name take\nGET https://x.invalid/{{t}}\n",
        ),
    ]);
    let tools = mcp.tools();
    let calls = [
        (
            "run_requests",
            json!({"pattern": "live.http", "fail_on_status": true, "update_snapshots": true, "allow_mutating": true}),
        ),
        (
            "run_requests",
            json!({"pattern": "live.http", "fail_on_status": true}),
        ),
        (
            "run_requests",
            json!({"pattern": "live.http", "fail_on_status": true, "compact": true}),
        ),
        (
            "run_requests",
            json!({"pattern": "live.http", "stream": true, "jobs": 3}),
        ),
        (
            "run_requests",
            json!({"pattern": "live.http", "dry_run": true}),
        ),
        (
            "run_requests",
            json!({"pattern": "live.http", "dry_run": true, "compact": true}),
        ),
        (
            "run_requests",
            json!({"pattern": "row.http", "data": "rows.csv"}),
        ),
        ("run_requests", json!({"pattern": "row.http"})),
        (
            "run_requests",
            json!({"pattern": "deps.http", "request": ["take"], "with_deps": true, "dry_run": true}),
        ),
        ("run_requests", json!({"pattern": "deps.http"})),
        ("run_requests", json!({"jobs": "many"})),
        ("validate", json!({"pattern": "live.http"})),
        ("validate", json!({"pattern": "bad.http"})),
        ("validate", json!({"source": live, "pattern": "live.http"})),
        ("list_environments", json!({})),
        ("list_secrets", json!({})),
        ("list_sessions", json!({})),
    ];
    let mut seen: BTreeSet<(&str, String)> = BTreeSet::new();
    let mut failed_calls = 0;
    for (tool, arguments) in calls {
        let schema = &find(&tools, tool)["outputSchema"];
        assert_eq!(schema["type"], "object", "{tool}");
        let result = mcp.call(tool, arguments.clone());
        let document = &result["structuredContent"];
        assert_eq!(
            jsonschema::validate(schema, document),
            [""; 0],
            "{tool} {arguments}: {document}"
        );
        failed_calls += usize::from(result["isError"] == true);
        for (field, value) in document.as_object().unwrap() {
            seen.insert((tool, field.clone()));
            for item in value.as_array().into_iter().flatten() {
                for name in item.as_object().into_iter().flatten().map(|(name, _)| name) {
                    seen.insert((tool, format!("{field}.{name}")));
                }
            }
        }
    }
    assert_eq!(failed_calls, 3);

    // Every declared field is one that results really have.
    for tool in &tools {
        let name = tool["name"].as_str().unwrap();
        let fields = tool["outputSchema"]["properties"].as_object();
        for (field, schema) in fields.into_iter().flatten() {
            assert!(seen.contains(&(name, field.clone())), "{name} {field}");
            for item in schema["items"]["properties"]
                .as_object()
                .into_iter()
                .flatten()
            {
                let path = format!("{field}.{}", item.0);
                assert!(seen.contains(&(name, path.clone())), "{name} {path}");
            }
        }
    }
    // The arrays of these two are not objects, and get_schema documents itself.
    for name in ["list_requests", "describe_requests", "get_schema"] {
        assert!(find(&tools, name).get("outputSchema").is_none(), "{name}");
    }
    assert!(!mcp.printed.contains(SECRET));
    assert!(!mcp.printed.contains(CAPTURED));
}

/// Ignoring a misspelled filter would run every request instead of the one the agent meant.
#[test]
fn unknown_arguments_are_rejected_without_running_or_echoing_anything() {
    let base = serve();
    let file = format!("### ping\nGET {base}/ok\n");
    let mut mcp = Mcp::new(&[("a.http", file.as_str())]);
    let sneaky = format!("{SECRET}`, expected `{SECRET}");
    for name in ["file", "allow-mutating", SECRET, sneaky.as_str()] {
        let error = mcp.error("run_requests", json!({ name: "a.http" }));
        let message = error["message"].as_str().unwrap();
        assert_eq!(error["code"], "usage", "{error}");
        assert!(message.contains("unknown argument"), "{message}");
        assert!(message.contains("`pattern`"), "{message}");
    }
    let error = mcp.error("list_requests", json!({"names": ["ping"]}));
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("`request`"), "{message}");
    let error = mcp.error("list_secrets", json!({"pattern": "x"}));
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("takes none"), "{message}");
    mcp.error(
        "list_secrets",
        json!({ format!("x, expected {SECRET}"): 1 }),
    );
    assert!(!mcp.printed.contains(SECRET), "{}", mcp.printed);
}

#[test]
fn a_wrong_type_names_its_argument_and_never_the_value() {
    let mut mcp = Mcp::new(&[("a.http", "GET https://x.invalid/\n")]);
    for (tool, arguments, name) in [
        (
            "run_requests",
            json!({"pattern": "a.http", "jobs": 2, "dry_run": SECRET}),
            "dry_run",
        ),
        (
            "run_requests",
            json!({"pattern": "a.http", "jobs": SECRET, "fail_fast": true}),
            "jobs",
        ),
        // Text in the value cannot pass for a name.
        (
            "run_requests",
            json!({"pattern": "a.http", "vars": {SECRET: [SECRET]}, "tags": ["a"]}),
            "vars",
        ),
        (
            "list_requests",
            json!({"pattern": "a.http", "tags": format!("missing field `{SECRET}`")}),
            "tags",
        ),
        ("validate", json!({"pattern": 5}), "pattern"),
    ] {
        let error = mcp.error(tool, arguments);
        let message = error["message"].as_str().unwrap();
        assert_eq!(error["context"]["argument"], name, "{error}");
        assert!(
            message.starts_with(&format!(
                "invalid arguments for tool `{tool}`: `{name}`: invalid type: "
            )),
            "{message}"
        );
    }
    // With an unknown name in the call too, whichever error comes first, no input is repeated.
    for name in [SECRET.to_string(), format!("zz{SECRET}")] {
        mcp.error("run_requests", json!({"jobs": SECRET, name: 1}));
    }
    assert!(!mcp.printed.contains(SECRET), "{}", mcp.printed);
}

#[test]
fn broken_rules_say_how_to_fix_the_call() {
    let oauth = "GET https://x.invalid/\n";
    let mut mcp = Mcp::new(&[
        (
            "get.http",
            "# @name get\nGET https://x.invalid/{{secret:IT_TOOLS}}\n",
        ),
        (
            "post.http",
            "# @name post\nPOST https://x.invalid/{{secret:IT_TOOLS}}\n",
        ),
        (
            "download.http",
            "# @download out.bin\nGET https://x.invalid/\n",
        ),
        (
            "late.http",
            "# @name take\nGET https://x.invalid/{{t}}\n###\n# @name make\n# @capture t = jsonpath $.t\nGET https://x.invalid/\n",
        ),
        (
            "client.http",
            &format!(
                "# @oauth client_credentials https://x.invalid/token client_id=c client_secret=s\n{oauth}"
            ),
        ),
        (
            "browser.http",
            &format!(
                "# @oauth browser https://x.invalid/token authorize_url=https://x.invalid/auth client_id=c\n{oauth}"
            ),
        ),
        ("rows.csv", "id\n1\n"),
    ]);
    for (arguments, fixes) in [
        (
            json!({"source": oauth, "pattern": "get.http"}),
            &["source", "pattern"][..],
        ),
        (json!({"pattern": "none/*.http"}), &["pattern"]),
        (json!({"pattern": "["}), &["pattern"]),
        (
            json!({"pattern": "post.http"}),
            &["allow_mutating=true", "dry_run=true"],
        ),
        (
            json!({"pattern": "download.http"}),
            &["allow_mutating=true", "dry_run=true"],
        ),
        (
            json!({"pattern": "client.http"}),
            &["allow_mutating=true", "dry_run=true"],
        ),
        (
            json!({"pattern": "browser.http"}),
            &["no_browser=false", "allow_mutating=true"],
        ),
        (
            json!({"pattern": "get.http", "update_snapshots": true}),
            &["allow_mutating=true"],
        ),
        (
            json!({"pattern": "get.http", "update_snapshots": true, "dry_run": true}),
            &["update_snapshots", "dry_run"],
        ),
        (
            json!({"pattern": "get.http", "record": "f", "replay": "f"}),
            &["record", "replay"],
        ),
        (
            json!({"pattern": "get.http", "replay": "f", "dry_run": true}),
            &["replay", "dry_run"],
        ),
        (
            json!({"pattern": "get.http", "data": "rows.csv", "session": "s"}),
            &["data", "session"],
        ),
        (
            json!({"pattern": "get.http", "data": "rows.csv", "record": "f"}),
            &["data"],
        ),
        (
            json!({"pattern": "get.http", "data": "rows.csv", "replay": "f"}),
            &["data"],
        ),
        (
            json!({"pattern": "download.http", "data": "rows.csv"}),
            &["data"],
        ),
        (
            json!({"pattern": "get.http", "jobs": 2, "session": "s"}),
            &["jobs=1"],
        ),
        (json!({"pattern": "client.http", "jobs": 2}), &["jobs=1"]),
        (json!({"pattern": "get.http", "jobs": 0}), &["jobs"]),
        (
            json!({"pattern": "get.http", "client_cert": "c.pem"}),
            &["client_cert", "client_key"],
        ),
        (
            json!({"pattern": "get.http", "timeout": 0}),
            &["timeout", "seconds"],
        ),
        (
            json!({"pattern": "get.http", "oauth_login_timeout": 0}),
            &["oauth_login_timeout"],
        ),
        (
            json!({"pattern": "get.http", "body_limit": "lots"}),
            &["body_limit", "full"],
        ),
        (
            json!({"pattern": "get.http", "session": "a/b"}),
            &["letters"],
        ),
        (
            json!({"pattern": "late.http", "request": ["take"], "with_deps": true}),
            &["with_deps", "vars"],
        ),
        (
            json!({"pattern": "get.http", "env_file": "../x.env"}),
            &["directory"],
        ),
        (
            json!({"pattern": "get.http", "config": "../suzi.toml"}),
            &["directory"],
        ),
        (
            json!({"pattern": "get.http", "record": "../f"}),
            &["directory"],
        ),
        (
            json!({"pattern": "get.http", "spec": "../api.yaml"}),
            &["directory"],
        ),
        (
            json!({"pattern": "get.http", "data": "../rows.csv"}),
            &["directory"],
        ),
    ] {
        let error = mcp.error("run_requests", arguments.clone());
        let hint = error["hint"]
            .as_str()
            .unwrap_or_else(|| panic!("no hint: {arguments}: {error}"));
        for fix in fixes {
            assert!(hint.contains(fix), "{arguments}: {error}");
        }
    }
    let error = mcp.error("validate", json!({"source": oauth, "pattern": "get.http"}));
    assert_eq!(error["hint"], "pass only one of source and pattern");
    assert!(!mcp.printed.contains(SECRET));
}

#[test]
fn get_schema_returns_only_the_named_directives() {
    let mut mcp = Mcp::new(&[]);
    let full = mcp.call("get_schema", json!({}))["structuredContent"].take();
    assert!(full["config"].is_object());
    assert_eq!(
        mcp.call("get_schema", json!({"directives": []}))["structuredContent"],
        full
    );
    let some = mcp.call("get_schema", json!({"directives": ["poll"]}))["structuredContent"].take();
    assert_eq!(some["http"]["directives"].as_array().unwrap().len(), 1);
    assert_eq!(some["http"]["directives"][0]["name"], "poll");
    assert!(some.to_string().len() < 1_500);
    let error = mcp.error("get_schema", json!({"directives": [SECRET]}));
    assert_eq!(error["context"]["argument"], "directives");
    assert!(
        error["hint"]
            .as_str()
            .unwrap()
            .contains("available directives")
    );
    assert!(!mcp.printed.contains(SECRET));
}

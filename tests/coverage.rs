//! `suzi coverage` and response checks with `suzi run --spec`.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::{Value, json};

const SECRET: &str = "cov-dummy-secret-7719";

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(files: &[(&str, &str)]) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let name = format!("suzi-coverage-{}-{n}", std::process::id());
        let dir = Self(std::env::temp_dir().join(name));
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(dir.0.join("project")).unwrap();
        for (name, content) in files {
            dir.write(name, content);
        }
        dir
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.0.join("project").join(name), content).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = suzi_bin();
        command
            .args(args)
            .current_dir(self.0.join("project"))
            .env("NO_PROXY", "127.0.0.1")
            .env("SUZI_SECRET_COV", SECRET);
        command
    }

    fn suzi(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Exit code and JSON document.
    fn json(&self, args: &[&str]) -> (Option<i32>, Value) {
        let out = self.suzi(args);
        let doc = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|err| panic!("{err}: {}", text(&out.stderr)));
        (out.status.code(), doc)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Answer each path with `(path, status, content type, body)`; returns the origin.
fn serve(routes: Vec<(&'static str, u16, &'static str, String)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            let target = request.split(' ').nth(1).unwrap_or_default();
            let path = target.split('?').next().unwrap();
            let (_, status, kind, body) = routes
                .iter()
                .find(|route| route.0 == path)
                .unwrap_or_else(|| panic!("no route for {path}"));
            let kind = match *kind {
                "" => String::new(),
                kind => format!("Content-Type: {kind}\r\n"),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\n{kind}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    origin
}

const COVERAGE_SPEC: &str = "\
openapi: 3.0.3
servers:
  - url: https://api.example.com/v1
paths:
  /users:
    get: {operationId: listUsers, responses: {200: {description: ok}}}
    post: {responses: {201: {description: ok}}}
  /users/{id}:
    get: {responses: {200: {description: ok}}}
  /users/me:
    get: {responses: {200: {description: ok}}}
";

const COVERAGE_HTTP: &str = "\
@who = me
# @name list
# @assert status == 200
GET {{base}}/users?limit=1

### one
# @name one
GET https://api.example.com/v1/users/{{secret:cov}}

### me
# @name me
# @assert status == 200
GET {{base}}/users/{{who}}

### gone
# @name gone
DELETE {{base}}/users/{{id}}?key=literal-key

### else
# @name else
GET https://other.example/{{secret:cov}}/cov-dummy-secret-7719/x/y
";

#[test]
fn coverage_reports_every_group_without_sending_or_resolving() {
    let dir = TestDir::new(&[("api.yaml", COVERAGE_SPEC), ("a.http", COVERAGE_HTTP)]);
    let (code, doc) = dir.json(&["coverage", "--spec", "api.yaml", "--json"]);
    assert_eq!(code, Some(0));
    assert_eq!(
        doc,
        json!({
            "spec": "api.yaml",
            "summary": {
                "operations": 4, "tested": 3, "untested": 1, "percent": 75.0,
                "requests": 5, "unmatched": 2, "unasserted": 1
            },
            "tested": [
                {"method": "GET", "path": "/users", "operation_id": "listUsers",
                 "requests": [{"file": "a.http", "name": "list"}]},
                {"method": "GET", "path": "/users/me", "operation_id": null,
                 "requests": [{"file": "a.http", "name": "me"}]},
                {"method": "GET", "path": "/users/{id}", "operation_id": null,
                 "requests": [{"file": "a.http", "name": "one"}]}
            ],
            "untested": [
                {"method": "POST", "path": "/users", "operation_id": null, "requests": []}
            ],
            "unmatched": [
                {"file": "a.http", "name": "gone", "method": "DELETE",
                 "url": "{{base}}/users/{{id}}", "reason": "`/users/{id}` has no DELETE operation"},
                {"file": "a.http", "name": "else", "method": "GET",
                 "url": "https://other.example/***/***/x/y", "reason": "no path in the spec matches"}
            ],
            "unasserted": [
                {"file": "a.http", "name": "one", "method": "GET", "path": "/users/{id}"}
            ],
            "warnings": []
        })
    );
    assert!(!dir.0.join("project/.suzi").exists());

    let human = text(
        &dir.suzi(&["coverage", "--spec", "api.yaml", "a.http"])
            .stdout,
    );
    for line in [
        "tested  GET  /users  listUsers  (list in a.http)\n",
        "untested  POST  /users\n",
        "unasserted  a.http  one  GET  /users/{id}\n",
        "coverage: 3 of 4 operations tested (75.0%), 5 requests, 2 unmatched, 1 unasserted\n",
    ] {
        assert!(human.contains(line), "{line}: {human}");
    }
    assert!(
        !human.contains(SECRET) && !human.contains("literal-key"),
        "{human}"
    );
}

#[test]
fn coverage_exit_codes() {
    let dir = TestDir::new(&[
        ("api.yaml", COVERAGE_SPEC),
        ("a.http", COVERAGE_HTTP),
        ("empty.json", r#"{"openapi": "3.1.0", "paths": {}}"#),
        ("bad.http", "# @assert nonsense\nGET https://x/\n"),
    ]);
    let code = |args: &[&str]| {
        let out = dir.suzi(&[&["coverage"], args].concat());
        (out.status.code(), text(&out.stderr))
    };
    assert_eq!(
        code(&["a.http", "--spec", "api.yaml", "--fail-under", "75"]).0,
        Some(0)
    );
    let (status, stderr) = code(&["a.http", "--spec", "api.yaml", "--fail-under", "76"]);
    assert_eq!(status, Some(1));
    assert!(
        stderr.contains("coverage 75.0% is below --fail-under 76"),
        "{stderr}"
    );
    for args in [
        &["a.http"][..],
        &["a.http", "--spec", "missing.yaml"],
        &["a.http", "--spec", "a.http"],
        &["a.http", "--spec", "empty.json"],
        &["a.http", "--spec", "api.yaml", "--fail-under", "101"],
        &["bad.http", "--spec", "api.yaml"],
        &["missing.http", "--spec", "api.yaml"],
    ] {
        assert_eq!(code(args).0, Some(2), "{args:?}");
    }
}

fn run_spec() -> String {
    let user = json!({"$ref": "#/components/responses/User"});
    let json_body = |schema: Value| json!({"description": "x", "content": {"application/json": {"schema": schema}}});
    json!({
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.com/v1"}],
        "paths": {
            "/good": {"get": {"responses": {"200": user}}},
            "/bad": {"get": {"responses": {"200": user}}},
            "/teapot": {"get": {"responses": {"200": user, "4xx": user}}},
            "/range": {"get": {"responses": {"2XX": user}}},
            "/fallback": {"get": {"responses": {"200": user, "default": json_body(json!({"type": "array"}))}}},
            "/html": {"get": {"responses": {"200": user}}},
            "/nocontent": {"get": {"responses": {"204": {"description": "x"}}}},
            "/csv": {"get": {"responses": {"200": {"content": {"text/*": {"schema": {"type": "string"}}}}}}},
            "/unsupported": {"get": {"responses": {"200": json_body(json!({"propertyNames": {"maxLength": 1}}))}}},
            "/remote": {"get": {"responses": {"200": {"$ref": "https://example.com/r.json"}}}}
        },
        "components": {
            "responses": {"User": {"description": "x", "content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/User"}}
            }}},
            "schemas": {"User": {
                "type": "object",
                "required": ["id"],
                "additionalProperties": false,
                "properties": {
                    "id": {"type": "integer"},
                    "nick": {"type": "string", "nullable": true},
                    "token": {"type": "string", "enum": ["none"]}
                }
            }}
        }
    })
    .to_string()
}

/// `(expr, passed, actual)` of every assertion of the only result.
fn outcome(doc: &Value) -> Vec<(String, bool, String)> {
    let assertions = doc["results"][0]["assertions"].as_array().unwrap();
    let field = |value: &Value| value.as_str().unwrap().to_string();
    assertions
        .iter()
        .map(|a| {
            (
                field(&a["expr"]),
                a["passed"].as_bool().unwrap(),
                field(&a["actual"]),
            )
        })
        .collect()
}

#[test]
fn run_checks_status_content_type_and_body() {
    let json_type = "application/json; charset=utf-8";
    let good = r#"{"id": 1, "nick": null}"#.to_string();
    let base = serve(vec![
        ("/v1/good", 200, json_type, good.clone()),
        ("/v1/bad", 200, "application/json", r#"{"id": "x"}"#.into()),
        ("/v1/teapot", 500, "application/json", good.clone()),
        ("/v1/range", 206, "application/json", good.clone()),
        ("/v1/fallback", 503, "application/json", good),
        ("/v1/html", 200, "text/html", "<p>".into()),
        ("/v1/nocontent", 204, "", String::new()),
    ]);
    let dir = TestDir::new(&[("spec.json", &run_spec())]);
    for (path, code, expected) in [
        (
            "good",
            0,
            vec![
                ("status", true, "200"),
                ("200 content type", true, "application/json"),
                ("200 body", true, "valid"),
            ],
        ),
        (
            "bad",
            1,
            vec![
                ("status", true, "200"),
                ("200 content type", true, "application/json"),
                ("200 body", false, "$.id: expected integer, got string"),
            ],
        ),
        (
            "teapot",
            1,
            vec![("status", false, "500, documented: 200, 4xx")],
        ),
        (
            "range",
            0,
            vec![
                ("status", true, "206"),
                ("206 content type", true, "application/json"),
                ("206 body", true, "valid"),
            ],
        ),
        (
            "fallback",
            1,
            vec![
                ("status", true, "503"),
                ("503 content type", true, "application/json"),
                ("503 body", false, "$: expected array, got object"),
            ],
        ),
        (
            "html",
            1,
            vec![
                ("status", true, "200"),
                (
                    "200 content type",
                    false,
                    "text/html, documented: application/json",
                ),
            ],
        ),
        ("nocontent", 0, vec![("status", true, "204")]),
    ] {
        dir.write("a.http", &format!("GET {base}/v1/{path}\n"));
        let (status, doc) = dir.json(&["run", "a.http", "--json", "--spec", "spec.json"]);
        assert_eq!(status, Some(code), "{path}: {doc}");
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(what, passed, actual)| {
                (
                    format!("spec GET /{path} {what}"),
                    passed,
                    actual.to_string(),
                )
            })
            .collect();
        assert_eq!(outcome(&doc), expected, "{path}");
        assert!(doc.get("warnings").is_none(), "{path}: {doc}");
        assert!(doc["results"][0].get("unasserted").is_none(), "{path}");
    }
    // Without the flag nothing changes.
    let (_, doc) = dir.json(&["run", "a.http", "--json"]);
    assert_eq!(doc["results"][0]["assertions"], json!([]));
    assert_eq!(doc["results"][0]["unasserted"], true);
}

#[test]
fn what_cannot_be_checked_is_a_warning_and_not_a_passed_assertion() {
    let base = serve(vec![
        ("/v1/csv", 200, "text/csv", "a,b".into()),
        (
            "/v1/unsupported",
            200,
            "application/json",
            r#"{"long": 1}"#.into(),
        ),
        ("/v1/remote", 200, "application/json", "{}".into()),
        ("/elsewhere", 200, "application/json", "{}".into()),
    ]);
    let dir = TestDir::new(&[("spec.json", &run_spec())]);
    for (path, passed, reason) in [
        ("v1/csv", 2, "`text/csv` bodies are not supported"),
        (
            "v1/unsupported",
            2,
            "the 200 body schema of GET /unsupported uses `propertyNames`",
        ),
        ("v1/remote", 1, "its `$ref` is external or unresolved"),
        ("elsewhere", 0, "no path in the spec matches"),
    ] {
        dir.write("a.http", &format!("# @name it\nGET {base}/{path}\n"));
        let args = [
            "run",
            "a.http",
            "--json",
            "--spec",
            "spec.json",
            "--junit",
            "out.xml",
        ];
        let (status, doc) = dir.json(&args);
        assert_eq!(status, Some(0), "{path}: {doc}");
        let assertions = outcome(&doc);
        assert_eq!(assertions.len(), passed, "{path}: {assertions:?}");
        assert!(
            assertions.iter().all(|(expr, ..)| !expr.contains("body")),
            "{path}"
        );
        let warning = format!("spec: response of `it` in `a.http` not checked: {reason}");
        assert_eq!(doc["warnings"], json!([warning]), "{path}");
        let junit = fs::read_to_string(dir.0.join("project/out.xml")).unwrap();
        assert!(junit.contains("not checked: "), "{junit}");
        let compact = dir
            .json(&[
                "run",
                "a.http",
                "--json",
                "--compact",
                "--spec",
                "spec.json",
            ])
            .1;
        assert_eq!(compact["warnings"], json!([warning]), "{path}");
    }
}

#[test]
fn failures_hide_secrets_and_captured_values_in_every_output() {
    // The unexpected property names are the secret and the captured value themselves.
    let captured = "captured-dummy-5531";
    let body = json!({"id": 1, "token": captured, SECRET: 1, captured: 2}).to_string();
    let base = serve(vec![("/v1/bad", 200, "application/json", body)]);
    let source = format!(
        "# @name bad\n# @capture tok = jsonpath $.token\nGET {base}/v1/bad?t={{{{secret:cov}}}}\n"
    );
    let dir = TestDir::new(&[("spec.json", &run_spec()), ("a.http", &source)]);
    for args in [
        &["--json"][..],
        &["--json", "--compact"],
        &["--verbose"],
        &["--json", "--error-json", "--jobs", "2"],
    ] {
        let run = ["run", "a.http", "--spec", "spec.json", "--junit", "out.xml"];
        let out = dir.suzi(&[&run, args].concat());
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
        let junit = fs::read_to_string(dir.0.join("project/out.xml")).unwrap();
        let all = format!("{}{}{junit}", text(&out.stdout), text(&out.stderr));
        assert!(all.contains("$.token: value is not one of"), "{all}");
        assert!(all.contains("***"), "{all}");
        for hidden in [SECRET, captured] {
            assert!(!all.contains(hidden), "{hidden} in {args:?}: {all}");
        }
    }
}

#[test]
fn replay_and_fail_fast_use_the_spec_too() {
    let base = serve(vec![("/v1/bad", 200, "application/json", "[]".into())]);
    let source = format!("# @name a\nGET {base}/v1/bad\n\n### b\n# @name b\nGET {base}/v1/bad\n");
    let dir = TestDir::new(&[("spec.json", &run_spec()), ("a.http", &source)]);
    assert_eq!(
        dir.suzi(&["run", "a.http", "--record", "fx"]).status.code(),
        Some(0)
    );
    let args = [
        "run",
        "a.http",
        "--replay",
        "fx",
        "--spec",
        "spec.json",
        "--fail-fast",
        "--json",
    ];
    let (code, doc) = dir.json(&args);
    assert_eq!(code, Some(1));
    assert_eq!(doc["summary"]["total"], 1, "{doc}");
}

#[test]
fn run_rejects_unusable_specs_before_sending() {
    let dir = TestDir::new(&[
        ("a.http", "GET http://127.0.0.1:9/x\n"),
        (
            "old.json",
            r#"{"swagger": "2.0", "paths": {"/x": {"get": {}}}}"#,
        ),
    ]);
    for (spec, message) in [
        ("old.json", "--spec needs an OpenAPI 3.x document"),
        ("missing.json", "failed to read `missing.json`"),
    ] {
        let out = dir.suzi(&["run", "a.http", "--spec", spec]);
        assert_eq!(out.status.code(), Some(2));
        assert!(text(&out.stderr).contains(message), "{}", text(&out.stderr));
    }
}

/// Result of one MCP `run_requests` call.
fn mcp_run(dir: &TestDir, arguments: Value) -> Value {
    let mut child = dir
        .command(&["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    for message in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}
        }}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "run_requests", "arguments": arguments}}),
    ] {
        writeln!(stdin, "{message}").unwrap();
    }
    let result = loop {
        let line = lines.next().unwrap().unwrap();
        let message: Value = serde_json::from_str(&line).unwrap();
        if message["id"] == 2 {
            break message["result"].clone();
        }
    };
    drop(stdin);
    child.wait().unwrap();
    result
}

#[test]
fn mcp_checks_responses_and_keeps_the_spec_inside_the_root() {
    let base = serve(vec![("/v1/bad", 200, "application/json", "[]".into())]);
    let dir = TestDir::new(&[("spec.json", &run_spec())]);
    let source = format!("GET {base}/v1/bad\n");
    let result = mcp_run(&dir, json!({"source": source, "spec": "spec.json"}));
    let doc = &result["structuredContent"];
    assert_eq!(doc["summary"]["failed"], 1, "{result}");
    assert_eq!(outcome(doc)[2].2, "$: expected object, got array");

    fs::write(dir.0.join("outside.json"), run_spec()).unwrap();
    let result = mcp_run(&dir, json!({"source": source, "spec": "../outside.json"}));
    assert_eq!(result["isError"], true, "{result}");
    assert!(
        result.to_string().contains("is outside the server root"),
        "{result}"
    );
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

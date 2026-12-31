//! `suzi run --json --compact` and the MCP `compact` argument.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;

use serde_json::{Value, json};

const SECRET: &str = "compact-dummy-secret-5821";
const CAPTURED: &str = "compact-dummy-capture-9034";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("suzi-compact-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, source: &str) {
        fs::write(self.0.join(name), source).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = suzi_bin();
        command
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_IT_COMPACT", SECRET)
            .env("NO_PROXY", "127.0.0.1");
        command
    }

    fn suzi(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        let out = self.suzi(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "stderr: {stderr}");
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Answer by path: `/fail` is a 500, `/events` is SSE, anything else a large 200.
fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            let _ = reader.read_line(&mut request_line);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                line.clear();
            }
            let path = request_line.split(' ').nth(1).unwrap_or("");
            let (status, kind, body) = match path {
                "/fail" => (
                    "500 Internal Server Error",
                    "application/json",
                    format!(r#"{{"why":"broken","echo":"{SECRET} {CAPTURED}"}}"#),
                ),
                "/events" => (
                    "200 OK",
                    "text/event-stream",
                    "data: first-event\n\ndata: second-event\n\n".to_string(),
                ),
                _ => (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"id":"{CAPTURED}","data":{{"note":"{SECRET}","pad":"{}"}}}}"#,
                        "x".repeat(5000)
                    ),
                ),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nX-Trace: trace-header\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

/// Durations and timings differ between runs, so drop them before comparing documents.
fn without_durations(mut value: Value) -> Value {
    for result in value["results"].as_array_mut().unwrap() {
        let result = result.as_object_mut().unwrap();
        result.remove("duration_ms");
        result.remove("timing");
    }
    value
}

#[test]
fn passing_request_is_under_300_bytes_even_when_an_assertion_matches_a_large_value() {
    let dir = TestDir::new("size");
    let base = serve();
    dir.write(
        "a.http",
        &format!(
            "# @name get-user\n# @assert status == 200\n# @assert jsonpath $.data contains pad\nGET {base}/users/1\n"
        ),
    );
    let full = dir.suzi(&["run", "a.http", "--json"]).stdout;
    let out = dir.suzi(&["run", "a.http", "--json", "--compact"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    println!("full={} compact={}", full.len(), text.len());
    assert!(full.len() > 4000);
    assert!(text.len() < 300, "{} bytes: {text}", text.len());

    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["compact"], true);
    let result = &value["results"][0];
    assert_eq!(result["name"], "get-user");
    assert_eq!(result["status"], 200);
    assert_eq!(result["error"], Value::Null);
    assert!(result.get("response").is_none());
    assert_eq!(result["assertions_passed"], 2);
}

#[test]
fn failures_are_identical_and_unasserted_results_stay_marked() {
    let dir = TestDir::new("mixed");
    let base = serve();
    dir.write(
        "a.http",
        &format!(
            "# @name login\n# @assert status == 200\n# @capture token = jsonpath $.id\nGET {base}/login\n\n\
             ###\n# @name broken\n# @assert status == 200\nGET {base}/fail\nX-Key: {{{{secret:IT_COMPACT}}}}\nX-Token: {{{{token}}}}\n\n\
             ###\n# @name unchecked\nGET {base}/fail\n\n\
             ###\n# @name unresolved\nGET {base}/{{{{missing}}}}\n"
        ),
    );
    for limit in ["4096", "10"] {
        let args = ["run", "a.http", "--json", "--body-limit", limit];
        let full = without_durations(dir.json(&args, 1));
        let compact = without_durations(dir.json(&[&args[..], &["--compact"]].concat(), 1));
        assert_eq!(compact["summary"], full["summary"]);
        // The body limit still governs failures, and nothing about them changes.
        assert_eq!(compact["results"][1], full["results"][1]);
        assert_eq!(
            compact["results"][1]["response"]["truncated"],
            limit == "10"
        );
        assert_eq!(compact["results"][3], full["results"][3]);
        assert!(compact["results"][3]["error"].is_string());
        assert_eq!(compact["results"][2]["unasserted"], true);
        assert!(compact["results"][2].get("response").is_none());

        let text = compact.to_string();
        assert!(!text.contains(SECRET), "{text}");
        assert!(!text.contains(CAPTURED), "{text}");
    }
    // A status failure of an unasserted request keeps its detail too.
    let strict = dir.json(
        &[
            "run",
            "a.http",
            "--json",
            "--compact",
            "--fail-on-status",
            "--request",
            "unchecked",
        ],
        1,
    );
    assert_eq!(strict["results"][0]["unasserted"], true);
    assert_eq!(strict["results"][0]["response"]["status"], 500);
    assert!(strict["results"][0]["response"]["body"].is_string());
}

#[test]
fn secret_and_capture_stay_hidden_in_kept_fields_of_passing_results() {
    let dir = TestDir::new("redact");
    let base = serve();
    dir.write(
        "a.http",
        &format!(
            "# @name login\n# @assert status == 200\n# @capture token = jsonpath $.id\nGET {base}/login\n\n\
             ###\n# @name use {CAPTURED}\n# @assert jsonpath $.id == {CAPTURED}\n# @assert jsonpath $.data.note == {SECRET}\nGET {base}/x/{{{{token}}}}?k={{{{secret:IT_COMPACT}}}}\n"
        ),
    );
    let out = dir.suzi(&["run", "a.http", "--json", "--compact"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("***"));
    assert!(!text.contains(SECRET), "{text}");
    assert!(!text.contains(CAPTURED), "{text}");
}

#[test]
fn download_stream_and_warnings_stay_visible() {
    let dir = TestDir::new("summary");
    let base = serve();
    dir.write(
        "a.http",
        &format!(
            "# @name save\n# @assert status == 200\n# @download out.json\nGET {base}/file\n\n\
             ###\n# @name events\n# @assert status == 200\n# @stream\nGET {base}/events\n"
        ),
    );
    let value = dir.json(&["run", "a.http", "--json", "--compact"], 0);
    let size = fs::metadata(dir.0.join("out.json")).unwrap().len();
    assert_eq!(
        value["results"][0]["response"],
        json!({"download": {"path": "out.json", "bytes": size}})
    );
    assert_eq!(
        value["results"][1]["response"],
        json!({"stream": {"content_type": "text/event-stream", "event_count": 2}})
    );

    dir.write(
        "deps.http",
        &format!(
            "# @name login\n# @assert status == 200\n# @capture token = jsonpath $.id\nPOST {base}/login\n\n\
             ###\n# @name me\n# @assert status == 200\nGET {base}/me/{{{{token}}}}\n"
        ),
    );
    let args = [
        "run",
        "deps.http",
        "--request",
        "me",
        "--with-deps",
        "--json",
    ];
    let full = dir.json(&args, 0);
    let compact = dir.json(&[&args[..], &["--compact"]].concat(), 0);
    assert!(full["warnings"].is_array());
    assert_eq!(compact["warnings"], full["warnings"]);
}

#[test]
fn compact_requires_json_and_changes_nothing_else() {
    let dir = TestDir::new("formats");
    let base = serve();
    dir.write(
        "a.http",
        &format!("# @name a\n# @assert status == 200\nGET {base}/a\n"),
    );
    let out = dir.suzi(&["run", "a.http", "--compact"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--json"));

    // --verbose stays a no-op with --json, and the JUnit file is still written.
    let value = dir.json(
        &[
            "run",
            "a.http",
            "--json",
            "--compact",
            "--verbose",
            "--junit",
            "r.xml",
        ],
        0,
    );
    assert!(value["results"][0].get("response").is_none());
    assert!(
        fs::read_to_string(dir.0.join("r.xml"))
            .unwrap()
            .contains("tests=\"1\"")
    );
    let full = dir.json(&["run", "a.http", "--json"], 0);
    assert!(full.get("compact").is_none());
    assert!(full["results"][0]["response"]["body"].is_string());
}

#[test]
fn mcp_compact_argument_matches_the_cli_and_warns_about_omitted_responses() {
    let dir = TestDir::new("mcp");
    let base = serve();
    let source = format!(
        "# @name ok\n# @assert status == 200\nGET {base}/ok\n\n\
         ###\n# @name broken\n# @assert status == 200\nGET {base}/fail\nX-Key: {{{{secret:IT_COMPACT}}}}\n"
    );
    let mut child = dir
        .command(&["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut call = |id: u64, method: &str, params: Value| -> Value {
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(stdin, "{message}").unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()["result"].clone()
    };
    call(
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "compact-test", "version": "0"}}),
    );
    let tools = call(2, "tools/list", json!({}));
    let full = call(
        3,
        "tools/call",
        json!({"name": "run_requests", "arguments": {"source": source}}),
    );
    let compact = call(
        4,
        "tools/call",
        json!({"name": "run_requests", "arguments": {"source": source, "compact": true}}),
    );
    drop(stdin);
    child.wait().unwrap();

    let tool = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "run_requests")
        .unwrap();
    assert!(
        tool["description"]
            .as_str()
            .unwrap()
            .contains("compact omits passing responses: leave it off if you may need a value")
    );
    assert!(tool["inputSchema"]["properties"]["compact"].is_object());

    let full = without_durations(full["structuredContent"].clone());
    let compact = without_durations(compact["structuredContent"].clone());
    assert!(full["results"][0]["response"].is_object());
    assert!(compact["results"][0].get("response").is_none());
    assert_eq!(compact["results"][1], full["results"][1]);
    assert!(!compact.to_string().contains(SECRET));
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

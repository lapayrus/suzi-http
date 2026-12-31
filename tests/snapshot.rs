//! `# @snapshot` and `--update-snapshots`, through the CLI and MCP.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

const SECRET: &str = "snapshot-dummy-secret-5821";
const OTHER_SECRET: &str = "snapshot-dummy-other-secret-77";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("suzi-snapshot-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, source: &str) {
        fs::write(self.0.join(name), source).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn command(&self, secret: &str, args: &[&str]) -> Command {
        let mut command = suzi_bin();
        command
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_IT_SNAPSHOT", secret)
            .env("NO_PROXY", "127.0.0.1");
        command
    }

    fn run_as(&self, secret: &str, args: &[&str]) -> (Option<i32>, String) {
        let Output {
            status,
            stdout,
            stderr,
        } = self.command(secret, args).output().unwrap();
        let text = [stdout, stderr].concat();
        (status.code(), String::from_utf8(text).unwrap())
    }

    /// Run and return stdout and stderr together.
    fn run(&self, args: &[&str], code: i32) -> String {
        let (actual, text) = self.run_as(SECRET, args);
        assert_eq!(actual, Some(code), "{args:?}: {text}");
        text
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        let out = self.command(SECRET, args).output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn mcp(&self, arguments: Value) -> Value {
        let mut child = self
            .command(SECRET, &["mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for message in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_requests", "arguments": arguments}}),
        ] {
            writeln!(stdin, "{message}").unwrap();
        }
        let reply = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
            .find(|reply| reply["id"] == 2)
            .unwrap();
        drop(stdin);
        child.wait().unwrap();
        reply["result"].clone()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Loopback server whose replies can be changed between runs.
#[derive(Clone)]
struct Server {
    base: String,
    replies: Arc<Mutex<BTreeMap<String, (u16, String)>>>,
    hits: Arc<Mutex<usize>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            replies: Arc::default(),
            hits: Arc::default(),
        };
        let shared = server.clone();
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
                *shared.hits.lock().unwrap() += 1;
                let path = request_line.split([' ', '?']).nth(1).unwrap_or("");
                let reply = shared.replies.lock().unwrap().get(path).cloned();
                let (status, body) = reply.unwrap_or((404, String::new()));
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        server
    }

    fn set(&self, path: &str, status: u16, body: impl ToString) {
        let reply = (status, body.to_string());
        self.replies.lock().unwrap().insert(path.to_string(), reply);
    }
}

#[test]
fn snapshots_are_written_only_with_the_flag_and_changes_show_a_diff() {
    let dir = TestDir::new("flow");
    let server = Server::start();
    let base = &server.base;
    dir.write(
        "api.http",
        &format!("# @name get-user\n# @snapshot ignore $.at\nGET {base}/user\n"),
    );
    server.set("/user", 200, r#"{"name":"Ada","role":"admin","at":1}"#);
    let path = "api.http.snapshots/get-user.json";

    let missing = dir.run(&["run", "api.http"], 1);
    assert!(
        missing.contains(path) && missing.contains("--update-snapshots"),
        "{missing}"
    );
    assert!(!dir.0.join("api.http.snapshots").exists());

    let created = dir.json(&["run", "api.http", "--json", "--update-snapshots"], 0);
    assert_eq!(created["results"][0]["assertions"][0]["actual"], "created");
    assert_eq!(
        created["warnings"],
        json!([format!("snapshot created: `{path}`")])
    );
    let saved = dir.read(path);
    let again = dir.json(&["run", "api.http", "--json", "--update-snapshots"], 0);
    assert_eq!(again["results"][0]["assertions"][0]["actual"], "unchanged");
    assert!(again.get("warnings").is_none());

    server.set("/user", 200, r#"{"at":2,"role":"admin","name":"Ada"}"#);
    let same = dir.json(&["run", "api.http", "--json"], 0);
    assert_eq!(
        same["results"][0]["assertions"],
        json!([{"expr": "snapshot", "passed": true, "actual": "match"}])
    );
    assert!(same["results"][0].get("unasserted").is_none());

    server.set("/user", 500, r#"{"at":2,"name":"Bob","extra":[1]}"#);
    let expected = format!(
        "4 differences from `{path}`:\n    ~ status: 200 -> 500\n    ~ $.name: \"Ada\" -> \"Bob\"\n    - $.role: \"admin\"\n    + $.extra: [1]"
    );
    let human = dir.run(&["run", "api.http", "--junit", "out.xml"], 1);
    assert!(human.contains(&expected), "{human}");
    let junit = dir.read("out.xml");
    assert!(
        junit.contains("$.name: &quot;Ada&quot; -&gt; &quot;Bob&quot;"),
        "{junit}"
    );
    for args in [&["--json"][..], &["--json", "--compact"]] {
        let failed = dir.json(&[&["run", "api.http"], args].concat(), 1);
        assert_eq!(
            failed["results"][0]["assertions"][0]["actual"],
            expected.as_str()
        );
    }
    assert_eq!(dir.read(path), saved);
    assert_eq!(
        fs::read_dir(dir.0.join("api.http.snapshots"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn secrets_and_captures_stay_hidden_and_may_differ_between_runs() {
    let dir = TestDir::new("redact");
    let server = Server::start();
    let base = &server.base;
    // The first response holds values that only later requests reveal to be secret or captured.
    dir.write(
        "api.http",
        &format!(
            "# @name early\n# @snapshot\nGET {base}/early\n\n###\n# @name login\n# @capture token = jsonpath $.t\n# @capture id = jsonpath $.id\n# @snapshot\nGET {base}/login?k={{{{secret:it_snapshot}}}}\n"
        ),
    );
    let reply = |secret: &str, token: &str, id: u32, note: &str| {
        server.set(
            "/early",
            200,
            json!({"echo": format!("<{secret}>"), token: id, "note": note}),
        );
        server.set(
            "/login",
            200,
            json!({"t": token, "id": id, "list": [format!("{note} {token}")], "s": secret}),
        );
    };
    let files = ["early", "login"].map(|name| format!("api.http.snapshots/{name}.json"));

    reply(SECRET, "first-dummy-capture", 90417, "a");
    dir.run(&["run", "api.http", "--update-snapshots"], 0);
    let saved = files.clone().map(|file| dir.read(&file));
    for text in &saved {
        for value in [SECRET, "first-dummy-capture", "90417"] {
            assert!(!text.contains(value), "{text}");
        }
    }

    reply(OTHER_SECRET, "second-dummy-capture", 55123, "a");
    for args in [
        &["run", "api.http"][..],
        &["run", "api.http", "--jobs", "4"],
    ] {
        let (code, text) = dir.run_as(OTHER_SECRET, args);
        assert_eq!(code, Some(0), "{text}");
    }
    // An update with other values leaves the files as they are.
    let (code, text) = dir.run_as(OTHER_SECRET, &["run", "api.http", "--update-snapshots"]);
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(files.map(|file| dir.read(&file)), saved);

    reply(OTHER_SECRET, "second-dummy-capture", 55123, "b");
    server.set(
        "/early",
        200,
        json!({"echo": 5, "why": format!("{}{OTHER_SECRET}", "x".repeat(90)), "note": "b"}),
    );
    for args in [
        &["run", "api.http", "--junit", "out.xml"][..],
        &["run", "api.http", "--json"],
        &["run", "api.http", "--json", "--compact", "--error-json"],
    ] {
        let (code, mut text) = dir.run_as(OTHER_SECRET, args);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("$.list[0]"), "{text}");
        text.push_str(&fs::read_to_string(dir.0.join("out.xml")).unwrap());
        for value in ["snapshot-dummy", "second-dummy", "55123"] {
            assert!(!text.contains(value), "{value} in {text}");
        }
    }
}

#[test]
fn an_update_does_not_save_a_response_that_fails_another_check() {
    let dir = TestDir::new("guard");
    let server = Server::start();
    let base = &server.base;
    dir.write(
        "a.http",
        &format!("# @name a\n# @assert status == 200\n# @snapshot\nGET {base}/a\n"),
    );
    dir.write("b.http", &format!("# @name b\n# @snapshot\nGET {base}/b\n"));
    server.set("/a", 500, "oops");
    server.set("/b", 500, "oops");
    let text = dir.run(&["run", "a.http", "--update-snapshots"], 1);
    assert!(text.contains("snapshot not updated"), "{text}");
    dir.run(
        &["run", "b.http", "--update-snapshots", "--fail-on-status"],
        1,
    );
    assert!(!dir.0.join("a.http.snapshots").exists());
    assert!(!dir.0.join("b.http.snapshots").exists());
    // Without the flag the error response is accepted, and then judged only by its snapshot.
    dir.run(&["run", "b.http", "--update-snapshots"], 0);
    dir.run(&["run", "b.http", "--fail-on-status"], 0);
}

#[test]
fn works_with_fail_fast_jobs_poll_replay_and_dry_run() {
    let dir = TestDir::new("modes");
    let server = Server::start();
    let base = &server.base;
    let source: String = (0..6)
        .map(|n| format!("###\n# @name r{n}\n# @assert status == 200\n# @poll 2 interval=1ms\n# @snapshot\nGET {base}/{n}\n\n"))
        .collect();
    dir.write("api.http", &source);
    for n in 0..6 {
        server.set(&format!("/{n}"), 200, format!("line {n}\nend\n"));
    }
    dir.run(
        &[
            "run",
            "api.http",
            "--update-snapshots",
            "--jobs",
            "4",
            "--record",
            "fx",
        ],
        0,
    );
    assert_eq!(
        fs::read_dir(dir.0.join("api.http.snapshots"))
            .unwrap()
            .count(),
        6
    );
    let hits = || std::mem::take(&mut *server.hits.lock().unwrap());
    assert_eq!(hits(), 6);

    server.set("/1", 200, "line one\nend\n");
    let failed = dir.json(&["run", "api.http", "--json", "--fail-fast"], 1);
    assert_eq!(
        failed["summary"],
        json!({"total": 2, "passed": 1, "failed": 1})
    );
    // Polling waits for assertions, not for the snapshot.
    assert_eq!(hits(), 2);
    let failed = dir.json(&["run", "api.http", "--json", "--jobs", "3"], 1);
    assert_eq!(
        failed["summary"],
        json!({"total": 6, "passed": 5, "failed": 1})
    );
    assert_eq!(
        failed["results"][1]["assertions"][1]["actual"],
        "2 differences from `api.http.snapshots/r1.json`:\n    - line 1: line 1\n    + line 1: line one"
    );

    hits();
    dir.run(&["run", "api.http", "--replay", "fx"], 0);
    fs::remove_dir_all(dir.0.join("api.http.snapshots")).unwrap();
    dir.run(&["run", "api.http", "--dry-run"], 0);
    dir.run(&["run", "api.http", "--dry-run", "--update-snapshots"], 2);
    assert!(!dir.0.join("api.http.snapshots").exists());
    dir.run(
        &["run", "api.http", "--replay", "fx", "--update-snapshots"],
        0,
    );
    assert_eq!(hits(), 0);
    assert!(
        dir.read("api.http.snapshots/r1.json")
            .contains("\"line 1\"")
    );
}

#[test]
fn unusable_snapshots_fail_and_only_an_update_replaces_them() {
    let dir = TestDir::new("broken");
    let server = Server::start();
    server.set("/a", 200, "{}");
    let source = format!("# @name a\n# @snapshot\nGET {}/a\n", server.base);
    dir.write("a.http", &source);
    fs::create_dir(dir.0.join("a.http.snapshots")).unwrap();
    dir.write("a.http.snapshots/a.json", "<<<<<<< ours");
    let text = dir.run(&["run", "a.http"], 1);
    assert!(text.contains("invalid snapshot"), "{text}");
    dir.run(&["run", "a.http", "--update-snapshots"], 0);
    dir.run(&["run", "a.http"], 0);
    // Inline source has no file to keep a snapshot next to.
    let mut child = dir
        .command(SECRET, &["run", "-", "--update-snapshots"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("needs a .http file"));
    assert!(!dir.0.join("stdin.http.snapshots").exists());
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused_for_reading_and_writing() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new("links");
    let outside = TestDir::new("links-outside");
    let server = Server::start();
    server.set("/a", 200, "{}");
    dir.write(
        "a.http",
        &format!("# @name a\n# @snapshot\nGET {}/a\n", server.base),
    );
    dir.run(&["run", "a.http", "--update-snapshots"], 0);
    let snapshots = dir.0.join("a.http.snapshots");
    fs::rename(snapshots.join("a.json"), outside.0.join("a.json")).unwrap();
    let before = outside.read("a.json");
    server.set("/a", 200, "[]");

    let refused = || {
        for args in [
            &["run", "a.http"][..],
            &["run", "a.http", "--update-snapshots"],
        ] {
            let text = dir.run(args, 1);
            assert!(text.contains("symlinks are not allowed"), "{text}");
        }
        for update in [false, true] {
            let result = dir.mcp(json!({"update_snapshots": update, "allow_mutating": update}));
            assert!(
                result.to_string().contains("symlinks are not allowed"),
                "{result}"
            );
        }
        assert_eq!(outside.read("a.json"), before);
        assert_eq!(fs::read_dir(&outside.0).unwrap().count(), 1);
    };
    symlink(outside.0.join("a.json"), snapshots.join("a.json")).unwrap();
    refused();
    fs::remove_dir_all(&snapshots).unwrap();
    symlink(&outside.0, &snapshots).unwrap();
    refused();
}

#[test]
fn mcp_compares_freely_but_updates_only_with_allow_mutating() {
    let dir = TestDir::new("mcp");
    let server = Server::start();
    server.set("/a", 200, json!({"s": SECRET, "n": 1}));
    fs::create_dir(dir.0.join("sub")).unwrap();
    dir.write(
        "sub/a.http",
        &format!(
            "# @name a\n# @snapshot\nGET {}/a?k={{{{secret:it_snapshot}}}}\n",
            server.base
        ),
    );
    let blocked = dir.mcp(json!({"update_snapshots": true}));
    assert_eq!(blocked["isError"], true);
    assert!(
        blocked.to_string().contains("allow_mutating=true"),
        "{blocked}"
    );
    assert_eq!(*server.hits.lock().unwrap(), 0);
    let missing = dir.mcp(json!({}));
    assert!(
        missing
            .to_string()
            .contains("no snapshot at `sub/a.http.snapshots/a.json`")
    );
    assert!(!dir.0.join("sub/a.http.snapshots").exists());

    let created = dir.mcp(json!({"update_snapshots": true, "allow_mutating": true}));
    assert!(
        created.to_string().contains("snapshot created"),
        "{created}"
    );
    assert!(!dir.read("sub/a.http.snapshots/a.json").contains(SECRET));
    server.set("/a", 200, json!({"s": SECRET, "n": SECRET}));
    let changed = dir.mcp(json!({"compact": true})).to_string();
    assert!(changed.contains("$.n: 1 -> "), "{changed}");
    assert!(!changed.contains(SECRET), "{changed}");
}

#[test]
fn check_list_and_export_know_the_directive() {
    let dir = TestDir::new("check");
    dir.write(
        "ok.http",
        "# @name a\n# @snapshot ignore $.items[?(@.n > 3)].id $['x y']\nGET https://x.test/a\n",
    );
    let report = dir.json(&["check", "ok.http", "--json"], 0);
    assert_eq!(report["warnings"], json!([]));
    let listed = dir.json(&["list", "ok.http", "--json", "--detailed"], 0);
    assert_eq!(
        listed[0]["snapshot"],
        json!({"ignore": ["$.items[?(@.n > 3)].id", "$['x y']"]})
    );
    let exported = dir.run(&["export", "curl", "ok.http", "--request", "a"], 0);
    assert!(exported.contains("not exported: @snapshot"), "{exported}");

    dir.write(
        "bad.http",
        "# @name a\n# @snapshot ignored $.a\nGET https://x.test/a\n\n###\n# @name b\n# @snapshot ignore $.[\nGET https://x.test/a\n\n###\n# @name c\n# @snapshot\n# @snapshot\n# @download x\nGET https://x.test/a\n\n###\n# @name c\n# @snapshot\nGET https://x.test/a\n",
    );
    let report = dir.json(&["check", "bad.http", "--json"], 2);
    let errors: Vec<(u64, &str)> = report["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| {
            (
                error["line"].as_u64().unwrap(),
                error["message"].as_str().unwrap(),
            )
        })
        .collect();
    let expected = [
        (2, "malformed @snapshot"),
        (7, "invalid JSONPath"),
        (12, "cannot be combined with @download"),
        (13, "duplicate @snapshot"),
        (19, "unique request name"),
    ];
    assert_eq!(errors.len(), expected.len(), "{errors:?}");
    for ((line, message), (want_line, want)) in errors.iter().zip(expected) {
        assert!(*line == want_line && message.contains(want), "{errors:?}");
    }
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

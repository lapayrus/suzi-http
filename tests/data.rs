//! `--data`: one isolated pass per row, through the CLI and MCP.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

const SECRET: &str = "data-dummy-secret-6417";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("suzi-data-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.0.join(name), content).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = suzi_bin();
        command
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_IT_DATA", SECRET)
            .env("NO_PROXY", "127.0.0.1");
        command
    }

    /// Run and return stdout and stderr together.
    fn run(&self, args: &[&str], code: i32) -> String {
        let Output {
            status,
            stdout,
            stderr,
        } = self.command(args).output().unwrap();
        let text = String::from_utf8([stdout, stderr].concat()).unwrap();
        assert_eq!(status.code(), Some(code), "{args:?}: {text}");
        text
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        let out = self.command(args).output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn mcp(&self, tool: &str, arguments: Value) -> Value {
        let mut child = self
            .command(&["mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for message in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}),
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

#[derive(Clone)]
struct Seen {
    target: String,
    headers: BTreeMap<String, String>,
    body: String,
}

impl Seen {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }
}

struct Server {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

impl Server {
    fn targets(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter().map(|request| request.target.clone()).collect()
    }
}

/// Keep-alive server. `handler` returns the status, extra header lines, and body.
fn serve(handler: impl Fn(&Seen) -> (u16, String, String) + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server {
        base: format!("http://{}", listener.local_addr().unwrap()),
        seen: Arc::default(),
        connections: Arc::default(),
    };
    let (seen, connections) = (Arc::clone(&server.seen), Arc::clone(&server.connections));
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            connections.fetch_add(1, Ordering::SeqCst);
            let (seen, handler) = (Arc::clone(&seen), Arc::clone(&handler));
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut lines = Vec::new();
                    loop {
                        let mut line = String::new();
                        if !reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                            return;
                        }
                        if line == "\r\n" {
                            break;
                        }
                        lines.push(line);
                    }
                    let headers: BTreeMap<String, String> = lines[1..]
                        .iter()
                        .filter_map(|line| line.split_once(':'))
                        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
                        .collect();
                    let length = headers.get("content-length");
                    let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
                    reader.read_exact(&mut body).unwrap();
                    let request = Seen {
                        target: lines[0].split(' ').nth(1).unwrap().to_string(),
                        headers,
                        body: String::from_utf8(body).unwrap(),
                    };
                    let (status, headers, body) = handler(&request);
                    seen.lock().unwrap().push(request);
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                        body.len()
                    );
                    if stream.write_all(reply.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    server
}

/// Answers 404 for ids starting with `x`, else 200, and echoes the target.
fn users() -> Server {
    serve(|request| {
        let status = if request.target.contains("/x") {
            404
        } else {
            200
        };
        let body = json!({"target": request.target}).to_string();
        (status, String::new(), body)
    })
}

fn user_file(base: &str) -> String {
    format!(
        "@id = from-file\n# @name get-user\n# @assert status == 200\nGET {base}/users/{{{{id}}}}\n"
    )
}

fn rows(doc: &Value) -> Vec<(u64, &str, &str)> {
    let results = doc["results"].as_array().unwrap().iter();
    results
        .map(|result| {
            (
                result["row"].as_u64().unwrap(),
                result["name"].as_str().unwrap(),
                result["error"].as_str().unwrap_or(""),
            )
        })
        .collect()
}

#[test]
fn each_row_is_reported_in_human_json_and_junit_output() {
    let dir = TestDir::new("report");
    let server = users();
    dir.write("api.http", &user_file(&server.base));
    dir.write(
        "ids.csv",
        "\u{feff}id,note\r\n1,\"a,\nb\"\r\nx2,\r\n3,c\r\n",
    );

    let human = dir.run(
        &["run", "api.http", "--data", "ids.csv", "--junit", "r.xml"],
        1,
    );
    let lines: Vec<&str> = human.lines().collect();
    assert!(
        lines[0].starts_with("PASS  get-user [row 1]  200"),
        "{human}"
    );
    assert!(
        lines[1].starts_with("FAIL  get-user [row 2]  404"),
        "{human}"
    );
    assert!(
        lines[3].starts_with("PASS  get-user [row 3]  200"),
        "{human}"
    );
    assert!(human.contains("2 passed, 1 failed, 3 total"), "{human}");
    assert_eq!(server.targets(), ["/users/1", "/users/x2", "/users/3"]);
    // Rows share one connection.
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    let junit = dir.read("r.xml");
    assert!(junit.contains("tests=\"3\" failures=\"1\""), "{junit}");
    for row in 1..=3 {
        let name = format!("<testcase name=\"get-user [row {row}]\"");
        assert!(junit.contains(&name), "{junit}");
    }

    let doc = dir.json(&["run", "api.http", "--data", "ids.csv", "--json"], 1);
    assert_eq!(
        rows(&doc),
        [
            (1, "get-user", ""),
            (2, "get-user", ""),
            (3, "get-user", "")
        ]
    );
    let compact = &["run", "api.http", "--data=ids.csv", "--json", "--compact"];
    assert_eq!(dir.json(compact, 1)["results"][2]["row"], 3);
    let errors = dir.run(&["run", "api.http", "--data", "ids.csv", "--error-json"], 1);
    assert!(errors.contains("\"row\":2"), "{errors}");

    // Without `--data` nothing mentions rows.
    let doc = dir.json(&["run", "api.http", "--json"], 0);
    assert_eq!(doc["results"][0].get("row"), None);
    assert!(!dir.run(&["run", "api.http"], 0).contains("row"));
}

#[test]
fn precedence_missing_cells_and_literal_cells() {
    let dir = TestDir::new("precedence");
    let server = users();
    dir.write(
        "api.http",
        &format!(
            "@id = from-file\n# @name a\nPOST {}/a\n\n{{{{id}}}}|{{{{note ?? none}}}}|{{{{n ?? 0}}}}\n",
            server.base
        ),
    );
    dir.write(
        "rows.json",
        r#"[{"id": "one", "note": "{{secret:IT_DATA}}", "n": 12345678901234567890123},
            {"id": null, "n": [1, "x"]}]"#,
    );
    let sent = || -> Vec<String> {
        let mut seen = server.seen.lock().unwrap();
        seen.drain(..).map(|request| request.body).collect()
    };
    dir.run(&["run", "api.http", "--data", "rows.json"], 0);
    assert_eq!(
        sent(),
        [
            "one|{{secret:IT_DATA}}|12345678901234567890123",
            "from-file|none|[1, \"x\"]"
        ]
    );
    dir.run(
        &["run", "api.http", "--data=rows.json", "--var", "id=cli"],
        0,
    );
    assert!(sent().iter().all(|body| body.starts_with("cli|")));
}

/// `/login/<who>` sets a cookie and returns a token, both derived from `<who>`. Row `b` gets
/// neither. `/me` echoes everything it was sent, plus a token of row `c`.
fn login_server() -> Server {
    serve(|request| {
        let Some(who) = request.target.strip_prefix("/login/") else {
            let echo = json!({
                "auth": request.header("x-token"),
                "cookie": request.header("cookie"),
                "other": "tok-c-81537",
            });
            return (200, String::new(), echo.to_string());
        };
        if who == "b" {
            return (200, String::new(), "{}".to_string());
        }
        // Later rows answer first, so completion order differs from row order.
        thread::sleep(Duration::from_millis(if who == "a" { 60 } else { 0 }));
        (
            200,
            format!("Set-Cookie: sid=cookie-{who}-29471; Path=/\r\n"),
            json!({"tok": format!("tok-{who}-81537")}).to_string(),
        )
    })
}

#[test]
fn rows_never_share_captures_or_cookies_and_all_are_redacted() {
    let dir = TestDir::new("isolation");
    dir.write(
        "who.ndjson",
        "{\"who\":\"a\"}\n{\"who\":\"b\"}\n{\"who\":\"c\"}\n",
    );
    for jobs in ["1", "4"] {
        let server = login_server();
        dir.write(
            "api.http",
            &format!(
                "# @name login\n# @capture tok = jsonpath $.tok\nGET {base}/login/{{{{who}}}}\n\n\
                 ###\n# @name me\nGET {base}/me?who={{{{who}}}}\nX-Token: {{{{tok ?? none}}}}\nX-Secret: {{{{secret:IT_DATA}}}}\n",
                base = server.base
            ),
        );
        let args = [
            "run",
            "api.http",
            "--data",
            "who.ndjson",
            "--jobs",
            jobs,
            "--junit",
            "r.xml",
        ];
        let human = dir.run(&[&args[..], &["--verbose"]].concat(), 1);
        for (who, token, cookie) in [
            ("a", "tok-a-81537", "sid=cookie-a-29471"),
            ("b", "none", ""),
            ("c", "tok-c-81537", "sid=cookie-c-29471"),
        ] {
            let target = format!("/me?who={who}");
            let seen = server.seen.lock().unwrap();
            let request = seen.iter().find(|request| request.target == target);
            let request = request.unwrap();
            assert_eq!(request.header("x-token"), token, "jobs {jobs}");
            assert_eq!(request.header("cookie"), cookie, "jobs {jobs}");
            assert_eq!(request.header("x-secret"), SECRET);
        }
        let doc = dir.json(&[&args[..], &["--json"]].concat(), 1);
        let order: Vec<_> = rows(&doc).iter().map(|row| (row.0, row.1)).collect();
        assert_eq!(
            order,
            [
                (1, "login"),
                (1, "me"),
                (2, "login"),
                (2, "me"),
                (3, "login"),
                (3, "me")
            ]
        );
        // Row 1's output holds row 3's token, which was captured later.
        for output in [human, doc.to_string(), dir.read("r.xml")] {
            for hidden in ["81537", "29471", SECRET] {
                assert!(!output.contains(hidden), "jobs {jobs}: {output}");
            }
        }
    }
}

#[test]
fn streamed_lines_name_the_row_and_hide_secrets_of_later_rows() {
    let dir = TestDir::new("stream");
    let server = serve(|_| {
        // What row 2 sends: base64 of its cell and the secret.
        let encoded = "Yi1kYXRhLWR1bW15LXNlY3JldC02NDE3";
        (
            200,
            "Content-Type: text/event-stream\r\n".to_string(),
            format!("data: {SECRET} {encoded}\n\n"),
        )
    });
    dir.write("ids.csv", "id\na\nb\n");
    dir.write(
        "api.http",
        &format!(
            "# @name feed\n# @stream\nGET {}/\nX-A: {{{{base64:{{{{id}}}}-{{{{secret:IT_DATA}}}}}}}}\n",
            server.base
        ),
    );
    let out = dir.run(&["run", "api.http", "--data", "ids.csv"], 0);
    assert_eq!(
        server.seen.lock().unwrap()[1].header("x-a"),
        "Yi1kYXRhLWR1bW15LXNlY3JldC02NDE3"
    );
    for row in 1..=2 {
        let line = format!("STREAM  feed [row {row}]  event=1");
        assert!(out.contains(&line), "{out}");
    }
    assert!(!out.contains(SECRET), "{out}");
    assert!(!out.contains("Yi1kYXRh"), "{out}");
}

#[test]
fn fail_fast_stops_all_rows_and_dry_run_sends_nothing() {
    let dir = TestDir::new("fail-fast");
    let server = users();
    dir.write("api.http", &user_file(&server.base));
    dir.write("ids.csv", "id\n1\nx2\n3\n");
    let data = ["run", "api.http", "--json", "--data", "ids.csv"];
    let dry = dir.json(&[&data[..], &["--dry-run"]].concat(), 0);
    assert!(server.targets().is_empty());
    let urls = dry["results"].as_array().unwrap().iter();
    let urls: Vec<_> = urls.map(|result| result["url"].as_str().unwrap()).collect();
    assert!(urls[1].ends_with("/users/x2"), "{urls:?}");
    let human = dir.run(&["run", "api.http", "--data=ids.csv", "--dry-run"], 0);
    assert!(human.contains("DRY-RUN  get-user [row 3]"), "{human}");

    let flags: [&[&str]; 2] = [&["--fail-fast"], &["--fail-fast", "--jobs", "3"]];
    for flags in flags {
        let doc = dir.json(&[&data[..], flags].concat(), 1);
        assert_eq!(doc["summary"]["total"], 2);
    }
}

#[test]
fn with_deps_treats_columns_like_file_variables() {
    let dir = TestDir::new("deps");
    let server = users();
    dir.write(
        "api.http",
        &format!(
            "# @name login\n# @capture tok = jsonpath $.target\nGET {base}/login\n\n\
             ###\n# @name use\nGET {base}/use/{{{{tok}}}}\n",
            base = server.base
        ),
    );
    dir.write("other.csv", "id\n1\n2\n");
    dir.write("tok.csv", "tok\n1\n2\n");
    let run = |data| {
        let args = [
            "run",
            "api.http",
            "--request",
            "use",
            "--with-deps",
            "--json",
            "--data",
            data,
        ];
        dir.json(&args, 0)["results"].as_array().unwrap().len()
    };
    assert_eq!(run("other.csv"), 4);
    assert_eq!(run("tok.csv"), 2);
}

#[test]
fn snapshots_are_kept_per_row() {
    let dir = TestDir::new("snapshot");
    let server = users();
    dir.write(
        "api.http",
        &format!(
            "@id = none\n# @name get-user\n# @snapshot\nGET {}/users/{{{{id}}}}\n",
            server.base
        ),
    );
    dir.write("ids.csv", "id\n1\n2\n");
    let run = ["run", "api.http", "--data", "ids.csv"];
    dir.run(&[&run[..], &["--update-snapshots"]].concat(), 0);
    for row in 1..=2 {
        let saved = dir.read(&format!("api.http.snapshots/get-user@row-{row}.json"));
        assert!(saved.contains(&format!("/users/{row}")), "{saved}");
    }
    dir.run(&run, 0);
    dir.write("ids.csv", "id\n1\n9\n");
    let changed = dir.run(&run, 1);
    assert!(changed.contains("PASS  get-user [row 1]"), "{changed}");
    assert!(changed.contains("get-user@row-2.json"), "{changed}");
    let failed = dir.json(&[&run[..], &["--fail-fast", "--json"]].concat(), 1);
    assert_eq!(failed["summary"]["total"], 2);
    // A plain run keeps its own snapshot.
    let plain = dir.run(&["run", "api.http"], 1);
    assert!(plain.contains("no snapshot at"), "{plain}");
}

#[test]
fn unusable_data_and_combinations_are_refused_before_sending() {
    let dir = TestDir::new("refuse");
    let server = users();
    dir.write("api.http", &user_file(&server.base));
    dir.write(
        "download.http",
        &format!("# @name save\n# @download out.txt\nGET {}/\n", server.base),
    );
    dir.write("ids.csv", "id\n1\n");
    dir.write("empty.csv", "id\n");
    dir.write("bad.csv", "id,user id\nHIDDEN,HIDDEN\n");
    dir.write("ids.txt", "id\n1\n");
    dir.write("many.csv", &format!("id\n{}", "1\n".repeat(10_001)));
    fs::create_dir(dir.0.join("fx")).unwrap();
    let cases: [(&[&str], &str); 9] = [
        (
            &["api.http", "--data", "none.csv"],
            "failed to read data file",
        ),
        (&["api.http", "--data", "empty.csv"], "it has no rows"),
        (&["api.http", "--data", "bad.csv"], "column `user id`"),
        (&["api.http", "--data", "ids.txt"], "must end in .csv"),
        (&["api.http", "--data", "many.csv"], "the limit is 10000"),
        (
            &["api.http", "--data", "ids.csv", "--session", "s"],
            "--data cannot be combined with sessions",
        ),
        (
            &["api.http", "--data", "ids.csv", "--record", "fx"],
            "--data cannot be combined with --record",
        ),
        (
            &["api.http", "--data", "ids.csv", "--replay", "fx"],
            "--data cannot be combined with --replay",
        ),
        (
            &["download.http", "--data", "ids.csv"],
            "--data cannot run request `save` with @download",
        ),
    ];
    for (args, expected) in cases {
        let out = dir.run(&[&["run"], args].concat(), 2);
        assert!(out.contains(expected), "{args:?}: {out}");
        assert!(!out.contains("HIDDEN"), "{out}");
    }
    assert!(server.targets().is_empty());
}

#[test]
fn check_knows_the_columns_of_a_data_file() {
    let dir = TestDir::new("check");
    dir.write(
        "api.http",
        "# @assert status == 200\nGET http://h/{{row_id}}\n",
    );
    dir.write("ids.csv", "row_id\n1\n");
    dir.write("bad.csv", "row_id\n\"HIDDEN\n");
    let undefined = "variable `row_id` is not defined by";
    assert!(dir.run(&["check", "api.http"], 0).contains(undefined));
    let known = dir.run(&["check", "api.http", "--data", "ids.csv"], 0);
    assert!(known.contains("0 errors, 0 warnings"), "{known}");
    let bad = dir.run(&["check", "api.http", "--data", "bad.csv"], 2);
    assert!(bad.contains("quote on line 2 is never closed"), "{bad}");
    assert!(!bad.contains(undefined) && !bad.contains("HIDDEN"), "{bad}");
}

#[test]
fn mcp_runs_rows_and_confines_the_data_file() {
    let dir = TestDir::new("mcp");
    let outside = TestDir::new("mcp-outside");
    outside.write("ids.csv", "id\n1\n");
    let server = users();
    dir.write("api.http", &user_file(&server.base));
    dir.write("ids.csv", "id\n1\nx2\n");
    let reply = dir.mcp("run_requests", json!({"data": "ids.csv", "compact": true}));
    let doc = &reply["structuredContent"];
    assert_eq!(rows(doc), [(1, "get-user", ""), (2, "get-user", "")]);

    let source = format!("POST {}/{{{{id}}}}\n", server.base);
    let blocked = dir.mcp("run_requests", json!({"source": source, "data": "ids.csv"}));
    assert_eq!(blocked["isError"], true);
    assert!(blocked.to_string().contains("allow_mutating"), "{blocked}");
    let checked = dir.mcp("validate", json!({"source": source, "data": "ids.csv"}));
    assert!(
        !checked.to_string().contains("undefined_variable"),
        "{checked}"
    );

    let path = outside.0.join("ids.csv");
    let refused = dir.mcp("run_requests", json!({"data": path}));
    assert_eq!(refused["isError"], true);
    assert!(refused.to_string().contains("outside the server root"));
    let refused = dir.mcp("validate", json!({"data": path}));
    let errors = &refused["structuredContent"]["errors"];
    assert!(errors.to_string().contains("outside the server root"));
    assert_eq!(server.targets(), ["/users/1", "/users/x2"]);
}

#[test]
fn watch_reruns_when_the_data_file_changes() {
    let dir = TestDir::new("watch");
    let server = users();
    dir.write("api.http", &user_file(&server.base));
    dir.write("ids.csv", "id\n1\n");
    let args = ["run", "api.http", "--data", "ids.csv", "--watch", "--json"];
    let mut child = dir
        .command(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut total = || {
        let doc: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        doc["summary"]["total"].as_u64().unwrap()
    };
    let first = total();
    dir.write("ids.csv", "id\n1\n2\n3\n");
    let second = total();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!((first, second), (1, 3));
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

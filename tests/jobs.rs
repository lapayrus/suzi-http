//! `--jobs` with captures: ordering, cookies, and redaction under worst-case timing.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("suzi-jobs-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.0.join(name), content).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = suzi_bin();
        command
            .args(args)
            .current_dir(&self.0)
            .env("NO_PROXY", "127.0.0.1");
        command
    }

    fn suzi(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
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
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

fn reply(body: impl Into<String>) -> Reply {
    Reply {
        status: 200,
        headers: Vec::new(),
        body: body.into(),
    }
}

fn set_cookie(cookie: &str, body: &str) -> Reply {
    Reply {
        headers: vec![("Set-Cookie", cookie.to_string())],
        ..reply(body)
    }
}

/// Requests that have arrived so far, so a handler can hold one response until another arrives.
#[derive(Default)]
struct Arrivals {
    seen: Mutex<Vec<Seen>>,
    changed: Condvar,
}

impl Arrivals {
    /// Wait for `target` to arrive; `false` if it does not, so a wrong order fails instead of hanging.
    fn wait_for(&self, target: &str) -> bool {
        let missing = |seen: &mut Vec<Seen>| !seen.iter().any(|request| request.target == target);
        let limit = Duration::from_secs(10);
        let mut seen = self.seen.lock().unwrap();
        seen = self
            .changed
            .wait_timeout_while(seen, limit, missing)
            .unwrap()
            .0;
        !missing(&mut seen)
    }

    fn get(&self, target: &str) -> Vec<Seen> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|request| request.target == target)
            .cloned()
            .collect()
    }

    /// The single value of `header` sent to `target`; empty when the header was absent.
    fn header(&self, target: &str, header: &str) -> String {
        let seen = self.get(target);
        assert_eq!(seen.len(), 1, "{target}");
        seen[0].headers.get(header).cloned().unwrap_or_default()
    }

    fn position(&self, target: &str) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .position(|request| request.target == target)
            .unwrap()
    }
}

struct Server {
    base: String,
    arrivals: Arc<Arrivals>,
    connections: Arc<AtomicUsize>,
}

/// Keep-alive HTTP/1.1 server; it lives until the test process exits.
fn serve(handler: impl Fn(&Seen, &Arrivals) -> Reply + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let arrivals = Arc::new(Arrivals::default());
    let connections = Arc::new(AtomicUsize::new(0));
    let (shared, count, handler) = (
        Arc::clone(&arrivals),
        Arc::clone(&connections),
        Arc::new(handler),
    );
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            let (arrivals, handler) = (Arc::clone(&shared), Arc::clone(&handler));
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
                    let request = Seen {
                        target: lines[0].split(' ').nth(1).unwrap().to_string(),
                        headers: lines[1..]
                            .iter()
                            .filter_map(|line| line.split_once(':'))
                            .map(|(name, value)| {
                                (name.to_ascii_lowercase(), value.trim().to_string())
                            })
                            .collect(),
                    };
                    arrivals.seen.lock().unwrap().push(request.clone());
                    arrivals.changed.notify_all();
                    let reply = handler(&request, &arrivals);
                    let mut message = format!(
                        "HTTP/1.1 {} X\r\nContent-Length: {}\r\n",
                        reply.status,
                        reply.body.len()
                    );
                    for (name, value) in &reply.headers {
                        message.push_str(&format!("{name}: {value}\r\n"));
                    }
                    message.push_str("\r\n");
                    message.push_str(&reply.body);
                    if stream.write_all(message.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Server {
        base,
        arrivals,
        connections,
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn without_timings(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| !["duration_ms", "elapsed_ms", "timing"].contains(&key.as_str()));
            map.values_mut().for_each(without_timings);
        }
        Value::Array(items) => items.iter_mut().for_each(without_timings),
        _ => {}
    }
}

fn run_json(dir: &TestDir, args: &[&str], code: i32) -> Value {
    let out = dir.suzi(args);
    assert_eq!(out.status.code(), Some(code), "{}", text(&out));
    let mut doc = serde_json::from_slice(&out.stdout).unwrap();
    without_timings(&mut doc);
    doc
}

const TOKEN: &str = "dummytok-4f81c6";

/// `/login` answers only once `/unrelated` has arrived, and `/unrelated` echoes the token `/login`
/// is about to hand out. `/call/a` and `/call/b` each answer only once the other has arrived.
fn login_server(content_type: &'static str) -> Server {
    serve(move |request, arrivals| {
        let arrived = match request.target.as_str() {
            "/login" => {
                let arrived = arrivals.wait_for("/unrelated");
                thread::sleep(Duration::from_millis(30));
                arrived
            }
            "/call/a" => arrivals.wait_for("/call/b"),
            "/call/b" => arrivals.wait_for("/call/a"),
            _ => true,
        };
        Reply {
            status: if arrived { 200 } else { 504 },
            headers: vec![("Content-Type", content_type.to_string())],
            body: match request.target.as_str() {
                "/login" => format!("{{\"session\":\"{TOKEN}\"}}\n"),
                _ => format!("{{\"note\":\"saw {TOKEN}\"}}\n"),
            },
        }
    })
}

fn login_file(base: &str) -> String {
    format!(
        "\
# @name login
# @assert status == 200
# @capture tok = jsonpath $.session
GET {base}/login

### a
# @assert status == 200
GET {base}/call/a
X-Token: {{{{tok}}}}

### b
# @assert status == 200
GET {base}/call/b
X-Token: {{{{tok}}}}

### unrelated
# @assert status == 200
GET {base}/unrelated
"
    )
}

#[test]
fn a_login_is_followed_by_parallel_calls_and_its_token_is_redacted_everywhere() {
    let dir = TestDir::new("login");
    for args in [
        &["--json"][..],
        &["--verbose"],
        &["--junit", "report.xml", "--verbose"],
        &["--json", "--stream"],
        &["--verbose", "--stream"],
    ] {
        let streaming = args.contains(&"--stream");
        let server = login_server(if streaming {
            "application/x-ndjson"
        } else {
            "application/json"
        });
        dir.write("a.http", &login_file(&server.base));
        let mut all = vec!["run", "a.http", "--jobs", "2"];
        all.extend(args);
        let out = dir.suzi(&all);
        let mut shown = text(&out);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {shown}");
        if args.contains(&"--junit") {
            shown.push_str(&fs::read_to_string(dir.0.join("report.xml")).unwrap());
        }
        assert!(!shown.contains(TOKEN), "{args:?}: {shown}");
        // Human output never prints events of a streamed run that has captures.
        let prints_bodies = !streaming || args.contains(&"--json");
        assert_eq!(
            shown.contains("saw ***"),
            prints_bodies,
            "{args:?}: {shown}"
        );
        if args.contains(&"--json") {
            let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
            let names: Vec<_> = doc["results"]
                .as_array()
                .unwrap()
                .iter()
                .map(|result| result["name"].as_str().unwrap())
                .collect();
            assert_eq!(names, ["login", "a", "b", "unrelated"]);
        }
        for call in ["/call/a", "/call/b"] {
            assert_eq!(server.arrivals.header(call, "x-token"), TOKEN);
        }
        // `login` is first in the file but was still running when `unrelated` finished.
        assert!(server.arrivals.position("/unrelated") < server.arrivals.position("/call/a"));
    }
}

#[test]
fn mcp_runs_captures_in_parallel_without_leaking_them() {
    let dir = TestDir::new("mcp");
    let server = login_server("application/json");
    let mut child = dir
        .command(&["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for message in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "run_requests",
            "arguments": {"source": login_file(&server.base), "jobs": 2}}}),
    ] {
        writeln!(stdin, "{message}").unwrap();
    }
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut shown = String::new();
    while !shown.contains("\"id\":2") {
        assert!(reader.read_line(&mut shown).unwrap() > 0, "{shown}");
    }
    drop(stdin);
    reader.read_to_string(&mut shown).unwrap();
    child.wait().unwrap();
    assert!(shown.contains("saw ***"), "{shown}");
    assert!(!shown.contains(TOKEN), "{shown}");
    assert_eq!(server.arrivals.header("/call/b", "x-token"), TOKEN);
}

/// Run the same files one at a time and in parallel, where the server answers earlier requests
/// later, and require the same document. Returns the parallel run's requests.
fn same_as_sequential(
    dir: &TestDir,
    files: &dyn Fn(&str) -> Vec<(&'static str, String)>,
    code: i32,
    handler: fn(&Seen) -> Reply,
) -> (Value, Arc<Arrivals>) {
    let run = |jobs: &str| {
        let server = serve(move |request, _| {
            // Targets look like /name/delay.
            let delay = request.target.rsplit('/').next().unwrap();
            thread::sleep(Duration::from_millis(delay.parse().unwrap_or(0)));
            handler(request)
        });
        for (name, content) in files(&server.base) {
            dir.write(name, &content);
        }
        let doc = run_json(dir, &["run", ".", "--jobs", jobs, "--json"], code);
        let port = server.base.rsplit(':').next().unwrap();
        let doc = doc.to_string().replace(port, "PORT");
        (
            serde_json::from_str::<Value>(&doc).unwrap(),
            server.arrivals,
        )
    };
    let (sequential, _) = run("1");
    let (parallel, arrivals) = run("8");
    assert_eq!(parallel, sequential);
    (parallel, arrivals)
}

#[test]
fn a_name_captured_twice_gives_each_consumer_the_value_from_file_order() {
    let dir = TestDir::new("recapture");
    // The first login is the slowest and the file variable has the captured name. The third login
    // fails to capture, so `after3` still uses the second value; `z.http` runs last.
    let files = |base: &str| {
        let login = |n: u8, delay: u16| {
            format!(
                "# @name login{n}\n# @capture tok = jsonpath $.t{n}\nGET {base}/login{n}/{delay}\n\n###\n"
            )
        };
        let call = |name: &str| {
            format!("# @name {name}\nGET {base}/{name}/0\nX-Token: {{{{tok}}}}\n\n###\n")
        };
        vec![
            (
                "a.http",
                [
                    "@tok = from-file\n\n".to_string(),
                    call("before"),
                    login(1, 80),
                    call("after1"),
                    login(2, 40),
                    call("after2"),
                    login(3, 0),
                    call("after3"),
                ]
                .concat(),
            ),
            ("z.http", call("other-file")),
        ]
    };
    let (_, arrivals) = same_as_sequential(&dir, &files, 1, |request| {
        reply(match request.target.as_str() {
            "/login1/80" => r#"{"t1":"dummy-first"}"#,
            "/login2/40" => r#"{"t2":"dummy-second"}"#,
            _ => "{}",
        })
    });
    let token = |target: &str| arrivals.header(target, "x-token");
    assert_eq!(token("/before/0"), "from-file");
    assert_eq!(token("/after1/0"), "dummy-first");
    assert_eq!(token("/after2/0"), "dummy-second");
    assert_eq!(token("/after3/0"), "dummy-second");
    assert_eq!(token("/other-file/0"), "dummy-second");
}

#[test]
fn a_failed_capture_is_not_replaced_by_an_out_of_date_value() {
    let dir = TestDir::new("stale");
    // `third` inherits `tok` from `first` only because it uses `id`, then fails to capture its own.
    let files = |base: &str| {
        vec![(
            "a.http",
            format!(
                "\
# @name first
# @capture tok = jsonpath $.tok
# @capture id = jsonpath $.id
GET {base}/first/0

### second
# @capture tok = jsonpath $.tok
GET {base}/second/40

### third
# @capture tok = jsonpath $.tok
GET {base}/third/0?id={{{{id}}}}

### use
GET {base}/use/0
X-Token: {{{{tok}}}}
"
            ),
        )]
    };
    let (_, arrivals) = same_as_sequential(&dir, &files, 1, |request| {
        reply(match request.target.as_str() {
            "/first/0" => r#"{"tok":"dummy-old","id":"dummy-id"}"#,
            "/second/40" => r#"{"tok":"dummy-new"}"#,
            _ => "{}",
        })
    });
    assert_eq!(arrivals.header("/use/0", "x-token"), "dummy-new");
}

#[test]
fn dependents_of_a_failed_producer_fail_as_in_a_sequential_run() {
    let dir = TestDir::new("failed");
    let file = |base: &str| {
        format!(
            "\
# @name refused
# @capture gone = status
GET http://127.0.0.1:1/

### missing
# @capture lost = jsonpath $.lost
GET {base}/missing/40

### asserted
# @assert status == 201
# @capture kept = jsonpath $.kept
GET {base}/asserted/40

### needs-gone
# @capture chained = status
GET {base}/needs-gone/0?v={{{{gone}}}}

### needs-lost
GET {base}/needs-lost/0?v={{{{lost}}}}

### needs-chained
GET {base}/needs-chained/0?v={{{{chained ?? fallback}}}}

### needs-kept
GET {base}/needs-kept/0
X-Token: {{{{kept}}}}
"
        )
    };
    let mut summaries = Vec::new();
    for jobs in ["1", "8"] {
        let server = serve(|request, _| {
            thread::sleep(Duration::from_millis(if request.target.ends_with("/40") {
                40
            } else {
                0
            }));
            reply(r#"{"kept":"dummy-kept"}"#)
        });
        dir.write("a.http", &file(&server.base));
        let doc = run_json(&dir, &["run", "a.http", "--jobs", jobs, "--json"], 1);
        for (index, name) in [(3, "gone"), (4, "lost")] {
            let error = doc["results"][index]["error"].as_str().unwrap();
            let expected = format!("missing variable `{name}`");
            assert!(error.contains(&expected), "{error}");
        }
        assert!(server.arrivals.get("/needs-gone/0").is_empty());
        assert_eq!(server.arrivals.get("/needs-chained/0?v=fallback").len(), 1);
        assert_eq!(
            server.arrivals.header("/needs-kept/0", "x-token"),
            "dummy-kept"
        );
        summaries.push(doc["summary"].clone());
    }
    assert_eq!(summaries[0], summaries[1]);
}

#[test]
fn dependents_get_the_cookies_of_the_requests_they_depend_on() {
    let dir = TestDir::new("cookies");
    // `left` replaces and deletes cookies while `right`, later in the file, still answers with the
    // old ones in its jar; `join` must see what applying them in file order gives.
    let server = serve(|request, arrivals| match request.target.as_str() {
        "/login" => Reply {
            headers: vec![
                ("Set-Cookie", "sid=dummysid-old; Path=/".to_string()),
                ("Set-Cookie", "tmp=dummytmp-1; Path=/".to_string()),
                ("Set-Cookie", "base=dummybase-1; Path=/".to_string()),
            ],
            ..reply(r#"{"csrf":"dummycsrf-1"}"#)
        },
        "/left" => {
            assert!(arrivals.wait_for("/right"));
            thread::sleep(Duration::from_millis(30));
            Reply {
                headers: vec![
                    ("Set-Cookie", "sid=dummysid-new; Path=/".to_string()),
                    ("Set-Cookie", "tmp=; Path=/; Max-Age=0".to_string()),
                ],
                ..reply(r#"{"l":"1"}"#)
            }
        }
        "/right" => set_cookie("side=dummyside-1; Path=/", r#"{"r":"2"}"#),
        "/stranger" => {
            assert!(arrivals.wait_for("/join?l=1&r=2"));
            set_cookie("stray=dummystray-1; Path=/", "{}")
        }
        _ => reply(
            request
                .headers
                .get("cookie")
                .map(|cookie| format!("saw {cookie}"))
                .unwrap_or_default(),
        ),
    });
    let base = &server.base;
    dir.write(
        "a.http",
        &format!(
            "\
# @name stranger
GET {base}/stranger

### login
# @capture csrf = jsonpath $.csrf
GET {base}/login

### left
# @capture l = jsonpath $.l
GET {base}/left
X-Csrf: {{{{csrf}}}}

### right
# @capture r = jsonpath $.r
GET {base}/right
X-Csrf: {{{{csrf}}}}

### join
GET {base}/join?l={{{{l}}}}&r={{{{r}}}}

### indirect
GET {base}/indirect?l={{{{l}}}}

### independent
GET {base}/independent
"
        ),
    );
    let out = dir.suzi(&["run", "a.http", "--jobs", "4", "--verbose"]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(0), "{shown}");
    let cookies = |target: &str| {
        let header = server.arrivals.header(target, "cookie");
        let mut cookies: Vec<String> = header
            .split("; ")
            .filter(|cookie| !cookie.is_empty())
            .map(str::to_string)
            .collect();
        cookies.sort();
        cookies
    };
    for sibling in ["/left", "/right"] {
        assert_eq!(
            cookies(sibling),
            ["base=dummybase-1", "sid=dummysid-old", "tmp=dummytmp-1"]
        );
    }
    assert_eq!(
        cookies("/join?l=1&r=2"),
        ["base=dummybase-1", "sid=dummysid-new", "side=dummyside-1"]
    );
    // `indirect` depends on `login` only through `left`.
    assert_eq!(
        cookies("/indirect?l=1"),
        ["base=dummybase-1", "sid=dummysid-new"]
    );
    for alone in ["/stranger", "/login", "/independent"] {
        assert!(cookies(alone).is_empty(), "{alone}");
    }
    assert!(shown.contains("saw "), "{shown}");
    for value in [
        "dummysid",
        "dummytmp",
        "dummybase",
        "dummyside",
        "dummystray",
        "dummycsrf",
    ] {
        assert!(!shown.contains(value), "{value}: {shown}");
    }
}

#[test]
fn chains_reuse_connections_and_never_mix_their_values() {
    let dir = TestDir::new("chains");
    let server = serve(|request, _| {
        let (kind, n) = request.target[1..].split_once('/').unwrap();
        // Reverse the finishing order of neighbouring chains.
        thread::sleep(Duration::from_millis(n.parse::<u64>().unwrap() % 3));
        match kind {
            "login" => set_cookie(
                &format!("sid=dummysid{n}; Path=/"),
                &format!(r#"{{"tok":"dummytok{n}"}}"#),
            ),
            _ => reply("{}"),
        }
    });
    let base = &server.base;
    let chains: Vec<String> = (10..30)
        .map(|n| {
            format!(
                "# @name login{n}\n# @capture tok{n} = jsonpath $.tok\nGET {base}/login/{n}\n\n\
                 ### call{n}\nGET {base}/call/{n}\nX-Token: {{{{tok{n}}}}}\n"
            )
        })
        .collect();
    dir.write("a.http", &chains.join("\n###\n"));
    let doc = run_json(&dir, &["run", "a.http", "--jobs", "4", "--json"], 0);
    assert_eq!(doc["summary"]["passed"], 40);
    for n in 10..30 {
        let call = format!("/call/{n}");
        assert_eq!(
            server.arrivals.header(&call, "x-token"),
            format!("dummytok{n}")
        );
        assert_eq!(
            server.arrivals.header(&call, "cookie"),
            format!("sid=dummysid{n}")
        );
    }
    // Ideally 4; leave room for a pool that opens a spare connection under load.
    let connections = server.connections.load(Ordering::SeqCst);
    assert!(connections <= 12, "{connections} connections");
}

#[test]
fn fail_fast_and_replay_work_with_captures_and_jobs() {
    let dir = TestDir::new("modes");
    let server = serve(|request, _| {
        reply(match request.target.as_str() {
            "/login" => format!(r#"{{"session":"{TOKEN}"}}"#),
            _ => format!("saw {TOKEN}"),
        })
    });
    let base = &server.base;
    dir.write(
        "a.http",
        &format!(
            "# @name login\n# @capture tok = jsonpath $.session\nGET {base}/login\n\n\
             ### call\n# @assert status == 500\nGET {base}/call?t={{{{tok}}}}\n\n\
             ### last\nGET {base}/last?t={{{{tok}}}}\n"
        ),
    );
    let run = |extra: &[&str]| {
        let mut args = vec!["run", "a.http", "--jobs", "4", "--json"];
        args.extend(extra);
        run_json(&dir, &args, 1)
    };
    let recorded = run(&["--record", "fixtures"]);
    assert_eq!(recorded["summary"]["total"], 3);
    let sent = server.arrivals.seen.lock().unwrap().len();
    let replayed = run(&["--replay", "fixtures"]);
    assert_eq!(server.arrivals.seen.lock().unwrap().len(), sent);
    // Fixture placeholders report the internal `fixture` rule instead of the live capture rule,
    // while the locations and counts match.
    let mut recorded_body = recorded.clone();
    let mut replayed_body = replayed.clone();
    recorded_body.as_object_mut().unwrap().remove("redactions");
    replayed_body.as_object_mut().unwrap().remove("redactions");
    assert_eq!(replayed_body, recorded_body);
    let locations = |doc: &Value| {
        doc["redactions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| (entry["where"].clone(), entry["count"].clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(locations(&replayed), locations(&recorded));
    assert!(!recorded.to_string().contains(TOKEN));

    let stopped = run(&["--fail-fast"]);
    assert_eq!(stopped["summary"]["total"], 2);
    assert_eq!(server.arrivals.get(&format!("/last?t={TOKEN}")).len(), 1);
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

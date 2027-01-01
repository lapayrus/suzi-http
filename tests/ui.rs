//! `suzi ui` run options: variables, fixtures, fail-on-status, `@poll` details, and hints.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::{Value, json};

const SECRET: &str = "ui-dummy-secret-4821";
const CAPTURED: &str = "ui-dummy-capture-7359";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("suzi-ui-it-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn files(&self, dir: &str) -> Vec<PathBuf> {
        fs::read_dir(self.0.join(dir))
            .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
            .unwrap_or_default()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Echoes the request head after a captured token; `/broken` answers 500.
fn start_server() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let mut head = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            while reader.read_line(&mut head).unwrap_or(0) > 2 {}
            let status = if head.starts_with("GET /broken") {
                "500 Broken"
            } else {
                "200 OK"
            };
            let body = json!({ "token": CAPTURED, "head": head }).to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (base, hits)
}

struct Ui {
    child: Child,
    addr: String,
    token: String,
}

impl Ui {
    fn start(dir: &Path) -> Self {
        let mut child = suzi_bin()
            .arg("ui")
            .current_dir(dir)
            .env("SUZI_SECRET_UI_OPTIONS", SECRET)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut url = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut url)
            .unwrap();
        let (addr, token) = url
            .trim()
            .strip_prefix("http://")
            .unwrap()
            .split_once("/?token=")
            .unwrap();
        Self {
            addr: addr.to_string(),
            token: token.to_string(),
            child,
        }
    }

    fn send(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.addr).unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nX-Suzi-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            self.token,
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, body.to_string())
    }

    fn run(&self, body: &Value) -> (u16, Value, String) {
        let (status, text) = self.send("POST", "/api/run", &body.to_string());
        (status, serde_json::from_str(&text).unwrap(), text)
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn variables_apply_to_the_run_and_are_validated() {
    let dir = TestDir::new("vars");
    dir.write(
        "a.http",
        "@base = https://file.invalid\n# @name one\nGET {{base}}/{{id}}\n",
    );
    let ui = Ui::start(&dir.0);

    let vars = json!({"base": "https://ui.invalid", "id": "{{secret:UI_OPTIONS}}"});
    let (status, document, text) = ui.run(&json!({"dry_run": true, "vars": vars}));
    assert_eq!(status, 200, "{text}");
    let url = document["results"][0]["url"].as_str().unwrap();
    assert!(url.starts_with("https://ui.invalid/"), "{url}");
    assert!(!text.contains(SECRET), "values are literal: {text}");

    for vars in [
        json!({"dummy-name": "dummy-value"}),
        json!({"ok": 7}),
        json!(["ok=dummy-value"]),
    ] {
        let (status, document, text) = ui.run(&json!({"dry_run": true, "vars": vars}));
        assert_eq!(status, 400, "{text}");
        assert!(document["error"].as_str().unwrap().contains("`vars`"));
        assert!(!text.contains("dummy-"), "{text}");
    }

    let huge = "x".repeat(1024 * 1024);
    let mut stream = TcpStream::connect(&ui.addr).unwrap();
    write!(
        stream,
        "POST /api/run HTTP/1.1\r\nHost: {}\r\nX-Suzi-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        ui.addr,
        ui.token,
        json!({"vars": {"id": huge}}).to_string().len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
}

#[test]
fn record_and_replay_work_and_hide_secrets() {
    let dir = TestDir::new("fixtures");
    let (base, hits) = start_server();
    dir.write(
        "a.http",
        &format!(
            "# @name login\n# @capture token = jsonpath $.token\nGET {base}/login?who={{{{who}}}}\nX-Key: {{{{secret:UI_OPTIONS}}}}\n\
             ###\n# @name me\n# @assert status == 200\nGET {base}/me?t={{{{token}}}}\n"
        ),
    );
    let ui = Ui::start(&dir.0);
    let run = |extra: Value, passed: u64| {
        let mut body = json!({"vars": {"who": "ada"}});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, document, text) = ui.run(&body);
        assert_eq!(status, 200, "{text}");
        assert_eq!(document["summary"]["passed"], passed, "{text}");
        assert!(!text.contains(SECRET) && !text.contains(CAPTURED), "{text}");
        document
    };

    let recorded = run(json!({"record": "saved/run"}), 2);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(dir.files("saved/run").len(), 2);
    assert_eq!(recorded["results"][0]["unasserted"], true);
    assert!(recorded["results"][0]["timing"]["headers_ms"].is_u64());

    let replayed = run(json!({"replay": "saved/run"}), 2);
    assert_eq!(hits.load(Ordering::SeqCst), 2, "replay must not send HTTP");
    assert_eq!(replayed["results"][1]["status"], 200);

    // `me` needs the capture that a dry run does not have.
    let dry = run(json!({"dry_run": true, "record": "unused"}), 1);
    assert_eq!(dry["results"][0]["request"]["headers"]["x-key"], "***");
    assert!(dir.files("unused").is_empty());
}

#[test]
fn fixture_folders_are_confined_to_the_project() {
    let dir = TestDir::new("confine");
    let outside = TestDir::new("confine-outside");
    let (base, hits) = start_server();
    dir.write("a.http", &format!("# @name one\nGET {base}/one\n"));
    dir.write("inside/keep.txt", "x");
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut paths = vec![
        String::new(),
        "..".to_string(),
        "inside/../../x".to_string(),
        "inside/../inside".to_string(),
        "inside/keep.txt".to_string(),
        outside.0.display().to_string(),
        dir.0.join("inside").display().to_string(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside.0, dir.0.join("out")).unwrap();
        std::os::unix::fs::symlink(dir.0.join("inside"), dir.0.join("in")).unwrap();
        std::os::unix::fs::symlink(outside.0.join("missing"), dir.0.join("dangling")).unwrap();
        paths.extend(["out", "out/new", "in", "dangling"].map(String::from));
    }
    let ui = Ui::start(&dir.0);
    for path in &paths {
        for field in ["record", "replay"] {
            let (status, document, text) = ui.run(&json!({ field: path }));
            assert_eq!(status, 400, "{field} {path:?}: {text}");
            assert!(
                document["error"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("`{field}`")),
                "{text}"
            );
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(outside.files("").is_empty());

    #[cfg(unix)]
    {
        outside.write("fixture.json", "\"dummy-outside\"");
        std::os::unix::fs::symlink(
            outside.0.join("fixture.json"),
            dir.0.join("inside/link.json"),
        )
        .unwrap();
        let (status, _, text) = ui.run(&json!({"replay": "inside"}));
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("symlinks"), "{text}");
    }

    let (status, _, text) = ui.run(&json!({"record": "inside", "replay": "inside2"}));
    assert_eq!(status, 400, "{text}");
}

#[test]
fn fail_on_status_poll_details_and_hints_reach_the_page() {
    let dir = TestDir::new("details");
    let (base, _) = start_server();
    dir.write(
        "a.http",
        &format!(
            "# @name broken\nGET {base}/broken\n###\n# @name wait\n# @poll 5 interval=2s\n# @assert status == 200\nGET {base}/wait\n"
        ),
    );
    dir.write("suzi.toml", "[environments.staging]\nx = \"1\"\n");
    let ui = Ui::start(&dir.0);

    let (_, text) = ui.send("GET", "/api/requests", "");
    let listed: Value = serde_json::from_str(&text).unwrap();
    assert!(listed[0].get("poll").is_none(), "{text}");
    assert_eq!(
        listed[1]["poll"],
        json!({"attempts": 5, "interval_ms": 2000})
    );

    for (fail_on_status, passed) in [(false, 1), (true, 0)] {
        let (_, document, text) =
            ui.run(&json!({"request": ["broken"], "fail_on_status": fail_on_status}));
        assert_eq!(document["summary"]["passed"], passed, "{text}");
    }

    let (status, document, text) = ui.run(&json!({"env": "stagin"}));
    assert_eq!(status, 400, "{text}");
    assert!(
        document["hint"].as_str().unwrap().contains("staging"),
        "{text}"
    );

    dir.write("b.http", "# @asert status == 200\nGET https://x.invalid\n");
    let (status, text) = ui.send("GET", "/api/requests", "");
    let document: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(status, 400, "{text}");
    assert!(
        document["hint"].as_str().unwrap().contains("@assert"),
        "{text}"
    );
}

#[test]
fn policy_allow_hosts_and_read_only_apply_to_ui_runs() {
    let dir = TestDir::new("policy");
    let (base, hits) = start_server();
    let local = base.replace("127.0.0.1", "localhost");
    dir.write(
        "suzi.toml",
        &format!(
            "[environments.prod]\nbase_url = \"{base}\"\n\n[policy]\nallow_hosts = [\"127.0.0.1\"]\n\n[policy.environments.prod]\nread_only = true\n"
        ),
    );
    dir.write(
        "api.http",
        &format!(
            "# @name read\n# @assert status == 200\nGET {{{{base_url}}}}/read\n\n###\n# @name write\nPOST {{{{base_url}}}}/write\n\n###\n# @name blocked\nGET {local}/blocked\n"
        ),
    );
    let ui = Ui::start(&dir.0);

    let (status, document, text) = ui.run(&json!({"env": "prod", "request": ["read"]}));
    assert_eq!(status, 200, "{text}");
    assert_eq!(document["summary"]["passed"], 1, "{text}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let (status, document, text) = ui.run(&json!({"env": "prod", "request": ["write"]}));
    assert_eq!(status, 400, "{text}");
    let error = document["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("read-only") && error.contains("prod"),
        "{text}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let (status, document, text) =
        ui.run(&json!({"env": "prod", "request": ["write"], "dry_run": true}));
    assert_eq!(status, 200, "{text}");
    assert!(document["results"][0]["error"].is_null(), "{text}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let (status, document, text) = ui.run(&json!({"env": "prod", "request": ["blocked"]}));
    assert_eq!(status, 200, "{text}");
    let error = document["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("[policy] allow_hosts"), "{text}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

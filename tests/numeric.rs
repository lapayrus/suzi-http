//! End-to-end checks for numeric, status-class, and length assertions.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;

use serde_json::Value;

const SECRET: &str = "7391526408";
const CAPTURED: &str = "8460213975";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("suzi-num-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Serve the same JSON body for every request until the test process exits.
fn serve(body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                line.clear();
            }
            let _ = write!(
                stream,
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

fn suzi(dir: &TestDir, args: &[&str]) -> Output {
    suzi_bin()
        .args(args)
        .current_dir(&dir.0)
        .env("SUZI_SECRET_IT_NUMERIC", SECRET)
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap()
}

#[test]
fn numeric_assertions_pass_and_fail() {
    let dir = TestDir::new("forms");
    let base = serve(r#"{"n":10,"s":"10","items":[{"p":5},{"p":20}]}"#.to_string());
    fs::write(
        dir.0.join("a.http"),
        format!(
            "\
# @assert status == 2xx
# @assert status < 300
# @assert jsonpath $.n > 9
# @assert jsonpath $.items length >= 2
# @assert jsonpath $.items[?(@.p > 10)].p == 20
GET {base}/ok

###
# @assert status != 2xx
# @assert jsonpath $.n < 9
# @assert jsonpath $.s > 9
# @assert jsonpath $.n length > 0
# @assert jsonpath $.nope <= 1
GET {base}/bad
"
        ),
    )
    .unwrap();
    let out = suzi(&dir, &["run", "a.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let outcomes = |index: usize| -> Vec<(bool, String)> {
        doc["results"][index]["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["passed"].as_bool().unwrap(),
                    a["actual"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    assert_eq!(
        outcomes(0),
        ["201", "201", "10", "2", "20"].map(|actual| (true, actual.to_string()))
    );
    assert_eq!(
        outcomes(1),
        [
            "201",
            "10",
            "not a number (string)",
            "no length (number)",
            "<missing>"
        ]
        .map(|actual| (false, actual.to_string()))
    );
}

#[test]
fn numeric_actuals_redact_secrets_and_captures() {
    let dir = TestDir::new("redact");
    let base = serve(format!(r#"{{"secret":{SECRET},"id":{CAPTURED}}}"#));
    fs::write(
        dir.0.join("a.http"),
        format!(
            "\
# @capture id = jsonpath $.id
GET {base}/first
X-Key: {{{{secret:it_numeric}}}}

###
# @assert jsonpath $.secret < 1
# @assert jsonpath $.id < 1
GET {base}/second
"
        ),
    )
    .unwrap();
    let json = suzi(&dir, &["run", "a.http", "--json", "--junit", "report.xml"]);
    let human = suzi(&dir, &["run", "a.http", "--verbose"]);
    let doc: Value = serde_json::from_slice(&json.stdout).unwrap();
    for index in 0..2 {
        let assertion = &doc["results"][1]["assertions"][index];
        assert_eq!(assertion["passed"], false, "{doc}");
        assert_eq!(assertion["actual"], "***", "{doc}");
    }
    let junit = fs::read(dir.0.join("report.xml")).unwrap();
    for output in [
        &json.stdout,
        &json.stderr,
        &human.stdout,
        &human.stderr,
        &junit,
    ] {
        let text = String::from_utf8_lossy(output);
        assert!(!text.contains(SECRET), "secret leaked: {text}");
        assert!(!text.contains(CAPTURED), "capture leaked: {text}");
    }
    for output in [&human.stdout, &junit] {
        assert!(
            String::from_utf8_lossy(output).contains("jsonpath $.secret"),
            "{}",
            String::from_utf8_lossy(output)
        );
    }
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

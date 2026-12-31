//! `{{...}}` templates in the values of `# @assert`.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

const SECRET: &str = "assert-dummy-secret-3904";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("suzi-assertvars-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.0.join(name), content).unwrap();
    }

    /// Run and return stdout and stderr together.
    fn run(&self, args: &[&str], code: i32) -> String {
        let out = suzi_bin()
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_IT_WORD", SECRET)
            .env("SUZI_SECRET_IT_NUMBER", "73915e2")
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .unwrap();
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {text}");
        text
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        serde_json::from_str(&self.run(args, code)).unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Server {
    base: String,
    targets: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn sent(&self) -> Vec<String> {
        std::mem::take(&mut self.targets.lock().unwrap())
    }
}

/// `reply` gets the target and how many requests came before, and returns status and body.
fn serve(reply: impl Fn(&str, usize) -> (u16, String) + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server {
        base: format!("http://{}", listener.local_addr().unwrap()),
        targets: Arc::default(),
    };
    let targets = Arc::clone(&server.targets);
    let reply = Arc::new(reply);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (targets, reply) = (Arc::clone(&targets), Arc::clone(&reply));
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    line.clear();
                }
                let target = first.split(' ').nth(1).unwrap_or("").to_string();
                let before = {
                    let mut targets = targets.lock().unwrap();
                    targets.push(target.clone());
                    targets.len() - 1
                };
                let (status, body) = reply(&target, before);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nX-Kind: user\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    server
}

const USER: &str = r#"{"name":"ann","n":7,"tags":["a","b"]}"#;

/// `/missing` is a 404; everything else is `USER`.
fn users() -> Server {
    serve(|target, _| match target {
        "/missing" => (404, "{}".to_string()),
        _ => (200, USER.to_string()),
    })
}

#[test]
fn every_value_form_takes_variables() {
    let dir = TestDir::new("forms");
    let server = users();
    for (expr, value, passed) in [
        ("status == {{v}}", "200", true),
        ("status == {{ v }}", " 404 ", false),
        ("status != {{v}}", "4xx", true),
        ("status == {{v}}xx", "2", true),
        ("status < {{v}}", "300", true),
        ("jsonpath $.name == {{v}}", "ann", true),
        ("jsonpath $.name == {{v}}", "bob", false),
        ("jsonpath $.name == \"{{v}}n\"", "an", true),
        // Quotes in a value are part of it.
        ("jsonpath $.name == {{v}}", "\"ann\"", false),
        ("jsonpath $.name != {{v}}", "bob", true),
        ("jsonpath $.name contains {{v}}", "nn", true),
        ("jsonpath $.n < {{v}}", "7.5", true),
        ("jsonpath $.n >= {{v}}", "8", false),
        ("jsonpath $.tags length == {{v}}", "2", true),
        ("jsonpath $.tags length > {{v}}", "2", false),
        ("header x-kind == {{v}}", "user", true),
        ("header x-kind contains {{v}}", "admin", false),
        ("body contains \"name\":\"{{v}}\"", "ann", true),
        ("body contains {{v}}", "bob", false),
        ("duration < {{v}}", "60000", true),
        ("jsonpath $.name == {{other ?? ann}}", "", true),
        // A path stays literal.
        ("jsonpath $['{{v}}'] exists", "name", false),
    ] {
        dir.write(
            "a.http",
            &format!("# @assert {expr}\nGET {}/\n", server.base),
        );
        let var = format!("v={value}");
        let args = ["run", "a.http", "--json", "--var", &var];
        let doc = dir.json(&args, i32::from(!passed));
        let result = &doc["results"][0];
        assert_eq!(result["error"], Value::Null, "{expr}");
        assert_eq!(result["assertions"][0]["passed"], passed, "{expr}");
        assert_eq!(result["assertions"][0]["expr"], expr);
    }
}

#[test]
fn a_file_variable_writes_literal_braces() {
    let dir = TestDir::new("literal");
    let server = serve(|_, _| (200, r#"{"t":"{{name}}","open":"{{"}"#.to_string()));
    dir.write(
        "a.http",
        &format!(
            "@raw = {{{{name}}}}\n# @assert jsonpath $.t == {{{{raw}}}}\n# @assert jsonpath $.open == {{{{\nGET {}/\n",
            server.base
        ),
    );
    dir.run(&["run", "a.http"], 0);
}

#[test]
fn data_columns_supply_expected_values() {
    let dir = TestDir::new("data");
    let server = users();
    dir.write(
        "a.http",
        &format!(
            "# @name get\n# @assert status == {{{{expected}}}}\nGET {}/{{{{path}}}}\n",
            server.base
        ),
    );
    dir.write(
        "rows.csv",
        "path,expected\nok,200\nmissing,404\nok,2xx\nok,404\n",
    );
    let doc = dir.json(&["run", "a.http", "--data", "rows.csv", "--json"], 1);
    let results = doc["results"].as_array().unwrap().iter();
    let passed: Vec<_> = results.map(|r| &r["assertions"][0]["passed"]).collect();
    assert_eq!(passed, [true, true, true, false]);
}

#[test]
fn unusable_values_fail_before_sending_without_being_shown() {
    let dir = TestDir::new("invalid");
    let server = users();
    for (expr, needs) in [
        ("status == {{v}}", "a status code or a class such as 2xx"),
        ("status < {{v}}", "a status code"),
        ("jsonpath $.n > {{v}}", "a number"),
        ("jsonpath $.n length == {{v}}", "a non-negative integer"),
        ("duration < {{v}}", "a non-negative integer"),
    ] {
        dir.write(
            "a.http",
            &format!("# @assert {expr}\nGET {}/\n", server.base),
        );
        for value in ["HIDDEN", "", "-1HIDDEN"] {
            let var = format!("v={value}");
            for dry in [&[][..], &["--dry-run"]] {
                let args = ["run", "a.http", "--error-json", "--var", &var];
                let out = dir.run(&[&args[..], dry].concat(), 1);
                let expected = format!("invalid @assert value: `{expr}` needs {needs}, but");
                assert!(out.contains(&expected), "{out}");
                assert!(out.contains("\"code\":\"assertion\""), "{out}");
                assert!(!out.contains("HIDDEN"), "{out}");
            }
        }
        let undefined = dir.run(&["run", "a.http", "--error-json"], 1);
        assert!(undefined.contains("missing variable `v`"), "{undefined}");
        assert!(undefined.contains("\"code\":\"missing_var\""));
    }
    // A class has no order.
    dir.write(
        "a.http",
        &format!("# @assert status < {{{{v}}}}\nGET {}/\n", server.base),
    );
    dir.run(&["run", "a.http", "--var", "v=2xx"], 1);
    assert!(server.sent().is_empty());
}

#[test]
fn secrets_and_captures_used_in_a_comparison_stay_hidden() {
    let dir = TestDir::new("redaction");
    let server = serve(|_, _| {
        let body = format!(r#"{{"word":"{SECRET}","id":"cap-77120","n":7391500}}"#);
        (200, body)
    });
    let base = &server.base;
    dir.write(
        "a.http",
        &format!(
            "# @name word\n# @assert jsonpath $.word == {{{{secret:IT_WORD}}}}\nGET {base}/\n\n\
             ###\n# @name miss\n# @assert jsonpath $.word == x{{{{secret:IT_WORD}}}}\nGET {base}/\n\n\
             ###\n# @name number\n# @assert jsonpath $.n >= {{{{secret:IT_NUMBER}}}}\nGET {base}/\n\n\
             ###\n# @name login\n# @capture id = jsonpath $.id\nGET {base}/\n\n\
             ###\n# @name captured\n# @assert jsonpath $.id != {{{{id}}}}\n# @assert header x-kind == {{{{id}}}}\nGET {base}/\n"
        ),
    );
    for flags in [&["--json"][..], &["--verbose"], &["--error-json"]] {
        let out = dir.run(&[&["run", "a.http", "--junit", "r.xml"], flags].concat(), 1);
        let junit = fs::read_to_string(dir.0.join("r.xml")).unwrap();
        for text in [&out, &junit] {
            // The number is spelled differently in the secret and in the response.
            for hidden in [SECRET, "cap-77120", "7391500", "73915e2"] {
                assert!(!text.contains(hidden), "{hidden}: {text}");
            }
        }
        assert!(
            out.contains("jsonpath $.word == x{{secret:IT_WORD}}"),
            "{out}"
        );
    }
}

#[test]
fn a_failure_shows_the_resolved_value() {
    let dir = TestDir::new("expected");
    let server = serve(|_, _| {
        let body = r#"{"name":"Bob","n":4,"token":"response-dummy-token"}"#;
        (200, body.to_string())
    });
    let base = &server.base;
    dir.write(
        "a.http",
        &format!(
            "# @assert jsonpath $.name == {{{{who}}}}\n# @assert jsonpath $.n > {{{{min}}}}\n\
             # @assert jsonpath $.name == Carol\n# @assert jsonpath $.name != {{{{who}}}}\n\
             # @assert jsonpath $.token == {{{{old}}}}\nGET {base}/\n"
        ),
    );
    let vars = [
        "--var",
        "who=Alice",
        "--var",
        "min= 7",
        "--var",
        "old=plain-dummy-token",
    ];
    let human = dir.run(
        &[&["run", "a.http", "--junit", "r.xml"][..], &vars].concat(),
        1,
    );
    let junit = fs::read_to_string(dir.0.join("r.xml")).unwrap();
    let error = dir.run(&[&["run", "a.http", "--error-json"][..], &vars].concat(), 1);
    for text in [&human, &junit, &error] {
        for shown in [
            "jsonpath $.name == {{who}} (actual: Bob, expected: Alice)",
            "{{min}} (actual: 4, expected:  7)",
            "jsonpath $.name == Carol (actual: Bob)",
            // Named like a credential, so the value is not shown.
            "jsonpath $.token == {{old}} (actual: ***)",
        ] {
            assert!(text.contains(shown), "{shown}: {text}");
        }
        assert!(!text.contains("dummy-token"), "{text}");
    }
    let json = dir.json(&[&["run", "a.http", "--json"][..], &vars].concat(), 1);
    let assertions = json["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(
        assertions[0],
        json!({"expr": "jsonpath $.name == {{who}}", "passed": false, "actual": "Bob", "expected": "Alice"})
    );
    assert_eq!(
        assertions[2],
        json!({"expr": "jsonpath $.name == Carol", "passed": false, "actual": "Bob"})
    );
    for without in &assertions[2..] {
        assert!(without.get("expected").is_none(), "{without}");
    }
}

#[test]
fn a_shown_expected_value_hides_secrets_and_captures() {
    let dir = TestDir::new("expected-hidden");
    let server = serve(|_, _| (200, r#"{"id":"cap-77120","n":1,"code":"88e2"}"#.to_string()));
    let base = &server.base;
    dir.write(
        "a.http",
        &format!(
            "# @name login\n# @capture id = jsonpath $.id\n# @capture code = jsonpath $.code\nGET {base}/\n\n\
             ###\n# @name use\n\
             # @assert jsonpath $.n == {{{{secret:IT_WORD}}}}\n\
             # @assert jsonpath $.n == a{{{{base64:{{{{secret:IT_WORD}}}}}}}}\n\
             # @assert jsonpath $.n > {{{{secret:IT_NUMBER}}}}\n\
             # @assert jsonpath $.n > {{{{code}}}}1\n\
             # @assert jsonpath $.n == b{{{{id}}}}\n\
             # @assert body contains {{{{who}}}}\n\
             GET {base}/\n"
        ),
    );
    // A plain variable can hold the same number in another spelling.
    let vars = ["--var", "who=7391500"];
    for flags in [&["--json"][..], &["--verbose"], &["--error-json"]] {
        let args = [&["run", "a.http", "--junit", "r.xml"], flags, &vars].concat();
        let out = dir.run(&args, 1);
        let junit = fs::read_to_string(dir.0.join("r.xml")).unwrap();
        for text in [&out, &junit] {
            assert!(text.contains("expected"), "{text}");
            for hidden in [
                SECRET,
                &STANDARD.encode(SECRET),
                "73915e2",
                "7391500",
                "88e2",
                "cap-77120",
            ] {
                assert!(!text.contains(hidden), "{hidden}: {text}");
            }
        }
    }
}

/// `/login` returns an id after a delay; `/me` returns the same id.
fn login() -> (TestDir, Server) {
    let dir = TestDir::new(&format!("login-{:?}", thread::current().id()));
    let server = serve(|target, _| {
        if target == "/login" {
            thread::sleep(Duration::from_millis(80));
        }
        (200, r#"{"id":"cap-77120"}"#.to_string())
    });
    dir.write(
        "a.http",
        &format!(
            "# @name login\n# @capture id = jsonpath $.id\nGET {base}/login\n\n\
             ###\n# @name me\n# @assert jsonpath $.id == {{{{id}}}}\nGET {base}/me\n",
            base = server.base
        ),
    );
    (dir, server)
}

#[test]
fn a_capture_used_only_in_an_assertion_is_a_dependency() {
    let (dir, server) = login();
    dir.run(&["run", "a.http", "--jobs", "4"], 0);
    assert_eq!(server.sent(), ["/login", "/me"]);
    dir.run(&["run", "a.http", "--request", "me", "--with-deps"], 0);
    assert_eq!(server.sent(), ["/login", "/me"]);
    let detail = dir.json(&["list", "a.http", "--detailed", "--json"], 0);
    assert_eq!(detail[1]["requires"], serde_json::json!(["id"]));
    assert_eq!(detail[1]["required_variables"][0]["name"], "id");
}

#[test]
fn recorded_responses_replay_against_resolved_values() {
    let (dir, server) = login();
    let recorded = dir.run(&["run", "a.http", "--record", "fx"], 0);
    assert!(!recorded.contains("WARN"), "{recorded}");
    server.sent();
    dir.run(&["run", "a.http", "--replay", "fx"], 0);
    assert!(server.sent().is_empty());
}

#[test]
fn recording_warns_when_an_assertion_needs_a_secret_the_fixture_lacks() {
    let dir = TestDir::new("record-secret");
    let server = serve(|_, _| (200, format!(r#"{{"word":"{SECRET}"}}"#)));
    let base = &server.base;
    dir.write(
        "a.http",
        &format!(
            "@want = {SECRET}\n\n# @name same\n# @assert jsonpath $.word == {{{{secret:IT_WORD}}}}\nGET {base}/\n\n\
             ###\n# @name other\n# @assert jsonpath $.word != x{{{{secret:IT_WORD}}}}\nGET {base}/\n\n\
             ###\n# @name plain\n# @capture WORD = jsonpath $.word\n\
             # @assert jsonpath $.word == {{{{want}}}}\nGET {base}/\n\n\
             ###\n# @name captured\n# @assert jsonpath $.word == {{{{WORD}}}}\nGET {base}/\n"
        ),
    );
    let out = dir.run(&["run", "a.http", "--record", "fx"], 0);
    assert!(out.contains("fixture for `plain` will replay"), "{out}");
    assert!(!out.contains("fixture for `captured`"), "{out}");
    assert!(out.contains("fixture for `same` will replay"), "{out}");
    assert!(!out.contains("fixture for `other`"), "{out}");
    assert!(!out.contains(SECRET), "{out}");
    let replayed = dir.run(&["run", "a.http", "--replay", "fx"], 1);
    assert!(replayed.contains("FAIL  same") && replayed.contains("PASS  other"));
    assert!(replayed.contains("FAIL  plain") && replayed.contains("PASS  captured"));
    // Exact fixtures replay as recorded, without a warning.
    let raw = dir.run(&["run", "a.http", "--record", "raw", "--record-raw"], 0);
    assert!(!raw.contains("WARN"), "{raw}");
    dir.run(&["run", "a.http", "--replay", "raw"], 0);
}

#[test]
fn poll_waits_for_the_resolved_value() {
    let dir = TestDir::new("poll");
    let server = serve(|_, before| {
        let state = if before < 2 { "busy" } else { "done" };
        (200, format!(r#"{{"state":"{state}"}}"#))
    });
    dir.write(
        "a.http",
        &format!(
            "# @poll 5 interval=1ms\n# @assert jsonpath $.state == {{{{want}}}}\nGET {}/\n",
            server.base
        ),
    );
    dir.run(&["run", "a.http", "--var", "want=done"], 0);
    assert_eq!(server.sent().len(), 3);
}

#[test]
fn a_built_in_has_the_same_value_as_in_the_request() {
    let dir = TestDir::new("builtin");
    let server = serve(|target, _| (200, target.to_string()));
    dir.write(
        "a.http",
        &format!(
            "# @assert body contains /{{{{$uuid}}}}\nGET {}/{{{{$uuid}}}}\n",
            server.base
        ),
    );
    dir.run(&["run", "a.http"], 0);
}

#[test]
fn check_reports_undefined_variables_on_the_assertion_line() {
    let dir = TestDir::new("check");
    dir.write(
        "a.http",
        "# @assert jsonpath $['{{want_it}}'] exists\n# @assert body contains {{want_it}}\nGET http://h/\n\
         ###\n# @assert jsonpath $['{{never_used}}'] exists\nGET http://h/\n",
    );
    let out = dir.run(&["check", "a.http"], 0);
    assert!(
        out.contains("a.http:2: warning: variable `want_it`"),
        "{out}"
    );
    assert!(!out.contains("never_used"), "{out}");
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

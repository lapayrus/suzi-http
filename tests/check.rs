//! `suzi check` and the MCP `validate` tool.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(files: &[(&str, &str)]) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir = Self(std::env::temp_dir().join(format!("suzi-check-{}-{n}", std::process::id())));
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(&dir.0).unwrap();
        for (name, content) in files {
            dir.write(name, content);
        }
        dir
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn suzi(dir: &Path, args: &[&str], envs: &[(&str, &str)], input: &str) -> Output {
    let mut child = suzi_bin()
        .current_dir(dir)
        .args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that does not read stdin may exit first.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Run `check --json` and return the exit code and document.
fn check(dir: &TestDir, args: &[&str], envs: &[(&str, &str)], input: &str) -> (i32, Value) {
    let mut full = vec!["check", "--json"];
    full.extend(args);
    let output = suzi(&dir.0, &full, envs, input);
    let document = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|err| panic!("{err}: {}", text(&output.stderr)));
    (output.status.code().unwrap(), document)
}

/// `(line, code)` of each warning.
fn warnings(document: &Value) -> Vec<(u64, &str)> {
    document["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|warning| {
            (
                warning["line"].as_u64().unwrap_or(0),
                warning["code"].as_str().unwrap(),
            )
        })
        .collect()
}

#[test]
fn reports_every_problem_in_every_file_without_sending() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let dir = TestDir::new(&[
        (
            "a.http",
            &format!(
                "# @assert status = 200\n# @bogus x\nGET {url}/\n###\n# @name one\nGET {url}/{{{{missing}}}}\n###\n# @name one\n# @assert status == 200\nGET {url}/\n"
            ),
        ),
        ("b.http", "get https://b.example/\n"),
        // Garbage here fails any command that opens the store.
        (".suzi/secrets.local.toml", "not = [toml"),
    ]);
    let (code, document) = check(&dir, &["."], &[], "");
    assert_eq!(code, 2);
    assert_eq!(document["ok"], false);
    assert_eq!(document["files"], 2);
    assert_eq!(document["requests"], 4);
    let errors: Vec<_> = document["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| {
            (
                error["file"].as_str().unwrap(),
                error["line"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(errors, [("a.http", 1), ("a.http", 2), ("b.http", 1)]);
    let first = &document["errors"][0];
    assert_eq!(first["code"], "parse");
    assert!(
        first["expected"]
            .as_str()
            .unwrap()
            .starts_with("# @assert status")
    );
    assert_eq!(document["errors"][1]["expected"], Value::Null);
    assert_eq!(document["errors"][2]["expected"], "METHOD URL");
    assert_eq!(
        warnings(&document),
        [
            (6, "unasserted_request"),
            (6, "undefined_variable"),
            (10, "duplicate_name"),
            (1, "unasserted_request"),
        ]
    );
    assert!(server.accept().is_err(), "check must not connect");

    // `run` and `list` still stop at the first error.
    for command in ["run", "list"] {
        let output = suzi(&dir.0, &[command, "a.http"], &[], "");
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(
            text(&output.stderr),
            format!(
                "error: a.http:1: malformed @assert directive: `status = 200`\n  hint: expected syntax: {}\n",
                first["expected"].as_str().unwrap()
            )
        );
    }
}

#[test]
fn human_output_exit_codes_and_error_json() {
    let dir = TestDir::new(&[
        (
            "ok.http",
            "# @assert status == 200\nGET https://x.example/\n",
        ),
        ("warn.http", "GET https://x.example/\n"),
        (
            "bad.http",
            "# @timeout soon\n# @assert status == 200\nGET https://x.example/\n",
        ),
        (".hidden/deep.http", "GET\n"),
    ]);
    let run = |args: &[&str]| {
        let output = suzi(&dir.0, args, &[], "");
        (
            output.status.code().unwrap(),
            text(&output.stdout),
            text(&output.stderr),
        )
    };
    let (code, out, _) = run(&["check", "ok.http"]);
    assert_eq!(code, 0);
    assert_eq!(out, "checked: 1 files, 1 requests, 0 errors, 0 warnings\n");
    let (code, out, _) = run(&["check", "warn.http"]);
    assert_eq!(code, 0, "warnings alone pass");
    assert!(out.starts_with("warn.http:1: warning: "), "{out}");
    let (code, out, err) = run(&["check", "bad.http", "--error-json"]);
    assert_eq!(code, 2);
    assert!(
        out.contains("bad.http:1: error: malformed @timeout"),
        "{out}"
    );
    assert!(out.contains("  expected: # @timeout <secs>\n"), "{out}");
    let envelope: Value = serde_json::from_str(&err).unwrap();
    assert_eq!(envelope["error"]["code"], "parse");
    assert_eq!(
        envelope["error"]["context"],
        json!({"command": "check", "file": "bad.http", "line": 1})
    );

    assert!(!run(&["check"]).1.contains("deep.http"));
    assert!(
        run(&["check", "--no-ignore"])
            .1
            .contains("deep.http:1: error")
    );
    let (code, _, err) = run(&["check", "nowhere"]);
    assert_eq!(
        (code, err.as_str()),
        (2, "error: path not found: `nowhere`\n")
    );
}

#[test]
fn jetbrains_body_syntax_is_a_parse_error_with_a_hint() {
    let dir = TestDir::new(&[
        (
            "body.http",
            "POST https://x.example/\nContent-Type: application/json\n\n< ./body.json\n",
        ),
        (
            "handler.http",
            "POST https://x.example/\nContent-Type: text/plain\n\n> {% client.test(\"x\", function () {}); %}\n",
        ),
    ]);
    let (code, document) = check(&dir, &["body.http"], &[], "");
    assert_eq!(code, 2, "{document}");
    let error = &document["errors"][0];
    assert_eq!(error["code"], "parse", "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("JetBrains file body"),
        "{error}"
    );
    assert!(
        error["hint"]
            .as_str()
            .unwrap()
            .contains("# @body-file path"),
        "{error}"
    );

    let (code, document) = check(&dir, &["handler.http"], &[], "");
    assert_eq!(code, 2, "{document}");
    assert!(
        document["errors"][0]["hint"]
            .as_str()
            .unwrap()
            .contains("# @assert"),
        "{document}"
    );

    let output = suzi(&dir.0, &["run", "body.http"], &[], "");
    assert_eq!(output.status.code(), Some(2));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("JetBrains file body"), "{stderr}");
    assert!(stderr.contains("hint: use `# @body-file path`"), "{stderr}");
}

#[test]
fn slash_comments_are_accepted_by_check_and_run() {
    let dir = TestDir::new(&[(
        "comments.http",
        "// top comment\n// @name ignored\n# @name real\nGET https://x.example/\n// header comment\nX-Ok: yes\n\n// body comment stays text\n",
    )]);
    let (code, document) = check(&dir, &["comments.http"], &[], "");
    assert_eq!(code, 0, "{document}");
    assert_eq!(document["ok"], true, "{document}");
    assert_eq!(document["requests"], 1, "{document}");
    assert_eq!(
        document["errors"].as_array().unwrap().len(),
        0,
        "{document}"
    );

    let output = suzi(
        &dir.0,
        &["run", "comments.http", "--dry-run", "--json"],
        &[],
        "",
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}{}",
        text(&output.stdout),
        text(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        document["results"][0]["request"]["body"],
        "// body comment stays text"
    );
    assert_eq!(document["results"][0]["name"], "real");

    let warned = TestDir::new(&[(
        "warn.http",
        "// uses {{token}}\nGET https://x.example/?t={{token}}\n",
    )]);
    let (code, document) = check(&warned, &["warn.http"], &[], "");
    assert_eq!(code, 0, "{document}");
    let warnings = document["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| { warning["code"] == "undefined_variable" && warning["line"] == 2 }),
        "{document}"
    );
    assert!(
        warnings.iter().all(|warning| warning["line"] != 1),
        "{document}"
    );

    let body_use = TestDir::new(&[(
        "body.http",
        "GET https://x.example/send\nX-Test: yes\n\n// uses {{token}}\n",
    )]);
    let (code, document) = check(&body_use, &["body.http"], &[], "");
    assert_eq!(code, 0, "{document}");
    let warnings = document["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| { warning["code"] == "undefined_variable" && warning["line"] == 4 }),
        "{document}"
    );
    assert!(
        warnings
            .iter()
            .filter(|warning| warning["code"] == "undefined_variable")
            .all(|warning| warning["line"] == 4),
        "{document}"
    );
}

#[test]
fn undefined_variables_account_for_every_source() {
    let dir = TestDir::new(&[
        (
            "suzi.toml",
            "[defaults]\nenv_file = \"base.env\"\n[environments.dev]\nfrom_dev = \"1\"\n[environments.prod]\nenv_file = \"prod.env\"\n[secrets.hosts]\nTOKEN = [\"x\"]\n",
        ),
        ("base.env", "from_base=1\n"),
        ("prod.env", "from_prod=1\n"),
        (
            "a.http",
            "\
@from_file = 1
# @assert status == 200
# @capture from_capture = status
POST https://x/{{from_file}}/{{from_dev}}/{{from_base}}/{{from_prod}}/{{FROM_PROCESS}}

{{$uuid}} {{$randomInt 1 5}} {{maybe ?? none}} {{secret:TOKEN}} {{base64:{{from_file}}}}
###
# @assert status == 200
GET https://x/{{from_capture}}
",
        ),
        // Captures stay available to files that run later.
        (
            "b.http",
            "# @assert status == 200\nGET https://x/{{from_capture}}\n",
        ),
    ]);
    let env = [("FROM_PROCESS", "1")];
    let (code, document) = check(&dir, &["."], &env, "");
    assert_eq!(code, 0);
    assert_eq!(document["warnings"], json!([]), "{document}");

    let source = "\
# @assert status == 200
# comment about {{nope}}
GET https://x/
A: {{urlencode:{{nope}}}}

{{later}}
###
# @assert status == 200
# @capture later = status
GET https://x/{{nope}}/{{later}}
###
# @assert status == 200
GET https://x/{{later}}
";
    let (_, document) = check(&dir, &["-"], &[], source);
    assert_eq!(
        warnings(&document),
        [(4, "undefined_variable"), (6, "undefined_variable")],
        "{document}"
    );
    assert_eq!(document["warnings"][0]["file"], "stdin.http");
    assert!(
        document["warnings"][1]
            .to_string()
            .contains("before a request captures it")
    );

    // A rejected definition is one problem, not also an undefined variable.
    let (_, document) = check(
        &dir,
        &["-"],
        &[],
        "@base https://x\n# @assert status == 200\nGET {{base}}/\n",
    );
    assert_eq!(document["errors"].as_array().unwrap().len(), 1);
    assert_eq!(document["warnings"], json!([]));

    // Without every env file, "undefined" would be a guess.
    fs::remove_file(dir.0.join("prod.env")).unwrap();
    let (code, document) = check(&dir, &["-"], &[], source);
    assert_eq!(code, 0);
    assert_eq!(warnings(&document), [(0, "unreadable_env_file")]);
    assert_eq!(document["warnings"][0]["file"], "prod.env");

    dir.write("suzi.toml", "[defaults]\nnope = 1\n");
    let (code, document) = check(&dir, &["-"], &[], source);
    assert_eq!(code, 2);
    assert_eq!(document["errors"][0]["code"], "config");
    assert_eq!(document["warnings"], json!([]));

    // Every invalid value, not only the first.
    dir.write(
        "suzi.toml",
        "[defaults]\ntimeout_secs = 0\nbody_limit = -1\n",
    );
    let (code, document) = check(&dir, &["-"], &[], source);
    assert_eq!(code, 2);
    assert_eq!(document["errors"].as_array().unwrap().len(), 2);
}

#[test]
fn output_never_contains_secret_values() {
    let dir = TestDir::new(&[
        ("suzi.toml", "[defaults]\nenv_file = \".env\"\n"),
        (".env", "SUZI_SECRET_FILE=dummy-env-file-secret\n"),
        (
            "a.http",
            "\
# @auth basic user=me password=dummy-literal-1 extra
# @oauth client_credentials https://x client_secret=dummy-literal-2
# @form-field dummy-literal-3
# @assert dummy-process-secret
# @timeout dummy-env-file-secret
# @name dummy-process-secret
POST https://x/{{gone}}
",
        ),
    ]);
    let env = [("SUZI_SECRET_PROC", "dummy-process-secret")];
    for args in [
        &["check", "a.http"][..],
        &["check", "a.http", "--json", "--error-json"][..],
    ] {
        let output = suzi(&dir.0, args, &env, "");
        assert_eq!(output.status.code(), Some(2));
        let all = text(&output.stdout) + &text(&output.stderr);
        assert!(!all.contains("dummy-"), "{all}");
        assert!(all.contains("***"), "{all}");
        assert!(all.contains("malformed @auth directive"), "{all}");
    }
}

/// Call `validate` once per argument object and return the tool results.
fn validate(dir: &TestDir, calls: &[Value]) -> Vec<Value> {
    let mut messages = vec![
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ];
    for (id, arguments) in calls.iter().enumerate() {
        messages.push(json!({"jsonrpc": "2.0", "id": id + 1, "method": "tools/call", "params": {"name": "validate", "arguments": arguments}}));
    }
    let input: String = messages.iter().map(|m| format!("{m}\n")).collect();
    let env = [("SUZI_SECRET_PROC", "dummy-process-secret")];
    let output = suzi(&dir.0, &["mcp"], &env, &input);
    let mut responses: Vec<Value> = text(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    responses.sort_by_key(|response| response["id"].as_u64());
    assert_eq!(responses.len(), calls.len() + 1, "{}", text(&output.stderr));
    responses
        .drain(1..)
        .map(|mut r| r["result"].take())
        .collect()
}

#[test]
fn mcp_validate_matches_check_and_stays_in_the_root() {
    let outside = TestDir::new(&[
        ("out.http", "# @bogus\nGET https://x\n"),
        ("out.env", "broken outside-marker\n"),
    ]);
    let bad = "# @bogus\n# @timeout dummy-process-secret\nPOST https://x/{{gone}}\n";
    let dir = TestDir::new(&[
        ("a.http", bad),
        (
            "suzi.toml",
            &format!(
                "[defaults]\nenv_file = '{}'\n",
                outside.0.join("out.env").display()
            ),
        ),
    ]);
    let results = validate(
        &dir,
        &[
            json!({}),
            json!({"source": bad}),
            json!({"source": bad, "pattern": "*.http"}),
            json!({"pattern": outside.0.join("*.http").display().to_string()}),
            json!({"source": 5}),
        ],
    );
    let (_, from_cli) = check(
        &dir,
        &["a.http"],
        &[("SUZI_SECRET_PROC", "dummy-process-secret")],
        "",
    );
    assert_eq!(
        results[0]["structuredContent"]["errors"],
        from_cli["errors"]
    );
    for (result, file) in results.iter().zip(["a.http", "stdin.http"]) {
        assert_eq!(result["isError"], false, "{result}");
        let document = &result["structuredContent"];
        assert_eq!(document["errors"].as_array().unwrap().len(), 2);
        assert_eq!(document["errors"][0]["file"], file);
        // The env file outside the root is refused, not read.
        let env_warning = document["warnings"].to_string();
        assert!(env_warning.contains("outside the server root"), "{result}");
        assert!(!env_warning.contains("KEY=VALUE"), "{result}");
        assert!(!result.to_string().contains("dummy-process-secret"));
    }
    for result in &results[2..] {
        assert_eq!(result["isError"], true, "{result}");
    }
    assert!(results[3].to_string().contains("no_match"));
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

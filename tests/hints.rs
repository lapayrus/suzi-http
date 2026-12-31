//! Suggestions in CLI, `--error-json`, `check`, and MCP errors.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
const SECRET: &str = "dummy-hint-secret";

struct TestDir(PathBuf);

impl TestDir {
    fn new(files: &[(&str, &str)]) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir = Self(std::env::temp_dir().join(format!("suzi-hints-{}-{n}", std::process::id())));
        let _ = fs::remove_dir_all(&dir.0);
        for (name, content) in files {
            let path = dir.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        dir
    }

    /// Exit code, stdout, and stderr.
    fn suzi(&self, args: &[&str], envs: &[(&str, &str)], input: &str) -> (i32, String, String) {
        let mut child = suzi_bin()
            .current_dir(&self.0)
            .args(args)
            .envs(envs.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that does not read stdin may exit first.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let output = child.wait_with_output().unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// Call `run_requests` once per argument object and return each error object.
    fn mcp_errors(&self, calls: &[Value]) -> Vec<Value> {
        let mut input = format!(
            "{}\n{}\n",
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        );
        for (id, arguments) in calls.iter().enumerate() {
            let call = json!({"jsonrpc": "2.0", "id": id + 1, "method": "tools/call", "params": {"name": "run_requests", "arguments": arguments}});
            input.push_str(&format!("{call}\n"));
        }
        let (_, out, err) = self.suzi(&["mcp"], &[], &input);
        let mut responses: Vec<Value> = out
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        responses.sort_by_key(|response| response["id"].as_u64());
        assert_eq!(responses.len(), calls.len() + 1, "{err}");
        responses
            .drain(1..)
            .map(|mut response| {
                assert_eq!(response["result"]["isError"], true, "{response}");
                response["result"]["structuredContent"]["error"].take()
            })
            .collect()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const API: &str = "\
# @name a
# @tag smoke
GET https://x.invalid/
###
# @name create-user
# @tag write
GET https://x.invalid/
";
const CONFIG: &str = "[environments.dev]\nx = \"1\"\n[environments.prod]\nx = \"2\"\n";

#[test]
fn each_mistake_gets_a_hint_in_human_and_json_output() {
    let dir = TestDir::new(&[
        ("api.http", API),
        ("suzi.toml", CONFIG),
        (
            "typo.http",
            "# @asert status == 200\nGET https://x.invalid/\n",
        ),
        (
            "bad.http",
            "# @assert status = 200\nGET https://x.invalid/\n",
        ),
    ]);
    let run = ["run", "api.http", "--dry-run"];
    let cases: &[(&[&str], &[&str], &str)] = &[
        (&run, &["--request", "aa"], "did you mean request `a`?"),
        (&run, &["--tag", "smkoe"], "did you mean tag `smoke`?"),
        (
            &run,
            &["--request", "zzzzzz"],
            "available requests: `a`, `create-user`",
        ),
        (
            &run,
            &["--request", "a", "--tag", "write"],
            "each filter matches a request, but no request matches both",
        ),
        (&run, &["--env", "prdo"], "did you mean environment `prod`?"),
        (
            &["config", "show"],
            &["--env", "dve"],
            "did you mean environment `dev`?",
        ),
        (&["run", "typo.http"], &[], "did you mean `# @assert`?"),
        (&["list", "typo.http"], &[], "did you mean `# @assert`?"),
        (
            &["run", "bad.http"],
            &[],
            "expected syntax: # @assert status (==|!=|<|<=|>|>=) <int> | ",
        ),
    ];
    for (command, extra, expected) in cases {
        let args = [*command, *extra].concat();
        let (code, out, human) = dir.suzi(&args, &[], "");
        assert_eq!((code, out.as_str()), (2, ""), "{args:?}");
        let (message, hint) = human.split_once('\n').unwrap();
        assert!(hint.starts_with(&format!("  hint: {expected}")), "{human}");

        let args = [&args[..], &["--error-json"]].concat();
        let (code, _, json) = dir.suzi(&args, &[], "");
        assert_eq!(code, 2);
        let error = serde_json::from_str::<Value>(&json).unwrap()["error"].take();
        assert!(
            error["hint"].as_str().unwrap().starts_with(expected),
            "{json}"
        );
        assert_eq!(
            message,
            format!("error: {}", error["message"].as_str().unwrap())
        );
    }

    // No hint, no field and no line.
    let (_, _, json) = dir.suzi(&["run", "nowhere", "--error-json"], &[], "");
    assert!(!json.contains("hint"), "{json}");
    let (_, _, human) = dir.suzi(&["run", "nowhere"], &[], "");
    assert_eq!(human, "error: path not found: `nowhere`\n");
}

#[test]
fn check_reports_the_same_hints_for_every_line() {
    let source = "# @asert status == 200\n# @assert status = 200\nGET https://x.invalid/\n";
    let dir = TestDir::new(&[]);
    fs::create_dir_all(&dir.0).unwrap();
    let (code, out, err) = dir.suzi(&["check", "-", "--json", "--error-json"], &[], source);
    assert_eq!(code, 2);
    let errors = serde_json::from_str::<Value>(&out).unwrap()["errors"].take();
    assert_eq!(errors[0]["hint"], "did you mean `# @assert`?");
    assert_eq!(errors[0]["expected"], Value::Null);
    let expected = errors[1]["expected"].as_str().unwrap();
    assert_eq!(errors[1]["hint"], format!("expected syntax: {expected}"));
    for (line, error) in err.lines().zip(errors.as_array().unwrap()) {
        let envelope: Value = serde_json::from_str(line).unwrap();
        assert_eq!(envelope["error"]["hint"], error["hint"]);
    }
    let (_, human, _) = dir.suzi(&["check", "-"], &[], source);
    assert!(
        human.contains("  hint: did you mean `# @assert`?\n"),
        "{human}"
    );
    assert_eq!(human.matches("# @assert status (").count(), 1, "{human}");
}

#[test]
fn hints_hide_secrets_and_never_repeat_input() {
    let named = format!(
        "# @name {SECRET}\n# @tag {SECRET}\nGET https://x.invalid/\n###\n# @name ok\n# @tag ok\nGET https://x.invalid/\n"
    );
    let env_file = format!("SUZI_SECRET_T={SECRET}\n");
    let store = format!("[secrets]\nT = \"{SECRET}\"\n");
    let dir = TestDir::new(&[("a.http", &named), ("s.env", &env_file)]);
    let stored = TestDir::new(&[("a.http", &named), (".suzi/secrets.local.toml", &store)]);
    let from_process = [("SUZI_SECRET_T", SECRET)];
    // One character away, so an unfiltered hint would offer the secret.
    let typed = "dummy-hint-secre";
    for filter in ["--request", "--tag"] {
        for (dir, extra, envs) in [
            (&dir, &["--env-file", "s.env"][..], &[][..]),
            (&dir, &[], &from_process),
            (&stored, &[], &[]),
        ] {
            for format in [&[][..], &["--error-json"]] {
                let args = [&["run", "a.http", filter, typed], extra, format].concat();
                let (code, out, err) = dir.suzi(&args, envs, "");
                assert_eq!(code, 2);
                assert!(!(out + &err).contains(SECRET), "{err}");
                assert!(err.contains("`ok` and 1 more"), "{err}");
            }
        }
    }

    // Rejected text can be a credential pasted in the wrong place.
    let bad = TestDir::new(&[
        ("api.http", API),
        ("suzi.toml", CONFIG),
        ("auth.http", "# @auth basic hunter2-dummy\nGET https://x/\n"),
        ("directive.http", "# @hunter2-dummy\nGET https://x/\n"),
    ]);
    for args in [
        &["run", "auth.http"][..],
        &["run", "directive.http"],
        &["run", "api.http", "--request", "hunter2-dummy"],
        &["run", "api.http", "--env", "hunter2-dummy"],
    ] {
        let args = [args, &["--error-json"]].concat();
        let (_, _, err) = bad.suzi(&args, &[], "");
        let hint = serde_json::from_str::<Value>(&err).unwrap()["error"]["hint"].take();
        assert!(!hint.as_str().unwrap().contains("hunter2"), "{hint}");
    }
}

#[test]
fn mcp_hints_name_only_what_the_caller_can_list() {
    let dir = TestDir::new(&[
        ("api.http", API),
        ("private/other.http", "# @name ab\nGET https://x.invalid/\n"),
        ("suzi.toml", CONFIG),
        (
            "private/other.toml",
            "[environments.prod-hidden]\nx = \"1\"\n",
        ),
        (
            "private/mixed.toml",
            "[environments.prod]\nx = \"1\"\n[environments.prod2]\nx = \"1\"\n",
        ),
    ]);
    let errors = dir.mcp_errors(&[
        json!({"pattern": "*.http", "request": ["aa"]}),
        json!({"source": API, "tags": ["wrte"]}),
        json!({"pattern": "*.http", "env": "prdo"}),
        json!({"pattern": "*.http", "env": "prod-hiden", "config": "private/other.toml"}),
        json!({"pattern": "*.http", "env": "prdo", "config": "private/mixed.toml"}),
        json!({"source": "# @asert status == 200\nGET https://x.invalid/\n"}),
    ]);
    assert_eq!(errors[0]["hint"], "did you mean request `a`?");
    assert_eq!(errors[0]["message"], "no requests match selection");
    assert_eq!(errors[0]["context"]["argument"], "request");
    assert_eq!(errors[1]["hint"], "did you mean tag `write`?");
    assert_eq!(errors[2]["hint"], "did you mean environment `prod`?");
    // `list_environments` reads only the root's suzi.toml.
    assert_eq!(errors[3]["code"], "config", "{}", errors[3]);
    assert!(!errors[3].to_string().contains("hint"), "{}", errors[3]);
    assert!(!errors[3].to_string().contains("prod-hidden"));
    assert_eq!(errors[4]["hint"], "did you mean environment `prod`?");
    assert_eq!(errors[5]["hint"], "did you mean `# @assert`?");
}

#[test]
fn a_directory_without_http_files_says_how_to_start() {
    let dir = TestDir::new(&[("notes/readme.txt", "none\n")]);
    for command in ["list", "run", "check"] {
        let (code, out, err) = dir.suzi(&[command, "--json"], &[], "");
        assert_eq!((code, out.as_str()), (2, ""), "{command}");
        assert!(
            err.contains("no .http files found in directory `.`"),
            "{err}"
        );
        assert!(err.contains("hint: `suzi init`"), "{err}");
        assert!(err.contains("`suzi run -`"), "{err}");
    }
    let (_, _, err) = dir.suzi(&["list", "--error-json"], &[], "");
    let error = serde_json::from_str::<Value>(&err).unwrap()["error"].take();
    assert_eq!(error["code"], "no_match");
    assert!(error["hint"].as_str().unwrap().contains("suzi init"));
}

#[test]
fn schema_prints_only_the_named_directives() {
    let dir = TestDir::new(&[("a.http", API)]);
    let schema = |args: &[&str]| -> Value {
        let (code, out, err) = dir.suzi(&[&["schema", "--json"], args].concat(), &[], "");
        assert_eq!(code, 0, "{err}");
        serde_json::from_str(&out).unwrap()
    };
    let full = schema(&[]);
    let some = schema(&["capture", "@assert", "assert"]);
    let entry = |name: &str| {
        let directives = full["http"]["directives"].as_array().unwrap();
        directives
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap()
    };
    assert_eq!(
        some["http"]["directives"],
        json!([entry("assert"), entry("capture")])
    );
    assert_eq!(some["http"]["request_line"], full["http"]["request_line"]);
    assert!(some.get("config").is_none());

    let (code, out, _) = dir.suzi(&["schema", "poll"], &[], "");
    assert_eq!(code, 0);
    assert!(out.contains("# @poll") && !out.contains("# @assert") && !out.contains("suzi.toml"));

    let (code, out, err) = dir.suzi(&["schema", "assert", "asert"], &[], "");
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.contains("did you mean directive `assert`?"), "{err}");
    let (code, _, err) = dir.suzi(&["schema", SECRET], &[], "");
    assert_eq!(code, 2);
    assert!(!err.contains(SECRET), "{err}");
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

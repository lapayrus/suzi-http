//! The `request` object in `suzi run --dry-run --json` and MCP dry-run results.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

/// Has characters that JSON, URL encoding, and both Base64 alphabets treat differently.
const SECRET: &str = "dry-dummy \"s3cret\"/+&?>~\\5821";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("suzi-dry-run-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, source: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), source).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = suzi_bin();
        command
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_IT_DRY", SECRET);
        command
    }

    /// Stdout of a dry run of `a.http`, which must pass.
    fn dry(&self, args: &[&str]) -> String {
        let out = self
            .command(&[&["run", "a.http", "--dry-run"], args].concat())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn dry_json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.dry(&[&["--json"], args].concat())).unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn urlencode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// Every spelling of the secret that must never be printed.
fn secret_forms() -> Vec<String> {
    let escaped = json!(SECRET).to_string();
    let mut forms = vec![
        SECRET.to_string(),
        escaped[1..escaped.len() - 1].to_string(),
        urlencode(SECRET),
    ];
    forms.extend([
        STANDARD.encode(SECRET),
        STANDARD_NO_PAD.encode(SECRET),
        URL_SAFE.encode(SECRET),
        URL_SAFE_NO_PAD.encode(SECRET),
    ]);
    forms
}

/// Check the decoded strings too: JSON escaping could otherwise hide a leak from the search.
fn assert_hidden(value: &Value) {
    match value {
        Value::String(text) => {
            for form in secret_forms() {
                assert!(!text.contains(&form), "leaked {form:?} in {text}");
            }
            assert!(!text.contains("s3cret"), "leaked part of it in {text}");
        }
        Value::Array(items) => items.iter().for_each(assert_hidden),
        Value::Object(map) => {
            for (key, nested) in map {
                assert_hidden(&json!(key));
                assert_hidden(nested);
            }
        }
        _ => {}
    }
}

/// Requests carrying the secret in headers, a JSON body, form fields, a GraphQL body, and as
/// URL-encoded and Base64 text, both through transforms and written out literally.
fn secret_source() -> String {
    format!(
        "# @name json\nPOST http://127.0.0.1:9/a\nAuthorization: Bearer {{{{secret:IT_DRY}}}}\n\
         X-Basic: Basic {{{{base64:user:{{{{secret:IT_DRY}}}}}}}}\nX-Url: {{{{urlencode:{{{{secret:IT_DRY}}}}}}}}\n\
         Content-Type: application/json\n\n\
         {{\"key\":\"{{{{json:{{{{secret:IT_DRY}}}}}}}}\",\"b64\":\"{{{{base64:{{{{secret:IT_DRY}}}}}}}}\",\"plain\":\"shown\"}}\n\n\
         ###\n# @name form\n# @form-field token={{{{secret:IT_DRY}}}}\n# @form-field enc={{{{urlencode:{{{{secret:IT_DRY}}}}}}}}\n\
         # @form-field b64={{{{base64:{{{{secret:IT_DRY}}}}}}}}\n# @form-field label=shown\nPOST http://127.0.0.1:9/b\n\n\
         ###\n# @name urlencoded\nPOST http://127.0.0.1:9/c\nContent-Type: application/x-www-form-urlencoded\n\n\
         raw={{{{secret:IT_DRY}}}}&enc={}&b64={}&nopad={}&url={}&urlnopad={}&label=shown\n\n\
         ###\n# @name graphql\n# @graphql\n# @graphql-variables {{\"t\":\"{{{{json:{{{{secret:IT_DRY}}}}}}}}\",\"n\":1}}\n\
         POST http://127.0.0.1:9/d\n\nquery {{ me }}\n",
        urlencode(SECRET),
        STANDARD.encode(SECRET),
        STANDARD_NO_PAD.encode(SECRET),
        URL_SAFE.encode(SECRET),
        URL_SAFE_NO_PAD.encode(SECRET),
    )
}

fn assert_secret_requests(document: &Value) {
    assert_hidden(document);
    let request = |index: usize| &document["results"][index]["request"];
    assert_eq!(
        request(0)["headers"],
        json!({
            "authorization": "Bearer ***",
            "x-basic": "Basic ***",
            "x-url": "***",
            "content-type": "application/json",
        })
    );
    assert_eq!(
        request(0)["body"],
        r#"{"key":"***","b64":"***","plain":"shown"}"#
    );
    assert_eq!(
        request(1)["body"],
        "@form-field token=***\n@form-field enc=***\n@form-field b64=***\n@form-field label=shown"
    );
    let body = request(2)["body"].as_str().unwrap();
    assert!(body.starts_with("raw=***&enc=***&b64=***"), "{body}");
    assert!(body.ends_with("&label=shown"), "{body}");
    assert_eq!(
        request(3)["body"],
        r#"{"query":"query { me }","variables":{"n":1,"t":"***"}}"#
    );
    assert_eq!(request(3)["headers"]["content-type"], "application/json");
}

/// Rebuild the human rendering of one result from its JSON, with lowercased header names.
fn human_lines(result: &Value) -> Vec<String> {
    let mut lines: Vec<String> = result["request"]["headers"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| format!("  {name}: {}", value.as_str().unwrap()))
        .collect();
    lines.sort();
    if let Some(body) = result["request"]["body"].as_str() {
        lines.push(String::new());
        lines.extend(body.split('\n').map(|line| format!("  {line}")));
    }
    lines
}

#[test]
fn json_shows_the_headers_and_body_of_human_output() {
    let dir = TestDir::new("human");
    dir.write("blob.bin", b"blob-marker\x00\xff");
    dir.write(
        "a.http",
        "# @name json\nPOST http://127.0.0.1:9/a\nX-Mixed: One\nContent-Type: application/json\n\n{\n  \"a\": 1\n}\n\n\
         ###\n# @name file\n# @body-file blob.bin\nPUT http://127.0.0.1:9/b\n\n\
         ###\n# @name graphql\n# @graphql\nPOST http://127.0.0.1:9/c\n\nquery { me }\n\n\
         ###\n# @name bare\nGET http://127.0.0.1:9/d\n",
    );
    let document = dir.dry_json(&[]);
    let human = dir.dry(&[]);
    let blocks: Vec<&str> = human.split("DRY-RUN  ").skip(1).collect();
    assert_eq!(blocks.len(), 4);
    for (block, result) in blocks.iter().zip(document["results"].as_array().unwrap()) {
        let block = block.split("Summary: ").next().unwrap();
        // Skip the name and the request line, then lowercase and sort header names.
        let lines: Vec<&str> = block.lines().skip(2).collect();
        let split = lines.iter().position(|line| line.is_empty());
        let (headers, body) = lines.split_at(split.unwrap_or(lines.len()));
        let mut expected: Vec<String> = headers
            .iter()
            .map(|line| {
                let (name, value) = line.split_once(": ").unwrap();
                format!("{}: {value}", name.to_ascii_lowercase())
            })
            .collect();
        expected.sort();
        expected.extend(body.iter().map(ToString::to_string));
        assert_eq!(human_lines(result), expected, "{human}");
        assert_eq!(result["request"]["truncated"], false);
    }
    assert_eq!(
        document["results"][1]["request"],
        json!({
            "headers": {"content-type": "application/octet-stream"},
            "body": "@body-file blob.bin (13 bytes)",
            "truncated": false,
        })
    );
    assert_eq!(
        document["results"][3]["request"],
        json!({"headers": {}, "body": null, "truncated": false})
    );
    assert!(!document.to_string().contains("blob-marker"));
}

#[test]
fn compact_keeps_the_request_and_failures_have_none() {
    let dir = TestDir::new("compact");
    dir.write(
        "a.http",
        "# @name ok\nPOST http://127.0.0.1:9/a\nX-Key: {{secret:IT_DRY}}\nX-Key: second\n\nhello\n",
    );
    let full = dir.dry_json(&[]);
    let compact = dir.dry_json(&["--compact"]);
    assert_eq!(compact["compact"], true);
    assert_eq!(
        compact["results"][0]["request"],
        json!({"headers": {"x-key": "***, second"}, "body": "hello", "truncated": false})
    );
    assert_eq!(
        compact["results"][0]["request"],
        full["results"][0]["request"]
    );

    dir.write("bad.http", "POST http://127.0.0.1:9/a\n\n{{missing}}\n");
    let out = dir
        .command(&["run", "bad.http", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let failed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(failed["results"][0]["error"].is_string());
    assert!(failed["results"][0].get("request").is_none());
}

#[test]
fn body_limit_truncates_after_redaction_and_marks_it() {
    let dir = TestDir::new("limit");
    dir.write(
        "a.http",
        format!(
            "POST http://127.0.0.1:9/a\n\nab{{{{secret:IT_DRY}}}}é{}\n",
            "x".repeat(5000)
        ),
    );
    let request = |args: &[&str]| dir.dry_json(args)["results"][0]["request"].clone();
    let default = request(&[]);
    assert_eq!(default["body"].as_str().unwrap().len(), 4096);
    assert_eq!(default["truncated"], true);
    let full = request(&["--body-limit", "full"]);
    assert_eq!(full["body"].as_str().unwrap().len(), 5007);
    assert_eq!(full["truncated"], false);
    // No limit may expose the start of a secret or split a character.
    for (limit, body) in [
        ("0", ""),
        ("3", "ab*"),
        ("4", "ab**"),
        ("5", "ab***"),
        ("6", "ab***"),
        ("7", "ab***é"),
    ] {
        let request = request(&["--body-limit", limit]);
        assert_eq!(request["body"], body, "limit {limit}");
        assert_eq!(request["truncated"], true, "limit {limit}");
    }
}

#[test]
fn secrets_stay_hidden_in_every_encoding() {
    let dir = TestDir::new("secrets");
    dir.write("a.http", secret_source());
    assert_secret_requests(&dir.dry_json(&[]));
    assert_secret_requests(&dir.dry_json(&["--compact"]));
}

#[test]
fn mcp_dry_run_returns_the_same_redacted_request() {
    let dir = TestDir::new("mcp");
    dir.write("a.http", secret_source());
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
               "clientInfo": {"name": "dry-run-test", "version": "0"}}),
    );
    for (id, compact) in [(2, false), (3, true)] {
        let result = call(
            id,
            "tools/call",
            json!({"name": "run_requests",
                   "arguments": {"pattern": "a.http", "dry_run": true, "compact": compact}}),
        );
        assert_secret_requests(&result["structuredContent"]);
        // The text copy of the document is a separate output path.
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_secret_requests(&serde_json::from_str(text).unwrap());
    }
    drop(stdin);
    child.wait().unwrap();
}

/// `login` captures `token`; `use` needs it, the capture of `use` feeds `last`, and `typo` is nobody's.
fn chain(producer: &str) -> String {
    format!(
        "# @name {producer}\n# @capture token = jsonpath $.t\nPOST http://127.0.0.1:9/login\n\n\
         ###\n# @name use\n# @capture id = jsonpath $.id\nGET http://127.0.0.1:9/use\nX-T: {{{{token}}}}\n\n\
         ###\n# @name last\nPOST http://127.0.0.1:9/last\n\n{{{{id}}}}\n\n\
         ###\n# @name typo\nGET http://127.0.0.1:9/{{{{tokn}}}}\n"
    )
}

#[test]
fn a_variable_an_earlier_request_captures_is_explained() {
    let dir = TestDir::new("captures");
    dir.write("a.http", chain("login"));
    dir.write("rows.csv", "n\n1\n2\n");
    let expect = |error: &Value, name: &str, producer: &str| {
        let error = error.as_str().unwrap();
        assert!(
            error.starts_with(&format!(
                "missing variable `{name}` in this dry run: request `{producer}` captures it"
            )),
            "{error}"
        );
        assert!(!error.contains("environment variable"), "{error}");
    };
    let run = |args: &[&str]| {
        let out = dir
            .command(&[&["run", "a.http", "--dry-run", "--json"], args].concat())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8(out.stderr).unwrap();
        (
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            stderr,
        )
    };
    for args in [
        &["--error-json"][..],
        &["--error-json", "--jobs", "4"],
        &["--error-json", "--data", "rows.csv"],
    ] {
        let (document, stderr) = run(args);
        for row in document["results"].as_array().unwrap().chunks(4) {
            assert_eq!(row[0]["error"], Value::Null);
            expect(&row[1]["error"], "token", "login");
            expect(&row[2]["error"], "id", "use");
            let typo = row[3]["error"].as_str().unwrap();
            assert!(typo.contains("set environment variable `tokn`"), "{typo}");
        }
        let envelope: Value = serde_json::from_str(stderr.lines().next().unwrap()).unwrap();
        assert_eq!(envelope["error"]["code"], "missing_var");
        assert_eq!(envelope["error"]["context"]["variable"], "token");
    }
    // Without the producer in the run, a live run fails in the same way.
    let (document, _) = run(&["--request", "use"]);
    let error = document["results"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("set environment variable `token`"),
        "{error}"
    );
}

#[test]
fn the_named_producer_is_redacted() {
    let dir = TestDir::new("captures-secret");
    let secret = "dry-dummy-producer-7731";
    let mut source = chain(secret);
    source.push_str("\n###\nGET http://127.0.0.1:9/key\nX-Key: {{secret:IT_PRODUCER}}\n");
    dir.write("a.http", source);
    for args in [&["--json", "--error-json"][..], &["--error-json"]] {
        let out = dir
            .command(&[&["run", "a.http", "--dry-run"], args].concat())
            .env("SUZI_SECRET_IT_PRODUCER", secret)
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].map(|bytes| String::from_utf8(bytes).unwrap());
        let text = text.concat();
        assert!(text.contains("request `***` captures it"), "{text}");
        assert!(!text.contains(secret), "{text}");
    }
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

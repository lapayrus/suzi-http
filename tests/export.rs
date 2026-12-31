//! `suzi export curl`: the printed command must send what `suzi run` sends, without secret values.

use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::io::Write;
#[cfg(unix)]
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::time::Duration;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(files: &[(&str, &str)]) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir =
            Self(std::env::temp_dir().join(format!("suzi-export-{}-{n}", std::process::id())));
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(&dir.0).unwrap();
        for (name, content) in files {
            let path = dir.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        dir
    }

    fn command(&self, program: &str, args: &[&str], envs: &[(&str, &str)], input: &str) -> Output {
        let empty_home =
            std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
        let mut child = Command::new(program)
            .current_dir(&self.0)
            .args(args)
            .env("HOME", &empty_home)
            .env("XDG_CONFIG_HOME", &empty_home)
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

    fn suzi(&self, args: &[&str], envs: &[(&str, &str)], input: &str) -> (i32, String, String) {
        let output = self.command(env!("CARGO_BIN_EXE_suzi"), args, envs, input);
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// Export request `r` of `api.http`; returns the command and the warnings.
    fn export(&self, args: &[&str], envs: &[(&str, &str)]) -> (String, String) {
        let mut full = vec!["export", "curl", "api.http", "--request", "r"];
        full.extend(args);
        let (code, out, err) = self.suzi(&full, envs, "");
        assert_eq!(code, 0, "{err}");
        (out, err)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Export `source` with no surroundings; returns the command and the warnings.
fn export(source: &str, envs: &[(&str, &str)]) -> (String, String) {
    TestDir::new(&[("api.http", source)]).export(&[], envs)
}

#[test]
fn secrets_and_captures_become_variables_and_are_never_printed() {
    let source = "# @name login\n# @capture session_id = jsonpath $.id\nGET http://h.test/login\n\n###\n# @name r\nPOST http://h.test/{{session_id}}?k={{secret:api_key}}\nAuthorization: Bearer {{secret:api_key}}\nX-Env: {{SUZI_TEST_EXPORT_PLAIN}}\nContent-Type: application/json\n\n{\"a\":\"{{secret:api_key}}\"}\n";
    let dir = TestDir::new(&[
        ("api.http", source),
        (
            ".suzi/secrets.local.toml",
            "[secrets]\nstored = \"dummy-stored-value\"\n",
        ),
    ]);
    let envs = [
        ("SUZI_SECRET_API_KEY", "dummy-env-value"),
        ("SUZI_TEST_EXPORT_PLAIN", "dummy-plain-value"),
    ];
    let (out, err) = dir.export(&[], &envs);
    for value in ["dummy-stored", "dummy-env", "dummy-plain"] {
        assert!(!format!("{out}{err}").contains(value), "{out}{err}");
    }
    assert!(
        out.starts_with(
            ": \"${session_id?}\" \"${api_key:?}\" \"${SUZI_TEST_EXPORT_PLAIN?}\" &&\ncurl"
        ),
        "{out}"
    );
    assert!(out.contains("\"http://h.test/${session_id}?k=${api_key}\""));
    assert!(out.contains("--header \"Authorization: Bearer ${api_key}\""));
    assert!(
        out.contains(r#"--data-raw "{\"a\":\"${api_key}\"}""#),
        "{out}"
    );
    assert!(err.contains("`session_id` is captured from another response"));
}

#[test]
fn a_secret_value_written_in_the_file_is_masked_in_every_encoding() {
    let source = "# @name r\nPOST http://h.test/dummy-stored%2Fvalue\nX-A: dummy-stored/value\n\ndummy-stored/value\n";
    let dir = TestDir::new(&[
        ("api.http", source),
        (
            ".suzi/secrets.local.toml",
            "[secrets]\nstored = \"dummy-stored/value\"\n",
        ),
    ]);
    let (out, err) = dir.export(&[], &[]);
    assert!(!out.contains("dummy-stored"), "{out}");
    assert!(err.contains("replaced with `***`"), "{err}");
}

#[test]
fn plain_variables_follow_the_documented_rule() {
    let source = "@host = http://h.test\n# @name r\nGET {{host}}/{{from_toml}}/{{from_env_file}}/{{gone ?? spare}}/{{nowhere}}\n";
    let toml = "[defaults]\nenv_file = \"v.env\"\n[environments.dev]\nfrom_toml = \"toml-value\"\n";
    let dir = TestDir::new(&[
        ("api.http", source),
        ("suzi.toml", toml),
        ("v.env", "from_env_file=dummy-env-file\n"),
    ]);
    let (out, err) = dir.export(&["--env", "dev"], &[]);
    assert!(
        out.contains("\"http://h.test/toml-value/${from_env_file}/spare/${nowhere}\""),
        "{out}"
    );
    assert!(!out.contains("dummy-env-file"));
    assert!(err.contains("variable `nowhere` is not defined"), "{err}");
    assert!(!err.contains("`from_env_file` is not defined"), "{err}");
    // The process environment takes precedence over suzi.toml, as in `suzi run`.
    let (out, _) = dir.export(&["--env", "dev"], &[("from_toml", "dummy-process")]);
    assert!(out.contains("/${from_toml}/"), "{out}");
    assert!(!out.contains("dummy-process"));
}

#[test]
fn literal_credentials_are_replaced_as_import_does() {
    let source = "@api_token = dummy-var\n# @name r\nPOST http://me:dummy-user@h.test/?token=dummy-query&v={{api_token}}&page=2\nX-Api-Key: dummy-header\nCookie: a=dummy-cookie; b={{secret:b}}\nReferer: http://h.test/?api_key=dummy-referer\nContent-Type: application/json\n\n{ \"password\" : \"dummy-json\",\"n\":1.50, \"nested\":{\"secret\":12345, \"token\":null}}\n";
    let (out, err) = export(source, &[]);
    assert!(!format!("{out}{err}").contains("dummy"), "{out}{err}");
    for part in [
        "?token=${TOKEN}&v=${api_token}&page=2",
        "--user \"me:${BASIC_AUTH_PASSWORD}\"",
        "X-Api-Key: ${X_API_KEY}",
        "Cookie: a=${COOKIE_A}; b=${b}",
        "?api_key=${API_KEY}",
        // Only the values change; import reformats, export must not.
        r#"{ \"password\" : \"${PASSWORD}\",\"n\":1.50, \"nested\":{\"secret\":${SECRET}, \"token\":null}}"#,
    ] {
        assert!(out.contains(part), "missing {part} in {out}");
    }
    assert!(
        err.contains("JSON field `password` was not copied; set PASSWORD"),
        "{err}"
    );

    let (out, _) = export(
        "# @name r\n# @form-field password=dummy-form\n# @form-field note=hi\n# @auth basic user=me password=dummy-basic\nPOST http://h.test/\n",
        &[],
    );
    assert!(!out.contains("dummy"), "{out}");
    let (out, _) = export(
        "# @name r\nPOST http://h.test/\nAuthorization: Basic {{base64:me:dummy-basic}}\n\nuser=me&password=dummy-body\n",
        &[],
    );
    assert!(
        out.contains("Authorization: Basic ${AUTHORIZATION}"),
        "{out}"
    );
    assert!(out.contains("\"user=me&password=${PASSWORD}\""), "{out}");
}

/// Credentials are recognised by their form too, by the same rule as in a dry run.
#[test]
fn what_a_dry_run_hides_is_not_exported() {
    let bearer = "dummyBearer0123456789";
    let github = concat!(
        "ghp_FA", "KEFake", "Fake01", "234567", "89abcd", "efgh3z", "mABh"
    );
    let basic = "bWU6ZHVtbXktYmFzaWM="; // me:dummy-basic
    let key = "-----BEGIN PRIVATE KEY-----\\ndummyKeyLine0123\\n-----END PRIVATE KEY-----";
    let part = |text: &str| format!("# @name r\n{text}\n");
    let cases = [
        part(&format!("GET http://h.test/\nX-Bearer: Bearer {bearer}")),
        part(&format!("GET http://h.test/\nX-Upstream: Basic {basic}")),
        part(&format!("GET http://h.test/{github}/x?next={github}")),
        part(&format!(
            "GET http://h.test/\nX-Note: a, {github}; b={{{{secret:b}}}}"
        )),
        part(&format!("POST http://h.test/\n\nuse Bearer {bearer} here")),
        part(&format!(
            "POST http://h.test/\nContent-Type: application/json\n\n{{\"note\":\"{github}\",\"pem\":\"{key}\"}}"
        )),
        part(&format!(
            "# @form-field note=Bearer {bearer}\nPOST http://h.test/"
        )),
        // Known from one place, hidden in every other.
        part(&format!(
            "POST http://h.test/{bearer}\nX-Copy: {bearer}\nAuthorization: Bearer {bearer}\n\n{bearer}"
        )),
    ];
    for source in cases {
        let dir = TestDir::new(&[("api.http", &source)]);
        let envs = [("SUZI_SECRET_B", "unused-value")];
        let (_, dry, _) = dir.suzi(&["run", "api.http", "--dry-run"], &envs, "");
        let (out, err) = dir.export(&[], &envs);
        for text in [dry, format!("{out}{err}")] {
            for value in [bearer, github, basic, "dummyKeyLine0123"] {
                assert!(!text.contains(value), "{value} from {source} in {text}");
            }
        }
    }
    let (out, err) = export(
        &format!(
            "# @name r\nGET http://h.test/\nX-Bearer: Bearer {bearer}\nX-Trace: plain-value\n"
        ),
        &[],
    );
    assert!(out.contains("\"X-Bearer: Bearer ${X_BEARER}\""), "{out}");
    assert!(out.contains("'X-Trace: plain-value'"), "{out}");
    assert!(
        err.contains("header `X-Bearer` was not copied; set X_BEARER"),
        "{err}"
    );
}

#[test]
fn different_values_never_share_a_variable() {
    let source = "# @name r\nPOST http://h.test/?token=dummy-1&password={{password}}\nX-Path: {{secret:PATH}}\nX-Plain: {{token}}\nX-Secret: {{secret:token}}\n\n{\"token\":\"dummy-2\",\"password\":\"dummy-3\"}\n";
    let (out, _) = export(source, &[]);
    for part in [
        "?token=${TOKEN}&password=${password}",
        "X-Path: ${SUZI_SECRET_PATH}",
        "X-Plain: ${token}",
        "X-Secret: ${SUZI_SECRET_TOKEN}",
        r#"{\"token\":\"${TOKEN_2}\",\"password\":\"${PASSWORD}\"}"#,
    ] {
        assert!(out.contains(part), "missing {part} in {out}");
    }
}

#[test]
fn what_curl_cannot_do_is_reported() {
    let source = "# @name r\n# @oauth client_credentials token_url=http://h.test/t client_id=id client_secret={{secret:s}}\n# @assert status == 200\n# @capture x = status\n# @retry 3\nDELETE http://h.test/{{$randomInt 5 5}}\n";
    let (out, err) = export(source, &[]);
    assert!(out.contains("--request DELETE"), "{out}");
    assert!(
        out.contains("Authorization: Bearer ${ACCESS_TOKEN}"),
        "{out}"
    );
    for part in [
        "does not run the @oauth login",
        "not exported: @assert, @capture, @retry",
        "`{{$randomInt 5 5}}` was generated once",
        "curl repeats DELETE",
    ] {
        assert!(err.contains(part), "missing {part} in {err}");
    }
    let (_, err) = export("# @name r\nGET http://h.test/{{secret:s}}\n", &[]);
    assert!(err.contains("s goes into the URL as is"), "{err}");
    let (_, err) = export(
        "# @name r\nGET http://h.test/{{urlencode:{{secret:s}}}}\n",
        &[],
    );
    assert_eq!(err, "");
}

#[test]
fn errors_name_the_problem_and_exit_2() {
    let source = "# @name twin\nGET http://h.test/a\n\n###\n# @name twin\nGET http://h.test/b\n\n###\n# @name scheme\nGET file:///etc/hostname\n\n###\n# @name head\nHEAD http://h.test/\n\nbody\n\n###\n# @name file\n# @body-file gone.bin\nPOST http://h.test/\n";
    let dir = TestDir::new(&[("api.http", source)]);
    for (name, expected) in [
        ("twni", "did you mean request `twin`?"),
        ("twin", "2 requests are named `twin`"),
        ("scheme", "the scheme must be http or https"),
        ("head", "HEAD request with a body"),
        ("file", "failed to read body file"),
    ] {
        let (code, out, err) = dir.suzi(&["export", "curl", "--request", name], &[], "");
        assert_eq!((code, out.as_str()), (2, ""), "{name}: {err}");
        assert!(err.contains(expected), "{name}: {err}");
    }
    let (code, _, err) = dir.suzi(
        &["export", "curl", "--request", "x", "--error-json"],
        &[],
        "",
    );
    assert_eq!(code, 2);
    assert!(err.contains(r#""code":"no_match""#) && err.contains(r#""command":"export""#));
    // The command is known even when its arguments are not valid.
    let (_, _, err) = dir.suzi(&["export", "--error-json"], &[], "");
    assert!(err.contains(r#""command":"export""#), "{err}");
    let (_, script, _) = dir.suzi(&["completions", "bash"], &[], "");
    assert!(script.contains("suzi__subcmd__export"));
    let (code, out, _) = dir.suzi(
        &["export", "curl", "-", "--request", "stdin#1"],
        &[],
        "GET http://h.test/\n",
    );
    assert_eq!(code, 0);
    assert!(out.starts_with("curl http://h.test/ "), "{out}");
}

/// Run the exported command and `suzi run` against one server and compare the raw requests.
#[cfg(unix)]
mod wire {
    use super::*;

    fn curl_missing() -> bool {
        let missing = Command::new("curl").arg("--version").output().is_err();
        if missing {
            eprintln!("skipped: curl is not installed");
        }
        missing
    }

    /// Request line, sorted headers, and body.
    #[derive(Debug, PartialEq)]
    struct Sent(String, Vec<String>, String);

    fn receive(listener: &TcpListener) -> Sent {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        let (head, mut body) = loop {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "connection closed early");
            raw.extend_from_slice(&chunk[..n]);
            if let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                break (
                    String::from_utf8_lossy(&raw[..end]).into_owned(),
                    raw[end + 4..].to_vec(),
                );
            }
        };
        let length = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse().unwrap());
        while body.len() < length {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "body ended early");
            body.extend_from_slice(&chunk[..n]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();

        let mut body = String::from_utf8(body).unwrap();
        let mut lines = head.lines();
        let line = lines.next().unwrap().to_string();
        let mut boundary = None;
        let mut headers = Vec::new();
        for header in lines {
            let (name, value) = header.split_once(':').unwrap();
            let (name, mut value) = (name.to_ascii_lowercase(), value.trim().to_string());
            if let Some((_, found)) = value.split_once("boundary=") {
                boundary = Some(found.to_string());
                value = "multipart".to_string();
            }
            // Documented differences: curl names itself and lists its own encodings.
            if !["user-agent", "accept-encoding"].contains(&name.as_str()) {
                headers.push(format!("{name}: {value}"));
            }
        }
        if let Some(boundary) = boundary {
            body = body
                .replace(&boundary, "B")
                .replace("\r\nContent-Type: application/octet-stream", "");
            headers.retain(|header| !header.starts_with("content-length"));
        }
        headers.sort();
        Sent(line, headers, body)
    }

    /// Checks one request and returns what was sent. `values` are `(name, value)` secrets.
    fn check(
        files: &[(&str, &str)],
        source: &str,
        values: &[(&str, &str)],
        interpreter: &[&str],
    ) -> Sent {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let source = source.replace("BASE", &base);
        let dir = TestDir::new(files);
        fs::write(dir.0.join("api.http"), &source).unwrap();
        let names: Vec<String> = values
            .iter()
            .map(|(name, _)| format!("SUZI_SECRET_{}", name.to_ascii_uppercase()))
            .collect();
        let envs: Vec<(&str, &str)> = names
            .iter()
            .zip(values)
            .map(|(name, (_, value))| (name.as_str(), *value))
            .collect();
        // Exported without the values at hand, as they may be anything.
        let (script, _) = dir.export(&[], &[]);
        std::thread::scope(|scope| {
            let received = scope.spawn(|| (receive(&listener), receive(&listener)));
            let (code, out, err) = dir.suzi(&["run", "api.http"], &envs, "");
            assert_eq!(code, 0, "{out}{err}");
            let mut args = interpreter[1..].to_vec();
            args.extend(["-c", &script]);
            let output = dir.command(interpreter[0], &args, values, "");
            assert!(
                output.status.success(),
                "{script}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let (by_suzi, by_curl) = received.join().unwrap();
            assert_eq!(by_curl, by_suzi, "{script}");
            assert!(!dir.0.join("pwned").exists(), "{script}");
            by_curl
        })
    }

    const HOSTILE: &[&str] = &[
        "it's \"quoted\" $HOME ${HOME} `touch pwned` $(touch pwned) \\ \\n %s !! * ~ # ; & | <x>",
        "-lead",
        "@lead",
        "'",
        "\\",
        "{{", // not a template
    ];

    #[test]
    fn literal_values_survive_the_shell() {
        if curl_missing() {
            return;
        }
        for value in HOSTILE {
            let source = format!(
                "# @name r\nPOST BASE/p?q=1\nX-Value: {value}\nX-Empty:\nX-Twice: 1\nX-Twice: 2\n\n{value}\nline two\ttab \u{e9}\u{1f600}\n"
            );
            let sent = check(&[], &source, &[], &["sh"]);
            assert!(sent.2.starts_with(value), "{sent:?}");
            let source = format!(
                "# @name r\n# @form-field a={value}\n# @form-field b=x;type=y\nPOST BASE/f\n"
            );
            check(&[], &source, &[], &["sh"]);
        }
    }

    #[test]
    fn secret_values_survive_the_shell_in_every_position() {
        if curl_missing() {
            return;
        }
        for value in HOSTILE {
            let source = "# @name r\n# @auth basic user=me password={{secret:s}}\nPOST BASE/a!b/{{urlencode:{{secret:s}}}}?q={{base64:x!{{secret:s}}}}\nX-Value: !$x '{{secret:s}}' \"\\`\nX-Nested: {{base64:{{urlencode:{{secret:s}}}}}}\nContent-Type: application/json\n\n{\"a\":\"{{json:{{secret:s}}}}\", \"b\": '{{secret:s}}!'}\n";
            check(&[], source, &[("s", value)], &["sh"]);
            let source = "# @name r\n# @form-field a={{secret:s}}\nPOST BASE/f\n";
            check(&[], source, &[("s", value)], &["sh"]);
        }
        // Newlines, control characters, and values longer than one line of base64.
        let long = format!(
            "a\nb\r\n\t\u{1}\u{1f}\u{7f}\u{e9}\u{1f600}{}",
            "z".repeat(200)
        );
        let source = "# @name r\nPOST BASE/{{urlencode:{{secret:s}}}}\nX-B: {{base64:{{secret:s}}}}\n\n{\"a\":\"{{json:{{secret:s}}}}\"}{{secret:s}}\n";
        check(&[], source, &[("s", &long)], &["sh"]);
    }

    #[test]
    fn history_expansion_does_not_change_a_pasted_command() {
        if curl_missing() || Command::new("bash").arg("--version").output().is_err() {
            return;
        }
        let source =
            "# @name r\nPOST BASE/!!\nX-Value: wow!! {{secret:s}}!x\n\nhi!there {{secret:s}}\n";
        check(&[], source, &[("s", "!!")], &["bash", "-H"]);
    }

    #[test]
    fn methods_urls_files_and_graphql_match() {
        if curl_missing() {
            return;
        }
        let files = [
            ("body.bin", "@raw\r\n{{not}} a template\n"),
            ("odd dir/a;b,\"c.unknownext", "file\n"),
        ];
        for source in [
            "# @name r\nGET BASE\n",
            "# @name r\nGET BASE/a/../b^c|d[1-3]/%7E/x\"y{z}?q='a{b,c}|^`\\z\"<\u{e9}&r=[1]#frag\n",
            "# @name r\nGET BASE/search\n\nbody on get\n",
            "# @name r\nPOST BASE/no-body\n",
            "# @name r\nPUT BASE/put\nContent-Type: text/plain\n\n@literal\n",
            "# @name r\nDELETE BASE/x\n",
            "# @name r\nOPTIONS BASE/x\nUser-Agent: mine\nAccept: text/plain\n",
            "# @name r\n# @redirects 0\n# @timeout 5\nPATCH BASE/x\n\n{\"n\": 1.50}\n",
            "# @name r\n# @body-file body.bin\nPUT BASE/file\n",
            "# @name r\n# @form-field note=<x\n# @form-file up=odd dir/a;b,\"c.unknownext\nPOST BASE/form\nContent-Type: text/plain\n",
            "@v = a b\n# @name r\nPOST BASE/{{v}}\nX-T: {{base64:{{v}}}}\n\n{{v}} {{gone ?? it's}}\n",
            "# @name r\n# @graphql\n# @graphql-variables {\"id\": \"{{secret:s}}\", \"n\": {{secret:n}}, \"m\": 1.50}\n# @graphql-operation Q\nPOST BASE/graphql\n\nquery Q {\n  a(x: \"{{secret:s}}\")\n}\n",
        ] {
            check(&files, source, &[("s", "it's $x"), ("n", "42")], &["sh"]);
        }
        let sent = check(&[], "# @name r\nHEAD BASE/x\n", &[], &["sh"]);
        assert!(sent.0.starts_with("HEAD /x "));
    }

    #[test]
    fn a_base_url_from_the_environment_matches() {
        if curl_missing() {
            return;
        }
        for path in ["", "/a^b/{{secret:s}}?x=\"1\"", "?q=<b>", "/../up"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}/api", listener.local_addr().unwrap());
            let source = format!("# @name r\nGET {{{{SUZI_TEST_BASE}}}}{path}\n");
            let dir = TestDir::new(&[("api.http", &source)]);
            let envs = [
                ("SUZI_TEST_BASE", base.as_str()),
                ("SUZI_SECRET_S", "v"),
                ("s", "v"),
            ];
            let (script, _) = dir.export(&[], &envs);
            std::thread::scope(|scope| {
                let received = scope.spawn(|| (receive(&listener), receive(&listener)));
                assert_eq!(dir.suzi(&["run", "api.http"], &envs, "").0, 0);
                assert!(
                    dir.command("sh", &["-c", &script], &envs, "")
                        .status
                        .success()
                );
                let (by_suzi, by_curl) = received.join().unwrap();
                assert_eq!(by_curl, by_suzi, "{script}");
            });
        }
    }

    #[test]
    fn nothing_is_sent_when_a_variable_is_missing() {
        if curl_missing() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let source = format!(
            "# @name r\nGET http://{}/\nX-S: {{{{base64:{{{{secret:unset_dummy}}}}}}}}\n",
            listener.local_addr().unwrap()
        );
        let dir = TestDir::new(&[("api.http", &source)]);
        let (script, _) = dir.export(&[], &[]);
        let output = dir.command("sh", &["-c", &script], &[], "");
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("unset_dummy"));
        assert!(listener.accept().is_err());
    }

    #[test]
    fn built_ins_are_generated_by_the_shell() {
        if curl_missing() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let source = format!(
            "# @name r\nGET http://{}/{{{{$uuid}}}}/{{{{$uuid}}}}/{{{{$timestamp}}}}/{{{{$isoTimestamp}}}}\n",
            listener.local_addr().unwrap()
        );
        let dir = TestDir::new(&[("api.http", &source)]);
        let (script, err) = dir.export(&[], &[]);
        assert_eq!(err, "");
        let send = || {
            std::thread::scope(|scope| {
                let received = scope.spawn(|| receive(&listener));
                assert!(
                    dir.command("sh", &["-c", &script], &[], "")
                        .status
                        .success()
                );
                received.join().unwrap().0
            })
        };
        let line = send();
        let parts: Vec<&str> = line.split([' ', '/']).collect();
        let uuid =
            regex::Regex::new("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$")
                .unwrap();
        assert!(uuid.is_match(parts[2]), "{line}");
        assert_eq!(parts[2], parts[3]);
        assert!(parts[4].parse::<u64>().unwrap() > 1_700_000_000, "{line}");
        assert!(parts[5].ends_with('Z') && parts[5].len() == 20, "{line}");
        assert_ne!(send(), line);
    }
}

#[test]
fn configured_rules_and_directives_keep_values_out_of_export() {
    let source = "# @name r\n# @redact header X-Secret\n# @redact regex ticket-[0-9]{8}\nPOST http://h.test/?customer_email={{customer_email}}&vault_code=vault-123&q=ticket-12345678\nX-Secret: x-secret-value\nX-Custom-Header: custom-456\nContent-Type: application/json\n\n{\"customer_email\":\"{{customer_email}}\",\"vault_code\":\"vault-json-789\",\"other\":\"ops@example.test\",\"iban\":\"GB82 WEST 1234 5698 7654 32\",\"note\":\"acme_dummy123\"}\n";
    let toml = r#"[redact]
variables = ["customer_email"]
packs = ["pii"]
keys = ["vault_code"]
headers = ["X-Custom-*"]

[[redact.rules]]
name = "acme"
pattern = "acme_[a-z0-9]+"

[environments.dev]
customer_email = "customer-export-secret"
"#;
    let dir = TestDir::new(&[("api.http", source), ("suzi.toml", toml)]);
    let (out, err) = dir.export(&["--env", "dev"], &[]);
    let combined = format!("{out}{err}");
    for secret in [
        "customer-export-secret",
        "vault-123",
        "vault-json-789",
        "ticket-12345678",
        "x-secret-value",
        "custom-456",
        "ops@example.test",
        "GB82 WEST 1234 5698 7654 32",
        "acme_dummy123",
    ] {
        assert!(!combined.contains(secret), "export leaked configured value");
    }
}

#[test]
fn round_trips_through_import() {
    let source = "# @name r\n# @timeout 5\n# @auth basic user=me password={{secret:pw}}\nPUT http://h.test/a?b=1&c={{page}}\nX-Note: it's \"{{secret:note}}\" $5\nContent-Type: application/json\n\n{\"a\":\"{{name}} \\\"q\\\" `x`\",\"n\":[1]}\n";
    let dir = TestDir::new(&[("api.http", source)]);
    let (script, _) = dir.export(&[], &[]);
    let (code, imported, err) = dir.suzi(&["import", "curl", "-"], &[], &script);
    assert_eq!(code, 0, "{err}");
    for part in [
        "# @timeout 5\n",
        "# @auth basic user=me password={{secret:BASIC_AUTH_PASSWORD}}\n",
        "\nPUT http://h.test/a?b=1&c={{page}}\n",
        "\nX-Note: it's \"{{note}}\" $5\n",
        "\nContent-Type: application/json\n",
        r#""a": "{{name}} \"q\" `x`""#,
    ] {
        assert!(imported.contains(part), "missing {part} in {imported}");
    }
    assert!(!err.contains("ignored"), "{err}");

    let source = "# @name r\n# @form-field a=@x;y\n# @form-file f=up.txt\nPOST http://h.test/f\n";
    let dir = TestDir::new(&[("api.http", source), ("up.txt", "x")]);
    let (script, _) = dir.export(&[], &[]);
    let (_, imported, _) = dir.suzi(&["import", "curl", "-"], &[], &script);
    assert!(
        imported.contains("# @form-field a=@x;y\n# @form-file f=up.txt\nPOST http://h.test/f\n"),
        "{imported}"
    );
}

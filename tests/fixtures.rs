//! Recorded fixtures hold no known secret or captured value and still replay.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use suzi_http::redact::Redactor;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
const SECRET: &str = "dummy-api-s3cret/key+1";
const PIN: &str = "7291";
const COOKIE: &str = "dummy-cookie-value-1";
const LATE: &str = "dummy-late-token-77";
const OAUTH: &str = "dummy-oauth-access-5";
const ACCOUNT: &str = "48291736";
const USER_ID: &str = "123e4567-e89b-42d3-a456-426614174000";

/// Different on every call, like a real login.
fn token(login: usize) -> String {
    format!("dummy-login-token-{login}/x=")
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(source: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir =
            Self(std::env::temp_dir().join(format!("suzi-fixtures-{}-{n}", std::process::id())));
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(&dir.0).unwrap();
        fs::write(dir.0.join("a.http"), source).unwrap();
        dir
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = suzi_bin();
        command
            .current_dir(&self.0)
            .args(args)
            .env("SUZI_SECRET_KEY", SECRET)
            .env("SUZI_SECRET_PIN", PIN)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn suzi(&self, base: &str, args: &[&str]) -> (i32, String) {
        let base = format!("base={base}");
        let mut all = vec!["run", "a.http", "--var", &base];
        all.extend(args);
        let out = self.command(&all).output().unwrap();
        let text = [out.stdout, out.stderr].map(|bytes| String::from_utf8(bytes).unwrap());
        (out.status.code().unwrap(), text.concat())
    }

    /// Fixtures by request name.
    fn fixtures(&self) -> BTreeMap<String, Value> {
        self.files()
            .values()
            .map(|bytes| {
                let fixture: Value = serde_json::from_slice(bytes).unwrap();
                (fixture["name"].as_str().unwrap().to_string(), fixture)
            })
            .collect()
    }

    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fs::read_dir(self.0.join("fixtures"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect()
    }

    /// Search every byte of the recorded directory for `values`, in every spelling that suzi hides
    /// in its output, and also inside `body_base64`.
    fn assert_no_values(&self, values: &[&str]) {
        let redactor = Redactor::new(values.iter().map(|value| value.to_string()));
        let clean = |what: &str, bytes: &[u8]| {
            // UTF-16 text without its zero bytes is the same text.
            let narrow: Vec<u8> = bytes.iter().copied().filter(|byte| *byte != 0).collect();
            for bytes in [bytes, &narrow] {
                let text = String::from_utf8_lossy(bytes);
                assert_eq!(redactor.redact(&text), text, "{what}");
                for value in values {
                    assert!(!text.contains(value), "{what} has `{value}`: {text}");
                }
            }
        };
        let files = self.files();
        assert!(!files.is_empty());
        for (path, bytes) in files {
            clean(&path.display().to_string(), &bytes);
            let fixture: Value = serde_json::from_slice(&bytes).unwrap();
            if let Some(encoded) = fixture["body_base64"].as_str() {
                clean("body_base64", &STANDARD.decode(encoded).unwrap());
            }
        }
    }

    fn mock(&self) -> (KillOnDrop, String) {
        let mut mock = KillOnDrop(self.command(&["mock", "fixtures"]).spawn().unwrap());
        let mut line = String::new();
        BufReader::new(mock.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        (mock, line.trim().to_string())
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Response {
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn text(body: impl Into<Vec<u8>>) -> Response {
    Response {
        headers: Vec::new(),
        body: body.into(),
    }
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if !matches!(stream.read(&mut byte), Ok(1)) {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_lowercase()
                .strip_prefix("content-length: ")?
                .parse()
                .ok()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    Some((head, String::from_utf8_lossy(&body).into_owned()))
}

/// Answer with `respond(request head, request body)`; returns the base URL.
fn serve(respond: impl Fn(&str, &str) -> Response + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let Some((head, body)) = read_request(&mut stream) else {
                continue;
            };
            let response = respond(&head, &body);
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                response.body.len()
            );
            for (name, value) in &response.headers {
                out.push_str(&format!("{name}: {value}\r\n"));
            }
            out.push_str("\r\n");
            let _ = stream.write_all(out.as_bytes());
            let _ = stream.write_all(&response.body);
        }
    });
    base
}

/// A login API that repeats every credential it was given, in many spellings.
fn login_api() -> String {
    let logins = AtomicUsize::new(0);
    serve(move |head, body| {
        let target = head.split(' ').nth(1).unwrap().to_string();
        if target.starts_with("/oauth/token") {
            return text(json!({"access_token": OAUTH, "token_type": "Bearer"}).to_string());
        }
        if target.starts_with("/login") {
            let token = token(logins.fetch_add(1, Ordering::SeqCst));
            return Response {
                headers: vec![
                    ("Content-Type", "application/json".into()),
                    ("Set-Cookie", format!("sid={COOKIE}; Path=/; HttpOnly")),
                    ("X-Pin", PIN.into()),
                ],
                body: json!({
                    "access_token": token,
                    "account": ACCOUNT.parse::<u64>().unwrap(),
                    "user": {"id": USER_ID, "active": true, "level": 3},
                    // Captured only by the last request.
                    "hint": format!("next {LATE}"),
                    "basic": STANDARD.encode(format!("user:{SECRET}")),
                    "url_safe": URL_SAFE_NO_PAD.encode(&token),
                    "hex": SECRET.bytes().map(|b| format!("{b:02X}")).collect::<String>(),
                    "nested": json!({"token": token}).to_string(),
                })
                .to_string()
                .into_bytes(),
            };
        }
        // Echo the request as text that is not JSON.
        Response {
            headers: vec![("X-Echo", target)],
            body: format!("{head}\n{body}\nlate={LATE};\n").into_bytes(),
        }
    })
}

const LOGIN_FLOW: &str = "\
# @name login
# @assert status == 200
# @assert jsonpath $.access_token exists
# @assert jsonpath $.access_token length == 22
# @assert jsonpath $.account type number
# @assert jsonpath $.user.id matches ^[0-9a-f-]{36}$
# @assert jsonpath $.user.level == 3
# @assert header set-cookie contains HttpOnly
# @capture token = jsonpath $.access_token
# @capture account = jsonpath $.account
# @capture user = jsonpath $.user
# @capture user_id = jsonpath $.user.id
POST {{base}}/login?key={{urlencode:{{secret:KEY}}}}&pin={{secret:PIN}}

{}
###
# @name account
# @assert status == 200
# @assert body contains authorization
GET {{base}}/accounts/{{account}}/{{user_id}}?t={{urlencode:{{token}}}}
Authorization: Bearer {{token}}
###
# @name post
# @assert status == 200
POST {{base}}/items
Content-Type: application/json

{\"token\": \"{{token}}\", \"pin\": \"{{secret:PIN}}\"}
###
# @name late
# @assert status == 200
# @capture late = body regex late=([^;]+);
GET {{base}}/late
";

#[test]
fn recorded_login_flow_has_no_known_value_and_replays_offline_and_mocked() {
    for args in [&[][..], &["--jobs", "4"], &["--fail-fast"]] {
        let dir = TestDir::new(LOGIN_FLOW);
        let base = login_api();
        let mut record = vec!["--record", "fixtures", "--json"];
        record.extend(args);
        let (code, live) = dir.suzi(&base, &record);
        assert_eq!(code, 0, "{live}");
        let live: Value = serde_json::from_str(&live).unwrap();
        assert!(live.get("warnings").is_none(), "{live}");
        assert_eq!(live["summary"]["passed"], 4, "{live}");

        let token = token(0);
        let hidden = [SECRET, PIN, COOKIE, LATE, ACCOUNT, USER_ID, &token];
        dir.assert_no_values(&hidden);

        // The same value has the same placeholder in every fixture.
        let fixtures = dir.fixtures();
        let login: Value =
            serde_json::from_str(fixtures["login"]["body"].as_str().unwrap()).unwrap();
        let placeholder = login["access_token"].as_str().unwrap();
        assert_eq!(placeholder.len(), token.len());
        assert!(placeholder.starts_with("REDACTED"), "{placeholder}");
        assert_eq!(login["nested"], json!({"token": placeholder}).to_string());
        assert_eq!(
            fixtures["account"]["url"],
            format!(
                "{base}/accounts/{}/{}?t={placeholder}",
                login["account"],
                login["user"]["id"].as_str().unwrap()
            )
        );
        let post = fixtures["post"]["body"].as_str().unwrap();
        assert!(
            post.contains(&format!("\"token\": \"{placeholder}\"")),
            "{post}"
        );

        // Recording again, with another token, changes nothing.
        let first = dir.files();
        let (code, out) = dir.suzi(&base, &record);
        assert_eq!(code, 0, "{out}");
        assert_eq!(dir.files(), first);

        let (code, replay) = dir.suzi(&base, &["--replay", "fixtures", "--json"]);
        assert_eq!(code, 0, "{replay}");
        for value in hidden {
            assert!(!replay.contains(value), "{replay}");
        }
        let replay: Value = serde_json::from_str(&replay).unwrap();
        let (_mock, mock_base) = dir.mock();
        let (code, mocked) = dir.suzi(&mock_base, &["--json", "--verbose"]);
        assert_eq!(code, 0, "{mocked}");
        let mocked: Value = serde_json::from_str(&mocked).unwrap();
        for (index, name) in ["login", "account", "post", "late"].iter().enumerate() {
            assert_eq!(replay["results"][index]["name"], *name);
            assert_eq!(
                replay["results"][index]["assertions"],
                live["results"][index]["assertions"]
            );
            assert_eq!(mocked["results"][index]["status"], 200, "{mocked}");
        }
    }
}

#[test]
fn fail_fast_removes_secrets_of_requests_that_never_ran() {
    let dir = TestDir::new(
        "# @name first\n# @assert status == 201\nGET {{base}}/\n###\n# @name second\nGET {{base}}/?k={{secret:KEY}}\n",
    );
    let base = serve(|_, _| text(format!("echo {SECRET}")));
    let (code, out) = dir.suzi(&base, &["--record", "fixtures", "--fail-fast"]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(dir.fixtures().len(), 1);
    dir.assert_no_values(&[SECRET]);
}

#[test]
fn oauth_tokens_and_client_secrets_are_removed() {
    let dir = TestDir::new(
        "# @name me\n# @oauth client_credentials {{base}}/oauth/token client_id=app client_secret={{secret:KEY}}\n# @assert body contains Bearer\nGET {{base}}/me\n",
    );
    let base = login_api();
    let (code, out) = dir.suzi(&base, &["--record", "fixtures"]);
    assert_eq!(code, 0, "{out}");
    let fixtures = dir.fixtures();
    assert_eq!(fixtures.len(), 1);
    let body = fixtures["me"]["body"].as_str().unwrap();
    assert!(body.contains("Bearer REDACTED1x"), "{body}");
    dir.assert_no_values(&[SECRET, OAUTH]);
    let (code, out) = dir.suzi(&base, &["--replay", "fixtures"]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn encoded_downloaded_and_multi_line_bodies_are_checked() {
    let utf16 =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let latin1 = [b"caf\xe9 ", SECRET.as_bytes(), b" end"].concat();
    let wrapped = STANDARD
        .encode(format!("some padding before {SECRET} and after it"))
        .as_bytes()
        .chunks(16)
        .collect::<Vec<_>>()
        .join(&b"\r\n"[..]);
    for (content_type, body) in [
        (
            "text/plain; charset=utf-16le",
            utf16(&format!("é {SECRET} end")),
        ),
        ("text/plain; charset=iso-8859-1", latin1.clone()),
        ("text/plain", latin1),
        ("text/plain", wrapped),
        (
            "application/x-ndjson",
            format!("{{\"a\":\"{SECRET}\"}}\n{{}}\n").into_bytes(),
        ),
    ] {
        for directive in ["", "# @download out.bin\n"] {
            let dir = TestDir::new(&format!(
                "# @name x\n{directive}# @assert status == 200\nGET {{{{base}}}}/?k={{{{secret:KEY}}}}\n"
            ));
            let served = body.clone();
            let base = serve(move |_, _| Response {
                headers: vec![("Content-Type", content_type.into())],
                body: served.clone(),
            });
            let (code, out) = dir.suzi(&base, &["--record", "fixtures", "--json"]);
            assert_eq!(code, 0, "{out}");
            let out: Value = serde_json::from_str(&out).unwrap();
            assert!(out.get("warnings").is_none(), "{out}");
            dir.assert_no_values(&[SECRET]);
            let fixture = &dir.fixtures()["x"];
            assert!(fixture.get("body_omitted").is_none(), "{fixture}");
            assert!(fixture["redacted"][0].is_string(), "{fixture}");
            // The file the user asked for is still exact.
            if !directive.is_empty() {
                assert_eq!(fs::read(dir.0.join("out.bin")).unwrap(), body);
            }
            let (code, out) = dir.suzi(&base, &["--replay", "fixtures"]);
            assert_eq!(code, 0, "{out}");
        }
    }
}

#[test]
fn binary_bodies_are_left_out_with_a_warning_unless_raw() {
    let body = b"PK\x03\x04\x00\xff\xfe binary".to_vec();
    let dir = TestDir::new(
        "# @name zip\n# @download out.zip\n# @assert status == 200\nGET {{base}}/zip\n",
    );
    let served = body.clone();
    let base = serve(move |_, _| text(served.clone()));
    let (code, live) = dir.suzi(&base, &["--record", "fixtures", "--json"]);
    assert_eq!(code, 0, "{live}");
    let live: Value = serde_json::from_str(&live).unwrap();
    let warning = live["warnings"][0].as_str().unwrap();
    assert!(warning.contains("`zip` has no body"), "{warning}");
    let fixture = &dir.fixtures()["zip"];
    assert_eq!(fixture["body_omitted"], body.len());
    assert!(fixture.get("body_base64").is_none(), "{fixture}");
    let (code, replay) = dir.suzi(&base, &["--replay", "fixtures", "--json"]);
    assert_eq!(code, 0, "{replay}");
    let replay: Value = serde_json::from_str(&replay).unwrap();
    assert_eq!(
        replay["results"][0]["response"]["download"],
        live["results"][0]["response"]["download"]
    );

    let (code, out) = dir.suzi(&base, &["--record", "fixtures", "--record-raw"]);
    assert_eq!(code, 0, "{out}");
    let encoded = dir.fixtures()["zip"]["body_base64"].clone();
    assert_eq!(STANDARD.decode(encoded.as_str().unwrap()).unwrap(), body);
}

#[test]
fn assertions_on_real_values_warn_and_stay_hidden() {
    let dir = TestDir::new(&format!(
        "# @name login\n# @capture late = jsonpath $.v\n# @assert jsonpath $.v == {LATE}\nGET {{{{base}}}}/\n"
    ));
    let base = serve(|_, _| text(json!({"v": LATE}).to_string()));
    for format in [&["--json"][..], &[]] {
        let record = [&["--record", "fixtures"][..], format].concat();
        let (code, out) = dir.suzi(&base, &record);
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains("fixture for `login` will replay differently"),
            "{out}"
        );
        assert!(out.contains("--record-raw"), "{out}");
        assert!(!out.contains(LATE), "{out}");
        dir.assert_no_values(&[LATE]);
        let (code, out) = dir.suzi(&base, &[&["--replay", "fixtures"][..], format].concat());
        assert_eq!(code, 1, "{out}");
        assert!(!out.contains(LATE), "{out}");
    }
    let (code, out) = dir.suzi(&base, &["--record", "fixtures", "--record-raw"]);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("WARN") && !out.contains(LATE), "{out}");
    assert!(dir.fixtures()["login"].to_string().contains(LATE));
    let (code, out) = dir.suzi(&base, &["--replay", "fixtures"]);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains(LATE), "{out}");
}

#[test]
fn snapshots_of_live_responses_match_on_replay() {
    let dir = TestDir::new(
        "# @name login\n# @snapshot\n# @capture account = jsonpath $.account\nPOST {{base}}/login?key={{secret:KEY}}&pin={{secret:PIN}}\n\n{}\n",
    );
    let base = login_api();
    let (code, out) = dir.suzi(&base, &["--record", "fixtures", "--update-snapshots"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = dir.suzi(&base, &["--replay", "fixtures"]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn mcp_records_placeholders() {
    let dir = TestDir::new("# @name x\n# @assert status == 200\nGET {{base}}/?k={{secret:KEY}}\n");
    let base = serve(|_, _| text(format!("echo {SECRET}")));
    let messages = [
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "a.http", "vars": {"base": base}, "record": "fixtures"}}}),
    ];
    let mut child = dir.command(&["mcp"]).spawn().unwrap();
    let input: String = messages.iter().map(|m| format!("{m}\n")).collect();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    let out = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    assert!(out.contains("\"passed\":1"), "{out}");
    assert!(!out.contains(SECRET), "{out}");
    dir.assert_no_values(&[SECRET]);
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

//! Responses whose text is not UTF-8: assertions, output, redaction, fixtures, and downloads.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
const SECRET: &str = "dummy-sécret-value";
const ASCII_SECRET: &str = "dummy-ascii-secret";
const CAPTURED: &str = "captured-dummy-value";
const LIMIT: usize = 4 * 1024 * 1024;

struct TestDir(PathBuf);

impl TestDir {
    fn new(source: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir =
            Self(std::env::temp_dir().join(format!("suzi-charset-{}-{n}", std::process::id())));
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
            .env("SUZI_SECRET_ASCII", ASCII_SECRET)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Exit code and everything printed.
    fn suzi(&self, base: &str, args: &[&str]) -> (i32, String) {
        let base = format!("base={base}");
        let mut all = vec!["run", "a.http", "--var", &base];
        all.extend(args);
        let out = self.command(&all).output().unwrap();
        let text = [out.stdout, out.stderr].map(|bytes| String::from_utf8(bytes).unwrap());
        (out.status.code().unwrap(), text.concat())
    }

    fn fixture(&self) -> Value {
        let mut entries = fs::read_dir(self.0.join("fixtures")).unwrap();
        let path = entries.next().unwrap().unwrap().path();
        assert!(entries.next().is_none());
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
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

/// Answer every request with the same response; returns the base URL.
fn serve(content_type: &str, body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                if !matches!(stream.read(&mut byte), Ok(1)) {
                    break;
                }
                request.push(byte[0]);
            }
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    base
}

fn latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap())
        .collect()
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// (`Content-Type` suffix, word, response body holding the word, a secret, and a token)
fn cases() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let json = |word: &str, secret: &str| {
        format!("{{\"word\":\"{word}\",\"echo\":\"{secret}\",\"sid\":\"{CAPTURED}\"}}")
    };
    // Shift_JIS for 日本.
    let sjis = json("@", ASCII_SECRET)
        .bytes()
        .flat_map(|byte| match byte {
            b'@' => b"\x93\xfa\x96\x7b".to_vec(),
            byte => vec![byte],
        })
        .collect();
    let mut with_bom = b"\xff\xfe".to_vec();
    with_bom.extend(utf16le(&json("日本", SECRET)));
    vec![
        (
            "; charset=ISO-8859-1",
            "café",
            latin1(&json("café", SECRET)),
        ),
        ("; charset=Shift_JIS", "日本", sjis),
        ("; charset=utf-16le", "日本", utf16le(&json("日本", SECRET))),
        ("", "日本", with_bom),
    ]
}

fn source(word: &str) -> String {
    format!(
        "# @name word\n# @capture sid = jsonpath $.sid\n# @assert jsonpath $.word == {word}\n# @assert body contains {word}\nGET {{{{base}}}}/?a={{{{secret:KEY}}}}&b={{{{secret:ASCII}}}}\n"
    )
}

fn assert_hidden(text: &str) {
    for hidden in [SECRET, ASCII_SECRET, CAPTURED, "cret-value", "ascii-secret"] {
        assert!(!text.contains(hidden), "leaked `{hidden}`: {text}");
    }
    assert!(!text.contains("\\u0000"), "undecoded UTF-16: {text}");
}

#[test]
fn encoded_responses_assert_display_and_redact_live_replayed_and_mocked() {
    for (charset, word, body) in cases() {
        let dir = TestDir::new(&source(word));
        let base = serve(&format!("application/json{charset}"), body.clone());
        let expected = format!("{{\"word\":\"{word}\",\"echo\":\"***\",\"sid\":\"***\"}}");

        let (code, live) = dir.suzi(&base, &["--record", "fixtures", "--record-raw", "--json"]);
        assert_eq!(code, 0, "{charset}: {live}");
        assert_hidden(&live);
        let live: Value = serde_json::from_str(&live).unwrap();
        assert_eq!(live["results"][0]["response"]["body"], expected);
        let (code, human) = dir.suzi(&base, &["--verbose"]);
        assert_eq!(code, 0, "{human}");
        assert!(human.contains(word), "{human}");
        assert_hidden(&human);

        let encoded = dir.fixture()["body_base64"].as_str().unwrap().to_string();
        assert_eq!(STANDARD.decode(encoded).unwrap(), body, "{charset}");
        let (code, replay) = dir.suzi(&base, &["--replay", "fixtures", "--json"]);
        assert_eq!(code, 0, "{charset}: {replay}");
        assert_hidden(&replay);
        let replay: Value = serde_json::from_str(&replay).unwrap();
        for key in ["assertions", "response"] {
            assert_eq!(replay["results"][0][key], live["results"][0][key]);
        }

        let mut mock = KillOnDrop(dir.command(&["mock", "fixtures"]).spawn().unwrap());
        let mut line = String::new();
        BufReader::new(mock.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let (code, mocked) = dir.suzi(line.trim(), &["--json"]);
        assert_eq!(code, 0, "{charset}: {mocked}");
        assert_hidden(&mocked);
        let mocked: Value = serde_json::from_str(&mocked).unwrap();
        assert_eq!(mocked["results"][0]["response"]["body"], expected);
    }
}

#[test]
fn failed_assertions_on_encoded_responses_stay_redacted() {
    for (charset, _, body) in cases() {
        let dir = TestDir::new(
            "# @assert jsonpath $.echo == other\n# @assert body contains other\nGET {{base}}/?a={{secret:KEY}}&b={{secret:ASCII}}\n",
        );
        let base = serve(&format!("application/json{charset}"), body);
        let (code, human) = dir.suzi(&base, &[]);
        assert_eq!(code, 1, "{human}");
        assert!(human.contains("***"), "{human}");
        for hidden in [SECRET, ASCII_SECRET, "cret-value"] {
            assert!(!human.contains(hidden), "{human}");
        }
        assert!(!human.contains('\0'), "{human:?}");
    }
}

#[test]
fn mcp_redacts_encoded_responses() {
    for (charset, word, body) in cases() {
        let dir = TestDir::new(&source(word));
        let base = serve(&format!("application/json{charset}"), body);
        let messages = [
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "a.http", "vars": {"base": base}}}}),
        ];
        let mut child = dir.command(&["mcp"]).spawn().unwrap();
        let input: String = messages.iter().map(|m| format!("{m}\n")).collect();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("\"passed\":1"), "{text}");
        assert_hidden(&text);
    }
}

#[test]
fn auth_values_are_removed_from_encoded_fixtures() {
    let dir = TestDir::new("# @auth basic user=user-name password={{secret:KEY}}\nGET {{base}}/\n");
    let body = utf16le(&format!("é {SECRET} end"));
    let base = serve("text/plain; charset=utf-16le", body);
    let (code, out) = dir.suzi(&base, &["--record", "fixtures", "--record-raw", "--json"]);
    assert_eq!(code, 0, "{out}");
    let encoded = dir.fixture()["body_base64"].as_str().unwrap().to_string();
    assert_eq!(STANDARD.decode(encoded).unwrap(), utf16le("é *** end"));
}

#[test]
fn unusable_or_wrong_charsets_and_old_fixtures_behave_as_before() {
    for (content_type, body, word) in [
        (
            "text/plain; charset=nope",
            b"caf\xe9".to_vec(),
            "caf\u{fffd}",
        ),
        ("text/plain", b"caf\xe9".to_vec(), "caf\u{fffd}"),
        // UTF-8 with a common wrong label.
        ("text/plain; charset=ISO-8859-1", "café".into(), "café"),
    ] {
        let dir = TestDir::new(&format!(
            "# @name x\n# @assert body matches ^{word}$\nGET {{{{base}}}}/\n"
        ));
        let base = serve(content_type, body);
        for args in [["--record", "fixtures"], ["--replay", "fixtures"]] {
            let (code, out) = dir.suzi(&base, &args);
            assert_eq!(code, 0, "{content_type}: {out}");
        }
    }

    // A text `body` in a fixture is already text, whatever the recorded label says.
    let dir = TestDir::new("# @name x\n# @assert body matches ^日本$\nGET {{base}}/\n");
    let base = serve("text/plain", b"x".to_vec());
    dir.suzi(&base, &["--record", "fixtures"]);
    let path = fs::read_dir(dir.0.join("fixtures")).unwrap().next();
    let path = path.unwrap().unwrap().path();
    let mut fixture = dir.fixture();
    fixture["body"] = json!("日本");
    fixture["headers"]["content-type"] = json!("text/plain; charset=Shift_JIS");
    fs::write(&path, fixture.to_string()).unwrap();
    let (code, out) = dir.suzi(&base, &["--replay", "fixtures"]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn downloads_stay_raw_and_streams_stay_utf8() {
    let dir = TestDir::new("# @assert body matches ^café$\n# @download out.txt\nGET {{base}}/\n");
    let base = serve("text/plain; charset=iso-8859-1", b"caf\xe9".to_vec());
    let (code, out) = dir.suzi(&base, &[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(fs::read(dir.0.join("out.txt")).unwrap(), b"caf\xe9");

    let dir = TestDir::new("# @assert body contains caf\u{fffd}\nGET {{base}}/\n");
    let body = b"data: caf\xe9\n\n".to_vec();
    let base = serve("text/event-stream; charset=iso-8859-1", body);
    for args in [
        &["--stream", "--record", "fixtures"][..],
        &["--replay", "fixtures"],
        &[],
    ] {
        let (code, out) = dir.suzi(&base, args);
        assert_eq!(code, 0, "{out}");
    }
}

#[test]
fn size_limit_counts_received_bytes() {
    let dir = TestDir::new("# @assert status == 200\nGET {{base}}/\n");
    for (len, expected) in [(LIMIT, 0), (LIMIT + 1, 1)] {
        let base = serve("text/plain; charset=iso-8859-1", vec![0xe9; len]);
        let (code, out) = dir.suzi(&base, &[]);
        assert_eq!(code, expected, "{out}");
    }
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

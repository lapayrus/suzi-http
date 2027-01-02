//! Leak matrix: every output surface of the real binary against every encoding of a secret,
//! plus credential discovery, false positives, and the documented limits.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("suzi-redact-{}-{label}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, rel: &str, content: &str) {
        fs::write(self.0.join(rel), content).unwrap();
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Default)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Bytes per write; 0 sends the body at once.
    chunk: usize,
    /// Declare this many more bytes than are sent, so the read fails midway.
    missing: usize,
}

fn reply(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        body: body.into(),
        ..Reply::default()
    }
}

impl Reply {
    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

/// Loopback server answering `/<key>` with a canned reply.
struct Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Server {
    fn start(routes: BTreeMap<String, Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let routes = Arc::new(routes);
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = stream {
                    let routes = Arc::clone(&routes);
                    thread::spawn(move || serve(stream, &routes));
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn one(reply: Reply) -> Self {
        Self::start(BTreeMap::from([("x".to_string(), reply)]))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve(stream: TcpStream, routes: &BTreeMap<String, Reply>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let target = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    std::io::copy(
        &mut reader.by_ref().take(length as u64),
        &mut std::io::sink(),
    )?;
    let key = target
        .trim_start_matches('/')
        .split(['?', '/'])
        .next()
        .unwrap_or_default();
    let missing = Reply {
        status: 404,
        ..Reply::default()
    };
    let reply = routes.get(key).unwrap_or(&missing);
    let mut stream = reader.into_inner();
    let mut head = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.body.len() + reply.missing
    );
    for (name, value) in &reply.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if reply.chunk == 0 {
        stream.write_all(&reply.body)?;
    } else {
        for chunk in reply.body.chunks(reply.chunk) {
            stream.write_all(chunk)?;
            stream.flush()?;
            thread::sleep(Duration::from_millis(3));
        }
    }
    stream.flush()
}

fn command(dir: &Path, args: &[&str], secrets: &[(&str, &str)]) -> Command {
    let home = std::env::temp_dir().join(format!("suzi-it-empty-home-{}", std::process::id()));
    let _ = fs::create_dir_all(&home);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    cmd.current_dir(dir)
        .args(args)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &home)
        .env_remove("SUZI_TRUST");
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"] {
        cmd.env_remove(key).env_remove(key.to_ascii_lowercase());
    }
    for (name, value) in secrets {
        cmd.env(format!("SUZI_SECRET_{}", name.to_ascii_uppercase()), value);
    }
    cmd
}

fn text(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn key_values(body: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\":");
    let mut values = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.find(&needle) {
        let after = rest[pos + needle.len()..].trim_start();
        if let Some(quoted) = after.strip_prefix('"') {
            let end = quoted.find('"').unwrap();
            values.push(quoted[..end].to_string());
            rest = &after[end + 2..];
        } else {
            let end = after.find([',', '}']).unwrap_or(after.len());
            values.push(after[..end].trim().to_string());
            rest = &after[end..];
        }
    }
    values
}

fn unescape_xml(xml: &str) -> String {
    xml.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Every string in every JSON line, so a check sees what a JSON consumer sees.
fn json_strings(output: &str) -> String {
    fn walk(value: &Value, out: &mut String) {
        match value {
            Value::String(text) => {
                out.push_str(text);
                out.push('\n');
                // MCP text content is itself a JSON document.
                if text.starts_with('{')
                    && let Ok(nested) = serde_json::from_str::<Value>(text)
                {
                    walk(&nested, out);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| walk(item, out)),
            Value::Object(map) => {
                for (key, value) in map {
                    out.push_str(key);
                    out.push('\n');
                    walk(value, out);
                }
            }
            _ => {}
        }
    }
    let mut out = String::new();
    for line in output.lines() {
        if let Ok(value) = serde_json::from_str::<Value>(line) {
            walk(&value, &mut out);
        }
    }
    out
}

fn mcp_run(dir: &Path, secrets: &[(&str, &str)], arguments: Value) -> String {
    let raw = mcp_call(dir, secrets, "run_requests", arguments);
    assert!(raw.contains("\"structuredContent\""), "{raw}");
    raw
}

fn mcp_call(dir: &Path, secrets: &[(&str, &str)], tool: &str, arguments: Value) -> String {
    let input = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            },
            "name": tool,
            "arguments": arguments,
        }
    });
    let mut child = command(dir, &["mcp"], secrets)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Like a real client, keep stdin open until the reply: once it closes, the server gives a call
    // only a few seconds, which slow machines can exceed.
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{input}").unwrap();
    let mut reply = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut reply)
        .unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    reply + &text(&out)
}

fn ui_run(dir: &Path, secrets: &[(&str, &str)]) -> String {
    let mut child = command(dir, &["ui", "--port", "0"], secrets)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let rest = line.trim().strip_prefix("http://").unwrap();
    let (addr, token) = rest.split_once("/?token=").unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nX-Suzi-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    )
    .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let raw = String::from_utf8_lossy(&raw).into_owned();
    assert!(raw.contains("\"results\""), "{raw}");
    raw
}

/// Run `api.http` on every surface, all at once because they mostly wait for the server; each
/// entry is what a reader of that surface sees.
fn all_surfaces(dir: &TestDir, secrets: &[(&str, &str)]) -> Vec<(&'static str, String)> {
    let run = |args: &[&str]| text(&command(&dir.0, args, secrets).output().unwrap());
    let plain = |name, args: &[&str]| vec![(name, run(args))];
    let json = || {
        let json = run(&[
            "run",
            "api.http",
            "--json",
            "--error-json",
            "--body-limit",
            "full",
            "--junit",
            "out.xml",
        ]);
        let xml = fs::read_to_string(dir.0.join("out.xml")).unwrap();
        vec![
            ("json", json_strings(&json)),
            ("json raw", json),
            ("junit", unescape_xml(&xml)),
            ("junit raw", xml),
        ]
    };
    let mcp = || {
        let mcp = mcp_run(
            &dir.0,
            secrets,
            json!({"pattern": "api.http", "allow_mutating": true, "stream": true, "body_limit": "full"}),
        );
        vec![("mcp", json_strings(&mcp)), ("mcp raw", mcp)]
    };
    let ui = || {
        let ui = ui_run(&dir.0, secrets);
        vec![("ui", json_strings(&ui)), ("ui raw", ui)]
    };
    thread::scope(|scope| {
        [
            scope.spawn(|| plain("human", &["run", "api.http"])),
            scope.spawn(|| {
                plain(
                    "verbose",
                    &["run", "api.http", "--verbose", "--body-limit", "full"],
                )
            }),
            scope.spawn(|| plain("dry-run", &["run", "api.http", "--dry-run"])),
            scope.spawn(|| plain("stream", &["run", "api.http", "--stream", "--verbose"])),
            scope.spawn(json),
            scope.spawn(mcp),
            scope.spawn(ui),
        ]
        .into_iter()
        .flat_map(|surface| surface.join().unwrap())
        .collect()
    })
}

// ---- encodings, written independently of src/redact/matcher.rs ----

fn percent(value: &str, all: bool, digits: fn(u8) -> String) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if !all && (byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte)) {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&digits(byte));
        }
    }
    out
}

fn upper(byte: u8) -> String {
    format!("{byte:02X}")
}

fn lower(byte: u8) -> String {
    format!("{byte:02x}")
}

/// Both cases in the same byte where possible, such as `%2f` next to `%2F` and `aB`.
fn mixed(byte: u8) -> String {
    let text = format!("{byte:02x}");
    text[..1].to_string() + &text[1..].to_ascii_uppercase()
}

fn hex(value: &str, digits: fn(u8) -> String) -> String {
    value.bytes().map(digits).collect()
}

fn json_escape(value: &str) -> String {
    let quoted = serde_json::to_string(value).unwrap();
    quoted[1..quoted.len() - 1].to_string()
}

fn unicode_escape(value: &str, upper: bool) -> String {
    value
        .encode_utf16()
        .map(|unit| {
            if upper {
                format!("\\u{unit:04X}")
            } else {
                format!("\\u{unit:04x}")
            }
        })
        .collect()
}

fn html(value: &str, numeric: fn(char) -> Option<String>) -> String {
    value
        .chars()
        .map(|ch| match (numeric(ch), ch) {
            (Some(entity), _) => entity,
            (None, '&') => "&amp;".to_string(),
            (None, '<') => "&lt;".to_string(),
            (None, '>') => "&gt;".to_string(),
            (None, '"') => "&quot;".to_string(),
            (None, '\'') => "&apos;".to_string(),
            (None, ch) => ch.to_string(),
        })
        .collect()
}

/// Payloads that must be replaced completely, so `[[payload]]` renders as `[[***]]`.
fn whole_encodings(secret: &str) -> Vec<(&'static str, String)> {
    let plus = percent(secret, false, upper).replace("%20", "+");
    let escaped = json_escape(secret);
    vec![
        ("raw", secret.to_string()),
        ("percent upper", percent(secret, false, upper)),
        ("percent lower", percent(secret, false, lower)),
        (
            "percent every byte, mixed case",
            percent(secret, true, mixed),
        ),
        ("form plus", plus),
        (
            "double percent",
            percent(&percent(secret, false, upper), false, upper),
        ),
        ("json", escaped.clone()),
        ("json slash", escaped.replace('/', "\\/")),
        ("json in json", json_escape(&escaped)),
        ("json unicode lower", unicode_escape(secret, false)),
        ("json unicode upper", unicode_escape(secret, true)),
        (
            "json in json unicode",
            unicode_escape(secret, false).replace('\\', "\\\\"),
        ),
        ("html named", html(secret, |_| None)),
        (
            "html decimal",
            html(secret, |ch| {
                (!ch.is_ascii_alphanumeric()).then(|| format!("&#{};", ch as u32))
            }),
        ),
        (
            "html padded decimal",
            html(secret, |ch| Some(format!("&#{:03};", ch as u32))),
        ),
        (
            "html hex",
            html(secret, |ch| Some(format!("&#x{:X};", ch as u32))),
        ),
        (
            "html hex lower",
            html(secret, |ch| Some(format!("&#x{:x};", ch as u32))),
        ),
        ("json escaped html", json_escape(&html(secret, |_| None))),
        (
            "js byte escapes",
            secret
                .bytes()
                .map(|byte| format!("\\x{byte:02x}"))
                .collect(),
        ),
        ("hex lower", hex(secret, lower)),
        ("hex upper", hex(secret, upper)),
        ("hex mixed", hex(secret, mixed)),
        ("base64", STANDARD.encode(secret)),
        ("base64 unpadded", STANDARD_NO_PAD.encode(secret)),
        ("base64url", URL_SAFE.encode(secret)),
        ("base64url unpadded", URL_SAFE_NO_PAD.encode(secret)),
        (
            "percent base64",
            percent(&STANDARD.encode(secret), false, lower),
        ),
        ("json base64", STANDARD.encode(secret).replace('/', "\\/")),
    ]
}

/// The secret inside a larger encoded value: only the characters it decides must disappear.
fn embedded_encodings(secret: &str) -> Vec<(String, String, String)> {
    let mut cases = Vec::new();
    for prefix in ["", "u", "u:", "user:", "{\"user\":\"me\",\"k\":\""] {
        for suffix in ["", "\"}", ":and more text"] {
            let plain = format!("{prefix}{secret}{suffix}");
            for (alphabet, encoded) in [
                ("std", STANDARD.encode(&plain)),
                ("std unpadded", STANDARD_NO_PAD.encode(&plain)),
                ("url", URL_SAFE.encode(&plain)),
                ("url unpadded", URL_SAFE_NO_PAD.encode(&plain)),
            ] {
                let start = (prefix.len() * 8).div_ceil(6);
                let end = (prefix.len() + secret.len()) * 8 / 6;
                cases.push((
                    format!("base64 {alphabet} of {prefix:?}+secret+{suffix:?}"),
                    encoded.clone(),
                    encoded[start..end].to_string(),
                ));
            }
        }
    }
    cases.push((
        "hex of user:secret".to_string(),
        hex(&format!("user:{secret}"), lower),
        hex(secret, lower),
    ));
    cases
}

fn windows(needle: &str, size: usize) -> Vec<String> {
    let chars: Vec<char> = needle.chars().collect();
    chars.windows(size).map(|w| w.iter().collect()).collect()
}

const PLAIN: &str = "tk_Alpha-Bravo-7391";
const SPECIAL: &str = "Zq7\"x&K <9/pL+w>'\\é";

#[test]
fn every_surface_hides_every_encoding() {
    let mut routes = BTreeMap::new();
    let mut whole: Vec<(String, String)> = Vec::new();
    let mut hidden: Vec<(String, String)> = Vec::new();
    let mut source = String::from(
        "# @name seed\nPOST {{base}}/seed\nX-Plain: {{secret:plain}}\n\n{{secret:special}}\n",
    );
    routes.insert("seed".to_string(), reply("ok"));
    let mut add = |payload: &str| -> String {
        let id = format!("c{}", routes.len());
        let framed = format!("[[{id}:{payload}]]");
        // The payload arrives in a header, a body split into tiny writes, and an SSE event.
        let mut body = reply(framed.clone()).header("X-Echo", framed.clone());
        if routes.len() % 3 == 0 {
            body.chunk = 7;
        } else if routes.len() % 3 == 1 {
            body.body = format!("data: {framed}\n\n").into_bytes();
            body.chunk = 11;
            body = body.header("Content-Type", "text/event-stream");
        }
        routes.insert(id.clone(), body);
        source.push_str(&format!(
            "\n###\n# @name {id}\n# @assert header x-echo == nope\nGET {{{{base}}}}/{id}\n"
        ));
        id
    };
    for secret in [PLAIN, SPECIAL] {
        for (label, payload) in whole_encodings(secret) {
            whole.push((add(&payload), format!("{label}: {payload}")));
        }
        for (label, payload, core) in embedded_encodings(secret) {
            hidden.push((format!("{label} ({})", add(&payload)), core));
        }
    }
    let server = Server::start(routes);
    let dir = TestDir::new("matrix");
    dir.write(
        "api.http",
        &format!("@base = http://{}\n{source}", server.addr),
    );
    let secrets = [("plain", PLAIN), ("special", SPECIAL)];
    let mut leaks = Vec::new();
    for (surface, output) in all_surfaces(&dir, &secrets) {
        if surface == "dry-run" {
            assert!(output.contains("X-Plain: ***"), "{output}");
            for secret in [PLAIN, SPECIAL] {
                assert!(!output.contains(secret), "{output}");
            }
            continue;
        }
        for (id, label) in &whole {
            let start = format!("[[{id}:");
            let mut seen = 0;
            for (at, _) in output.match_indices(&start) {
                seen += 1;
                let rest = &output[at + start.len()..];
                let shown = &rest[..rest.find("]]").unwrap_or(rest.len())];
                if shown != "***" {
                    leaks.push(format!("{surface}: {label} -> {shown}"));
                    break;
                }
            }
            assert!(seen > 0, "{surface} never rendered {id}");
        }
        for (label, core) in &hidden {
            if let Some(part) = windows(core, 6).iter().find(|part| output.contains(*part)) {
                leaks.push(format!("{surface}: {label} -> {part}"));
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "{} leaks:\n{}",
        leaks.len(),
        leaks.join("\n")
    );
}

/// Setup commands run before any request, on whatever state the project is in.
fn setup_surfaces(dir: &TestDir, secrets: &[(&str, &str)]) -> Vec<(&'static str, String)> {
    let run = |args: &[&str]| text(&command(&dir.0, args, secrets).output().unwrap());
    // `init` last, because it adds files.
    [
        ("doctor", &["doctor"][..]),
        ("doctor json", &["doctor", "--json", "--error-json"]),
        ("check", &["check", "."]),
        ("check json", &["check", ".", "--json", "--error-json"]),
        ("init", &["init"]),
        ("init json", &["init", "--json", "--error-json"]),
    ]
    .into_iter()
    .flat_map(|(surface, args)| {
        let out = run(args);
        [(surface, json_strings(&out)), (surface, out)]
    })
    .collect()
}

/// `init`, `doctor`, and `check` know secrets from the environment and from env files. Each value is put
/// where a finding quotes the project: names, paths, settings, and broken lines.
#[test]
fn setup_commands_hide_secrets() {
    let secrets = [("from_env", "env-Alpha-7391")];
    let in_file = "file-Bravo-5528";
    let env_file = format!("SUZI_SECRET_FROM_FILE={in_file}\n");
    let mut leaks = Vec::new();
    for (label, env_file, toml_end) in [
        ("good project", env_file.clone(), ""),
        (
            "quoted value",
            format!("export SUZI_SECRET_FROM_FILE=\"{in_file}\"\n"),
            "",
        ),
        ("broken env file", format!("{env_file}no equals sign\n"), ""),
        (
            "unterminated value",
            format!("SUZI_SECRET_FROM_FILE=\"{in_file}\n"),
            "",
        ),
        ("broken config", env_file.clone(), "[bogus]\n"),
    ] {
        for value in [secrets[0].1, in_file] {
            let dir = TestDir::new("setup");
            dir.write(".env", &env_file);
            dir.write(
                "suzi.toml",
                &format!(
                    "[defaults]\nenv_file = \".env\"\ncacert = \"{value}.pem\"\n[environments.{value}]\nenv_file = \"{value}.env\"\n{toml_end}"
                ),
            );
            let request = format!("# @name {value}\nGET http://127.0.0.1:9/{{{{{value}}}}}\n");
            dir.write(
                &format!("{value}.http"),
                &format!("{request}\n###\n{request}"),
            );
            let hex = hex(value, lower);
            dir.write(
                "broken.http",
                &format!("# @assert {value}\n# @{value}\n# @tag {value} {hex}\n{value} http://127.0.0.1:9/{{{{secret:{value}}}}}\n"),
            );
            // `init` cannot write here, and reports it.
            fs::create_dir_all(dir.0.join(".gitignore").join(value)).unwrap();
            for (surface, output) in setup_surfaces(&dir, &secrets) {
                for needle in [value, &hex] {
                    if let Some(line) = output.lines().find(|line| line.contains(needle)) {
                        leaks.push(format!("{label}: {surface} shows {needle}: {line}"));
                    }
                }
            }
        }
    }
    assert_no_leaks(leaks);
}

/// One request whose response is `reply`; every surface must hide all `needles`.
fn assert_hidden(
    label: &str,
    source: &str,
    secrets: &[(&str, &str)],
    reply: Reply,
    needles: &[&str],
) -> Vec<String> {
    let server = Server::one(reply);
    let dir = TestDir::new("case");
    dir.write(
        "api.http",
        &source.replace("{{base}}", &format!("http://{}", server.addr)),
    );
    let mut leaks = Vec::new();
    for (surface, output) in all_surfaces(&dir, secrets) {
        for needle in needles {
            if output.contains(needle) {
                leaks.push(format!("{label}: {surface} shows {needle}"));
            }
        }
    }
    leaks
}

fn assert_no_leaks(leaks: Vec<String>) {
    assert!(
        leaks.is_empty(),
        "{} leaks:\n{}",
        leaks.len(),
        leaks.join("\n")
    );
}

const GET: &str = "# @name case\n# @assert header x-echo == nope\nGET {{base}}/x\n";
const SEND: &str = "# @name case\n# @assert header x-echo == nope\nPOST {{base}}/x\n\n{{secret:one}}{{secret:two}}\n";

#[test]
fn hides_short_overlapping_and_multiline_secrets() {
    let pem = "-----BEGIN PRIVATE KEY-----\nTUlJRXZnSUJBREFOQmdrcWhraUc5\nc2Vjb25kLWxpbmUtb2Yta2V5\n-----END PRIVATE KEY-----";
    let mut leaks = Vec::new();
    // No minimum length for values suzi resolved itself.
    leaks.extend(assert_hidden(
        "short",
        SEND,
        &[("one", "Q9"), ("two", "Zx7")],
        reply("a[Q9] b[Zx7] c[UTk=] d[Wng3]"),
        &["Q9", "Zx7", "UTk", "Wng3"],
    ));
    leaks.extend(assert_hidden(
        "shared prefix and overlap",
        SEND,
        &[
            ("one", "shared-prefix-ONE"),
            ("two", "shared-prefix-ONE-longer-TAIL"),
        ],
        reply("shared-prefix-ONE-longer-TAIL shared-prefix-ONE"),
        &["longer", "TAIL", "ONE", "shared"],
    ));
    leaks.extend(assert_hidden(
        "overlap",
        SEND,
        &[("one", "abcdeXYZ99"), ("two", "XYZ99fghij")],
        reply("[abcdeXYZ99fghij]"),
        &["fghij", "abcde"],
    ));
    for (label, body) in [
        ("crlf", pem.replace('\n', "\r\n")),
        ("indented", pem.replace('\n', "\n    ")),
        ("quoted lines", pem.replace('\n', "\\n\" +\n \"")),
        ("one line", pem.replace('\n', " ")),
        ("one line of it", "c2Vjb25kLWxpbmUtb2Yta2V5".to_string()),
    ] {
        leaks.extend(assert_hidden(
            &format!("multi-line {label}"),
            SEND,
            &[("one", pem), ("two", "x-unused-x")],
            reply(body),
            &["TUlJRXZnSUJBREFO", "c2Vjb25kLWxpbmUt"],
        ));
    }
    let sse = pem.replace('\n', "\ndata: ");
    leaks.extend(assert_hidden(
        "multi-line over SSE data lines",
        SEND,
        &[("one", pem), ("two", "x-unused-x")],
        reply(format!("data: {sse}\n\n")).header("Content-Type", "text/event-stream"),
        &["TUlJRXZnSUJBREFO", "c2Vjb25kLWxpbmUt"],
    ));
    leaks.extend(assert_hidden(
        "surrounding whitespace trimmed by the server",
        SEND,
        &[("one", " padded-value-77\n"), ("two", "x-unused-x")],
        reply("[padded-value-77]"),
        &["padded-value-77"],
    ));
    let wrapped = STANDARD.encode(format!("user:{}", "long-Secret/value".repeat(6)));
    let lines: Vec<&str> = wrapped
        .as_bytes()
        .chunks(76)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    leaks.extend(assert_hidden(
        "wrapped base64",
        SEND,
        &[
            ("one", &"long-Secret/value".repeat(6)),
            ("two", "x-unused-x"),
        ],
        reply(lines.join("\r\n")),
        &[&lines[0][12..24], &lines[1][4..20]],
    ));
    assert_no_leaks(leaks);
}

#[test]
fn hides_secrets_cut_by_truncation() {
    let secret = "cut-Secret-0123456789-ABCDEF";
    let mut leaks = Vec::new();
    let mut body = format!("data: ok\n\ndata: {secret}").into_bytes();
    body.truncate(body.len() - 6);
    let mut cut = reply(body).header("Content-Type", "text/event-stream");
    cut.missing = 50;
    leaks.extend(assert_hidden(
        "stream dropped inside a secret",
        SEND,
        &[("one", secret), ("two", "x-unused-x")],
        cut,
        &["cut-Secret", "0123456"],
    ));
    assert_no_leaks(leaks);

    // The display limit cuts redacted text, never the secret itself.
    let server = Server::one(reply(format!(
        "{}{secret}{}",
        "a".repeat(20),
        "b".repeat(50)
    )));
    let dir = TestDir::new("limit");
    dir.write(
        "api.http",
        &SEND.replace("{{base}}", &format!("http://{}", server.addr)),
    );
    for limit in 15..60 {
        let limit = limit.to_string();
        let out = command(
            &dir.0,
            &["run", "api.http", "--json", "--body-limit", &limit],
            &[("one", secret), ("two", "x-unused-x")],
        )
        .output()
        .unwrap();
        let output = text(&out);
        assert!(output.contains("aaaa"), "{output}");
        assert!(!output.contains("cut"), "limit {limit}: {output}");
    }
}

#[test]
fn hides_secrets_in_request_parts_and_transport_errors() {
    let secret = "Sub-Secret-7Q";
    let mut leaks = Vec::new();
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let needles = ["Sub-Secret-7Q", "sub-secret-7q", "SUB-SECRET-7Q"];
    for (label, source) in [
        ("host name", "GET http://{{secret:one}}.invalid/x\n".to_string()),
        (
            "url parts",
            format!("GET http://u:{{{{secret:one}}}}@127.0.0.1:{closed}/p/{{{{secret:one}}}}?q={{{{secret:one}}}}#f\n"),
        ),
        (
            "header value, echoed as a header name",
            "GET {{base}}/x\nX-A: {{secret:one}}\n".to_string(),
        ),
        (
            "invalid header value",
            "GET {{base}}/x\nX-A: {{secret:one}}{{secret:two}}\n".to_string(),
        ),
        (
            "file name",
            "# @form-file f={{secret:one}}.txt\nPOST {{base}}/x\n".to_string(),
        ),
        (
            "json body",
            "POST {{base}}/x\nContent-Type: application/json\n\n{\"k\":\"{{secret:one}}\",\"t\":\"{{base64:me:{{secret:one}}}}\",\"u\":\"{{urlencode:{{secret:two}}}}\"}\n"
                .to_string(),
        ),
        (
            "auth",
            "# @auth basic user=me password={{secret:one}}\nGET {{base}}/x\n".to_string(),
        ),
    ] {
        leaks.extend(assert_hidden(
            label,
            &format!("# @name case\n# @assert status == 999\n{source}"),
            &[("one", secret), ("two", "line\nbreak")],
            reply(format!("me:{secret} {}", STANDARD.encode(format!("me:{secret}"))))
                .header(&format!("X-{secret}"), "1"),
            &needles,
        ));
    }
    let to_closed = format!("http://127.0.0.1:{closed}/next?token={secret}");
    for (label, target) in [
        ("redirect to closed port", to_closed.clone()),
        ("redirect loop", format!("/x?access_token={secret}")),
        ("redirect to host", format!("http://{secret}.invalid/")),
    ] {
        let mut redirect = reply("").header("Location", target);
        redirect.status = 302;
        // Not a value suzi knows from the request: it must be found in the redirect itself.
        let known = label.ends_with("host");
        leaks.extend(assert_hidden(
            label,
            if known { SEND } else { GET },
            &[("one", secret), ("two", "x-unused-x")],
            redirect,
            &needles,
        ));
    }
    assert_no_leaks(leaks);
}

#[test]
fn hides_oauth_tokens_and_cookies() {
    let token = "at-7f3-Opaque-Value";
    let refresh = "rt-9a1-Opaque-Value";
    let id_token = "it-55c-Opaque-Value";
    let routes = BTreeMap::from([
        (
            "token".to_string(),
            reply(
                json!({"access_token": token, "refresh_token": refresh, "id_token": id_token})
                    .to_string(),
            ),
        ),
        (
            "x".to_string(),
            reply(format!(
                "{token} {refresh} {id_token} client-Secret-88 cookie+value/9 cookie%2Bvalue%2F9 quoted-cookie-5"
            ))
            .header("Set-Cookie", "sid=cookie%2Bvalue%2F9; Path=/")
            .header("Set-Cookie", "q=\"quoted-cookie-5\"; Path=/"),
        ),
    ]);
    let server = Server::start(routes);
    let dir = TestDir::new("oauth");
    dir.write(
        "api.http",
        &format!(
            "# @name case\n# @assert status == 999\n# @oauth client_credentials http://{0}/token client_id=me client_secret={{{{secret:one}}}}\nGET http://{0}/x\n",
            server.addr
        ),
    );
    let mut leaks = Vec::new();
    for (surface, output) in all_surfaces(&dir, &[("one", "client-Secret-88")]) {
        for needle in [
            token,
            refresh,
            id_token,
            "client-Secret-88",
            "cookie+value/9",
            "cookie%2Bvalue",
            "quoted-cookie-5",
        ] {
            if output.contains(needle) {
                leaks.push(format!("{surface}: {needle}"));
            }
        }
    }
    assert_no_leaks(leaks);
}

/// Dummy credentials assembled at run time so secret scanners ignore this file.
fn discovered() -> Vec<(&'static str, String, String)> {
    let filler = "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW1xY2zA3bC4dE5fG6hI7jK8lM9nO0pQ1rS2tU3vW4";
    let take = |n: usize| &filler[..n];
    let digits = "123456789012";
    let mut cases: Vec<(&'static str, String, String)> = Vec::new();
    let mut vendor = |label: &'static str, parts: &[&str]| {
        let value = parts.concat();
        cases.push((label, format!("<p>key: {value} end</p>"), value));
    };
    vendor(
        "github",
        &["gh", "p_", "FAKEFakeFake0123456789abcdefgh", "3zmABh"],
    );
    vendor("aws id", &["AK", "IA", "ABCDEFGHIJKLMNOP"]);
    vendor("slack bot", &["xo", "xb-", digits, "-", take(20)]);
    vendor("slack app", &["xa", "pp-1-A", digits, "-", take(20)]);
    vendor("stripe", &["sk", "_live_", take(24)]);
    vendor("stripe restricted", &["rk", "_test_", take(24)]);
    vendor("stripe webhook", &["wh", "sec_", take(32)]);
    vendor("openai", &["sk", "-proj-", take(48)]);
    vendor("anthropic", &["sk", "-ant-api03-", take(60)]);
    vendor("google api key", &["AI", "za", take(35)]);
    vendor("google oauth secret", &["GOC", "SPX-", take(28)]);
    vendor("google access token", &["ya", "29.", take(40)]);
    vendor("gitlab", &["gl", "pat-", take(20)]);
    vendor(
        "npm",
        &["np", "m_", "FAKEFakeFake0123456789abcdefgh", "3zmABh"],
    );
    vendor("pypi", &["py", "pi-AgEI", take(60)]);
    vendor("sendgrid", &["S", "G.", take(22), ".", take(43)]);
    vendor(
        "shopify",
        &["shp", "at_", "0123456789abcdef0123456789abcdef"],
    );
    vendor(
        "digitalocean",
        &["do", "p_v1_", &"0123456789abcdef".repeat(4)],
    );
    vendor("hugging face", &["h", "f_", take(34)]);
    vendor(
        "jwt",
        &[
            "ey",
            "JhbGciOiJIUzI1NiJ9",
            ".ey",
            "JzdWIiOiIxMjMifQ.",
            take(20),
        ],
    );
    let plain = "open-Sesame-42".to_string();
    for (label, body) in [
        ("bearer", format!("Authorization: Bearer {plain}")),
        ("camel case key", format!("{{\"accessToken\":\"{plain}\"}}")),
        ("kebab case key", format!("{{\"X-Api-Key\":\"{plain}\"}}")),
        (
            "aws secret key",
            format!("{{\"SecretAccessKey\":\"{plain}\"}}"),
        ),
        (
            "array under a key",
            format!("{{\"form\":{{\"password\":[\"{plain}\"]}}}}"),
        ),
        (
            "json inside a string",
            json!({"data": json!({"client_secret": plain}).to_string()}).to_string(),
        ),
        (
            "ndjson",
            format!("{{\"id\":1}}\n{{\"api_key\":\"{plain}\"}}\n"),
        ),
        (
            "cut json",
            format!("{{\"api_key\":\"{plain}\",\"rest\":\"unterm"),
        ),
        (
            "json in html",
            format!("<script>var c = {{\"refreshToken\": \"{plain}\"}}</script>"),
        ),
        (
            "fragment",
            format!("https://a.invalid/cb#access_token={plain}&x=1"),
        ),
        (
            "url userinfo",
            format!("{{\"dsn\":\"postgres://app:{plain}@db.invalid/x\"}}"),
        ),
    ] {
        cases.push((label, body, plain.clone()));
    }
    let signature = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    cases.push((
        "presigned url",
        format!("https://b.invalid/o?X-Amz-Date=1&X-Amz-Signature={signature}"),
        signature.to_string(),
    ));
    let basic = STANDARD.encode(format!("me:{plain}"));
    cases.push((
        "basic scheme",
        format!("got header Basic {basic}"),
        basic.clone(),
    ));
    cases.push(("basic decoded", format!("Basic {basic} {plain}"), plain));
    let key_body = "TUlJRXZnSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NCS2d3";
    let pem = |sep: &str| {
        [
            "-----BEGIN RSA PRIV",
            "ATE KEY-----",
            sep,
            key_body,
            sep,
            "-----END RSA PRIV",
            "ATE KEY-----",
        ]
        .concat()
    };
    cases.push(("private key", pem("\n"), key_body.to_string()));
    cases.push((
        "private key in json",
        json!({"cert": pem("\n")}).to_string(),
        key_body.to_string(),
    ));
    cases
}

#[test]
fn hides_credentials_discovered_in_responses() {
    let mut leaks = Vec::new();
    for (label, body, credential) in discovered() {
        leaks.extend(assert_hidden(
            label,
            GET,
            &[],
            reply(body.clone()).header("X-Echo", body.replace('\n', "\\n")),
            &[&credential],
        ));
    }
    for header in [
        "Authorization",
        "X-Api-Key",
        "X-Auth-Token",
        "X-Access-Token",
        "X-CSRF-Token",
        "X-Amz-Security-Token",
    ] {
        leaks.extend(assert_hidden(
            header,
            GET,
            &[],
            reply("said open-Sesame-42").header(header, "open-Sesame-42"),
            &["open-Sesame-42"],
        ));
    }
    assert_no_leaks(leaks);
}

#[test]
fn ordinary_json_is_left_alone() {
    let body = json!({
        "id": 1234567890,
        "uuid": "123e4567-e89b-12d3-a456-426614174000",
        "uuid_hex": "123e4567e89b12d3a456426614174000",
        "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "commit": "360c88e",
        "etag": "\"33a64df551425fcc55e4d42a148795d9\"",
        "object_id": "507f1f77bcf86cd799439011",
        "ulid": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "created": "2026-01-02T03:04:05.678Z",
        "url": "https://example.com/users/42?page=2&sort=name#top",
        "email": "someone@example.com",
        "phone": "+1-202-555-0100",
        "slug": "a-basic-introduction-to-bearer-tokens",
        "text": "Basic authentication uses Bearer tokens; the token expires soon.",
        "note": "sk-learn and task-runner, ghp_ prefix, AIza prefix, https://host:8080/@user",
        "token_type": "bearer",
        "max_tokens": 4096,
        "password_required": true,
        "secret": null,
        "price": 12.5,
        "tags": ["alpha", "beta"],
        "nested": {"version": "1.2.3-beta.4+build.5", "path": "/usr/local/lib/python3.12/site-packages"}
    });
    // A ULID and other identifiers must stay readable, so the entropy rule is kept strict.
    let server = Server::one(reply(body.to_string()).header("X-Request-Id", "req-20260102-0001"));
    let dir = TestDir::new("ordinary");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    let shown: Value = serde_json::from_str(response["body"].as_str().unwrap()).unwrap();
    assert_eq!(shown, body);
    assert_eq!(response["headers"]["x-request-id"], "req-20260102-0001");
}

#[test]
fn key_name_scoring_hides_sensitive_fields_only() {
    let body = r#"{"db_password":"secret-12345","credentials":{"key":"nested-key"},"key":"nested-key","next_page_token":"next-page-cursor","token_type":"bearer","public_key":"public-key-value","password_policy":"policy-value","authorization_endpoint":"https://id.example/authorize","token_endpoint":"https://id.example/token","auth_url":"https://id.example/auth","token_url":"https://id.example/token2","items":[{"name":"DB_PASSWORD","value":"active"},{"value":"rev-secret-123","name":"DB_PASSWORD"}],"status":"active"}"#;
    let server = Server::one(
        reply(body)
            .header("X-Vault-Token", "active")
            .header("X-Request-Id", "req-12345"),
    );
    let dir = TestDir::new("key-name-scoring");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    assert_eq!(
        response["body"],
        r#"{"db_password":"***","credentials":{"key":"***"},"key":"nested-key","next_page_token":"next-page-cursor","token_type":"bearer","public_key":"public-key-value","password_policy":"policy-value","authorization_endpoint":"https://id.example/authorize","token_endpoint":"https://id.example/token","auth_url":"https://id.example/auth","token_url":"https://id.example/token2","items":[{"name":"DB_PASSWORD","value":"***"},{"value":"***","name":"DB_PASSWORD"}],"status":"active"}"#
    );
    assert_eq!(response["headers"]["x-vault-token"], "***");
    assert_eq!(response["headers"]["x-request-id"], "req-12345");
}

#[test]
fn name_value_pairs_and_nested_name_fields_are_redacted() {
    let body = r#"{"name":{"password":"nested-secret-12345"},"name":"{\"password\":\"nested-json-secret-123\"}","trunc":{"name":"DB_PASSWORD","value":"pair-value-123"}}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("name-value-pairs");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response_body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(
        !response_body.contains("nested-secret-12345"),
        "{response_body}"
    );
    assert!(
        !response_body.contains("nested-json-secret-123"),
        "{response_body}"
    );
    assert!(!response_body.contains("pair-value-123"), "{response_body}");

    let truncated = r#"{"name":"DB_PASSWORD","value":"trunc-secret-123""#;
    let server = Server::one(reply(truncated));
    let dir = TestDir::new("name-value-truncated");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response_body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(
        !response_body.contains("trunc-secret-123"),
        "{response_body}"
    );
    assert!(
        response_body.contains(r#""value":"***""#),
        "{response_body}"
    );
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    assert!(
        !fixture["body"]
            .as_str()
            .unwrap()
            .contains("trunc-secret-123")
    );
}

#[test]
fn xml_response_sensitive_elements_and_parent_attributes_hide() {
    for (body, secret) in [
        (
            "<account><password>xmlresp-secret-123</password></account>",
            "xmlresp-secret-123",
        ),
        (
            r#"<credentials><entry key="xmlattr-secret-123"/></credentials>"#,
            "xmlattr-secret-123",
        ),
    ] {
        let server = Server::one(reply(body).header("Content-Type", "application/xml"));
        let dir = TestDir::new("xml-response");
        dir.write(
            "api.http",
            &format!(
                "GET http://{}/x\nContent-Type: application/xml\n",
                server.addr
            ),
        );
        let out = command(
            &dir.0,
            &["run", "api.http", "--json", "--body-limit", "full"],
            &[],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        let response_body = document["results"][0]["response"]["body"].as_str().unwrap();
        assert!(!response_body.contains(secret), "{response_body}");
        assert!(response_body.contains("***"), "{response_body}");
    }
}

#[test]
fn response_content_types_and_formats_are_scanned() {
    for (content_type, body, secret, ordinary) in [
        (
            "application/yaml",
            "database:\n  password: yaml-resp-secret-123\n  token_type: bearer\n",
            "yaml-resp-secret-123",
            "token_type: bearer",
        ),
        (
            "text/html",
            "<form><input type=\"password\" name=\"password\" value=\"html-resp-secret-123\"><input name=\"username\" value=\"fake-user\"></form><meta name=\"csrf-token\" content=\"meta-resp-secret-123\">",
            "html-resp-secret-123",
            "value=\"fake-user\"",
        ),
        (
            "text/plain",
            "Server=db.example.invalid;Password=conn-resp-secret-123;Database=app;",
            "conn-resp-secret-123",
            "Database=app",
        ),
        (
            "application/x-ndjson",
            "{\"id\":1}\n{\"db_password\":\"ndjson-resp-secret-123\"}\n",
            "ndjson-resp-secret-123",
            "\"id\":1",
        ),
        (
            "text/ini",
            "[database]\npassword = ini-resp-secret-123\n",
            "ini-resp-secret-123",
            "[database]",
        ),
    ] {
        let server = Server::one(reply(body).header("Content-Type", content_type));
        let dir = TestDir::new("response-formats");
        dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
        let out = command(
            &dir.0,
            &["run", "api.http", "--json", "--body-limit", "full"],
            &[],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        let response_body = document["results"][0]["response"]["body"].as_str().unwrap();
        assert!(!response_body.contains(secret), "{response_body}");
        assert!(response_body.contains(ordinary), "{response_body}");
        assert!(response_body.contains("***"), "{response_body}");
    }
}

#[test]
fn key_name_scoring_applies_to_form_url_and_xml() {
    let mut findings = suzi_http::redact::Findings::new();
    let headers = BTreeMap::from([("X-Acme-Secret".to_string(), "header-secret-123".to_string())]);
    suzi_http::redact::collect_response_credentials(
        "db_password=form-secret-123&token_type=bearer https://x.invalid/?api_key=url-secret-123",
        &headers,
        &mut findings,
    );
    let redactor = suzi_http::redact::Redactor::new(findings.iter().cloned());
    let body =
        "db_password=form-secret-123&token_type=bearer https://x.invalid/?api_key=url-secret-123";
    let rendered = redactor.redact(body);
    assert!(!rendered.contains("form-secret-123"), "{rendered}");
    assert!(!rendered.contains("url-secret-123"), "{rendered}");
    assert_eq!(redactor.redact("header-secret-123"), "***");

    let mut findings = suzi_http::redact::Findings::new();
    let mut literals = std::collections::BTreeSet::new();
    let xml = "<credentials><key>xml-secret-123</key></credentials>";
    assert!(suzi_http::redact::request_has_credentials(
        "",
        &[],
        Some(xml),
        &mut findings,
        &mut literals,
    ));
    let rendered = suzi_http::redact::Redactor::new(findings.iter().cloned()).redact(xml);
    assert!(!rendered.contains("xml-secret-123"), "{rendered}");
}

#[test]
fn contextual_fields_hide_only_in_their_field_and_assertion_actuals() {
    let body = r#"{"token":"active","status":"active","errors":{"password":"required"},"message":"password is required","password":4930}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("contextual");
    dir.write(
        "api.http",
        &format!(
            "# @name contextual\n# @assert status == 200\n# @assert jsonpath $.token == nope\n# @assert jsonpath $.status == nope\n# @assert jsonpath $.password == 0\nGET http://{}/x\n",
            server.addr
        ),
    );
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let result = &document["results"][0];
    assert_eq!(
        result["response"]["body"],
        r#"{"token":"***","status":"active","errors":{"password":"***"},"message":"password is required","password":"***"}"#
    );
    let assertions = result["assertions"].as_array().unwrap();
    assert_eq!(assertions[0]["passed"], true);
    assert_eq!(assertions[1]["actual"], "***");
    assert_eq!(assertions[2]["actual"], "active");
    assert_eq!(assertions[3]["actual"], "***");

    for (surface, output) in all_surfaces(&dir, &[]) {
        for leaked in [
            r#""token":"active""#,
            r#""password":"required""#,
            "\"password\":4930",
        ] {
            assert!(
                !output.contains(leaked),
                "{surface} leaked {leaked}: {output}"
            );
        }
    }
}

#[test]
fn contextual_fields_hide_in_recorded_fixtures_and_snapshots() {
    let body = r#"{"token":"active","status":"active","errors":{"password":"required"},"message":"password is required","password":4930}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("contextual-saved");
    dir.write(
        "api.http",
        &format!(
            "# @name saved\n# @snapshot\n# @assert jsonpath $.password == 4930\nGET http://{}/x\n",
            server.addr
        ),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--update-snapshots",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let output = text(&out);
    assert!(output.contains("will replay differently"), "{output}");
    assert!(output.contains("$.password == 4930"), "{output}");

    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body: Value = serde_json::from_str(fixture["body"].as_str().unwrap()).unwrap();
    let redacted: Vec<&str> = fixture["redacted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_ne!(fixture_body["token"], "active");
    assert_ne!(fixture_body["token"], "***");
    assert!(redacted.contains(&fixture_body["token"].as_str().unwrap()));
    assert_eq!(fixture_body["status"], "active");
    assert_ne!(fixture_body["errors"]["password"], "required");
    assert!(
        redacted
            .iter()
            .any(|placeholder| fixture_body["errors"]["password"] == json!(placeholder))
    );
    assert_eq!(fixture_body["message"], "password is required");
    assert!(fixture_body["password"].is_number());
    let password_placeholder = fixture_body["password"].as_u64().unwrap().to_string();
    assert!(redacted.contains(&password_placeholder.as_str()));

    let snapshot_path = dir.0.join("api.http.snapshots/saved.json");
    let snapshot: Value =
        serde_json::from_str(&fs::read_to_string(snapshot_path).unwrap()).unwrap();
    assert_eq!(snapshot["json"]["token"], "***");
    assert_eq!(snapshot["json"]["status"], "active");
    assert_eq!(snapshot["json"]["errors"]["password"], "***");
    assert_eq!(snapshot["json"]["message"], "password is required");
    assert_eq!(snapshot["json"]["password"], "***");
}

#[test]
fn contextual_assertions_handle_numeric_and_quoted_keys() {
    let body = r#"{"123":{"password":"required"},"a\"b":{"token":"active"}}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("contextual-keys");
    dir.write(
        "api.http",
        &format!(
            "# @assert jsonpath $['123'].password == nope\n# @assert jsonpath $['a\"b'].token == nope\nGET http://{}/x\n",
            server.addr
        ),
    );
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let assertions = document["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 2);
    for assertion in assertions {
        assert_eq!(assertion["actual"], "***", "{document}");
    }
}

#[test]
fn repeated_contextual_responses_are_hidden_each_time() {
    let body = r#"{"token":"abc","password":4930}"#;
    let server = Server::one(reply(body).header("X-Api-Key", "abc123"));
    let dir = TestDir::new("contextual-repeat");
    dir.write(
        "api.http",
        &format!(
            "# @name one\nGET http://{}/x\n###\n# @name two\nGET http://{}/x\n",
            server.addr, server.addr
        ),
    );
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    for result in document["results"].as_array().unwrap() {
        assert_eq!(
            result["response"]["body"],
            r#"{"token":"***","password":"***"}"#
        );
        assert_eq!(result["response"]["headers"]["x-api-key"], "***");
    }
    assert!(!text(&out).contains(r#""token":"abc""#), "{}", text(&out));
}

#[test]
fn short_authorization_header_credentials_are_hidden() {
    let server = Server::one(reply("ok").header("Authorization", "Bearer abcdef"));
    let dir = TestDir::new("contextual-auth-header");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    for (surface, output) in all_surfaces(&dir, &[]) {
        assert!(!output.contains("abcdef"), "{surface}: {output}");
    }
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["headers"]["authorization"],
        "***"
    );
}

#[test]
fn stream_body_and_fixture_hide_contextual_fields() {
    let body = "data: {\"token\":\"abc\",\"password\":4930}\n\ndata: {\"token\":\"abc\",\"password\":4930}\n\n";
    let server = Server::one(
        reply(body)
            .header("Content-Type", "text/event-stream")
            .header("X-Api-Key", "abc123"),
    );
    let dir = TestDir::new("contextual-stream");
    dir.write(
        "api.http",
        &format!("# @name sse\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--record",
            "fixtures",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    let rendered = text(&out);
    assert!(!rendered.contains(r#""token":"abc""#), "{rendered}");
    assert!(!rendered.contains("4930"), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    let expected = r#"{"token":"***","password":"***"}"#;
    let events = response["stream"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event["data"], expected);
    }
    let sanitized_body = body
        .replace("\"token\":\"abc\"", "\"token\":\"***\"")
        .replace("\"password\":4930", "\"password\":\"***\"");
    assert_eq!(response["body"], sanitized_body);
    assert_eq!(response["headers"]["x-api-key"], "***");

    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(!fixture_body.contains("abc"), "{fixture_body}");
    assert!(!fixture_body.contains("4930"), "{fixture_body}");
    assert!(!fixture_body.contains("***"), "{fixture_body}");
    let redacted: Vec<&str> = fixture["redacted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(
        redacted
            .iter()
            .any(|placeholder| fixture_body.contains(placeholder))
    );
    let header = fixture["headers"]["x-api-key"].as_str().unwrap();
    assert_ne!(header, "abc123");
    assert!(redacted.contains(&header));
}

#[test]
fn assertion_on_parent_object_hides_contextual_actual() {
    let body = r#"{"errors":{"password":"required"},"nested":{"token":"active"}}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("contextual-parent");
    dir.write(
        "api.http",
        &format!(
            "# @assert jsonpath $.errors == nope\n# @assert jsonpath $.nested == nope\nGET http://{}/x\n",
            server.addr
        ),
    );
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let assertions = document["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 2);
    for assertion in assertions {
        assert_eq!(assertion["actual"], "***");
    }
}

#[test]
fn parallel_runs_keep_finding_metadata() {
    use suzi_http::redact::{Location, Strength};
    use suzi_http::run::{RunOptions, run_path};

    let body = r#"{"access_token":"long-secret-12345","token":"active","password":4930}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("parallel-findings");
    let file = dir.0.join("api.http");
    fs::write(
        &file,
        format!(
            "# @name one\nGET http://{}/x\n###\n# @name two\nGET http://{}/x\n",
            server.addr, server.addr
        ),
    )
    .unwrap();
    let mut options = RunOptions::new(dir.0.clone());
    options.jobs = 2;
    let output = run_path(&file, &options).unwrap();
    let global = output
        .findings
        .findings()
        .find(|finding| finding.value == "long-secret-12345")
        .expect("long finding preserved");
    assert_eq!(global.rule, "key:access_token");
    assert_eq!(global.strength, Strength::Likely);
    assert!(output.findings.contextual().iter().any(|finding| {
        finding.value == "active"
            && finding.rule == "key:token"
            && finding.location
                == Location::Json(vec![suzi_http::redact::PathStep::Key("token".to_string())])
    }));
}

#[test]
fn record_raw_keeps_exact_response_and_replay_hides_contextual_fields() {
    let body = r#"{"token":"abc","status":"active","password":"required"}"#;
    let server = Server::one(reply(body).header("X-Api-Key", "active"));
    let dir = TestDir::new("contextual-raw-record");
    dir.write(
        "api.http",
        &format!(
            "# @name raw\n# @assert status == 200\n# @assert jsonpath $.password == required\nGET http://{}/x\n",
            server.addr
        ),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--record-raw",
            "--json",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    assert_eq!(fixture["body"], body);
    assert_eq!(fixture["headers"]["x-api-key"], "active");

    let replay = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--replay",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(replay.status.code(), Some(0), "{}", text(&replay));
    let document: Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["body"],
        r#"{"token":"***","status":"active","password":"***"}"#
    );
    assert_eq!(
        document["results"][0]["response"]["headers"]["x-api-key"],
        "***"
    );
    assert!(
        !text(&replay).contains(r#""token":"abc""#),
        "{}",
        text(&replay)
    );
    assert!(
        !text(&replay).contains(r#""password":"required""#),
        "{}",
        text(&replay)
    );
}

#[test]
fn stream_read_error_and_whitespace_events_hide_contextual_fields() {
    let body = "data: {\"token\":\"abc\"}\n\n";
    let mut response = reply(body);
    response
        .headers
        .push(("Content-Type".into(), "text/event-stream".into()));
    response.missing = 100;
    let server = Server::one(response);
    let dir = TestDir::new("contextual-stream-error");
    dir.write(
        "api.http",
        &format!("# @name cut\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    assert!(
        !response["body"]
            .as_str()
            .unwrap()
            .contains(r#""token":"abc""#)
    );
    assert!(response["body"].as_str().unwrap().contains(r#""***""#));
    assert!(!text(&out).contains(r#""token":"abc""#), "{}", text(&out));

    let body = "data: {\"token\":\"abc\",\"x\":\"y";
    let mut response = reply(body);
    response
        .headers
        .push(("Content-Type".into(), "text/event-stream".into()));
    response.missing = 100;
    let server = Server::one(response);
    let dir = TestDir::new("contextual-stream-cut");
    dir.write(
        "api.http",
        &format!("# @name cut\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains(r#""token":"abc""#), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains(r#""token":"abc""#), "{body}");
    assert!(body.contains(r#""***""#), "{body}");

    let body = "data: {\"password\":\n   \ndata: \"abc\"}\n\n";
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("contextual-stream-whitespace");
    dir.write(
        "api.http",
        &format!("# @name ws\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    let rendered = text(&out);
    assert!(!rendered.contains("abc"), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    assert!(!response["body"].as_str().unwrap().contains("abc"));
    assert!(response["body"].as_str().unwrap().contains(r#""***""#));
}

#[test]
fn short_secret_keeps_numeric_contextual_fixture_json_valid() {
    let server = Server::one(reply(r#"{"password":4930}"#));
    let dir = TestDir::new("contextual-short-secret-fixture");
    dir.write(
        "api.http",
        &format!("GET http://{}/x?k={{{{secret:ONE}}}}\n", server.addr),
    );
    let out = command(
        &dir.0,
        &["run", "api.http", "--record", "fixtures", "--json"],
        &[("ONE", "1")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body: Value = serde_json::from_str(fixture["body"].as_str().unwrap()).unwrap();
    assert_eq!(fixture_body["password"], "***");
    assert!(fixture["redacted"].to_string().contains("***"));
}

#[test]
fn duplicate_contextual_keys_are_hidden_and_keep_fixture_json_valid() {
    for (body, expected_body, min_redacted) in [
        (
            r#"{"password":4930,"password":"active"}"#,
            r#"{"password":"***","password":"***"}"#,
            2,
        ),
        (
            r#"{"password":"active","password":4930}"#,
            r#"{"password":"***","password":"***"}"#,
            2,
        ),
        (
            r#"{"password":4930,"password":4930}"#,
            r#"{"password":"***","password":"***"}"#,
            1,
        ),
    ] {
        let server = Server::one(reply(body));
        let dir = TestDir::new("contextual-duplicate-keys");
        dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
        let out = command(
            &dir.0,
            &[
                "run",
                "api.http",
                "--record",
                "fixtures",
                "--json",
                "--body-limit",
                "full",
            ],
            &[],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(document["results"][0]["response"]["body"], expected_body);
        let fixture_path = fs::read_dir(dir.0.join("fixtures"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let fixture: Value =
            serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
        let fixture_body = fixture["body"].as_str().unwrap();
        serde_json::from_str::<Value>(fixture_body).expect("duplicate-key fixture is valid JSON");
        assert!(!fixture_body.contains("4930"), "{fixture_body}");
        assert!(!fixture_body.contains("active"), "{fixture_body}");
        assert!(
            fixture["redacted"].as_array().unwrap().len() >= min_redacted,
            "{fixture_body}"
        );
    }
}

#[test]
fn snapshot_diff_hides_removed_sensitive_fields() {
    let server = Server::one(reply(r#"{"status":"active"}"#));
    let dir = TestDir::new("contextual-removed-old-snapshot");
    dir.write(
        "api.http",
        &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
    );
    fs::create_dir_all(dir.0.join("api.http.snapshots")).unwrap();
    fs::write(
        dir.0.join("api.http.snapshots/saved.json"),
        json!({
            "suzi_snapshot": 1,
            "status": 200,
            "json": {"password": "old-contextual", "status": "active"}
        })
        .to_string(),
    )
    .unwrap();
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let output = text(&out);
    assert!(!output.contains("old-contextual"), "{output}");
    assert!(output.contains("***"), "{output}");
}

#[test]
fn fixture_placeholders_follow_values_for_repeated_sensitive_keys() {
    for (body, expected_len, same) in [
        (
            r#"{"password":"long-secret-12345","password":"short"}"#,
            2,
            None,
        ),
        (
            r#"{"password":"short","password":"long-secret-12345"}"#,
            2,
            None,
        ),
        (
            r#"{"password":"foo","password":"bar","password":"foo"}"#,
            3,
            Some((0, 2)),
        ),
        (r#"{"password":"001","password":1}"#, 2, None),
        (
            r#"{"password":9007199254740992,"password":9007199254740993}"#,
            2,
            None,
        ),
        (r#"{"password":"1.0","password":1}"#, 2, None),
        (r#"{"password":"1e3","password":1000}"#, 2, None),
    ] {
        let server = Server::one(reply(body));
        let dir = TestDir::new("contextual-placeholder-values");
        dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
        let out = command(
            &dir.0,
            &[
                "run",
                "api.http",
                "--record",
                "fixtures",
                "--json",
                "--body-limit",
                "full",
            ],
            &[],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let fixture_path = fs::read_dir(dir.0.join("fixtures"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let fixture: Value =
            serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
        let fixture_body = fixture["body"].as_str().unwrap();
        serde_json::from_str::<Value>(fixture_body).expect("fixture body is valid JSON");
        for original in ["long-secret-12345", "short", "foo", "bar"] {
            assert!(
                !fixture_body.contains(&format!("\"{original}\"")),
                "{fixture_body}"
            );
        }
        let values = key_values(fixture_body, "password");
        assert_eq!(values.len(), expected_len, "{fixture_body}");
        assert_ne!(values[0], values[1], "{fixture_body}");
        if let Some((first, third)) = same {
            assert_eq!(values[first], values[third], "{fixture_body}");
        }
        let redacted: Vec<&str> = fixture["redacted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        for value in &values {
            assert!(redacted.contains(&value.as_str()), "{fixture_body}");
        }
    }
}

#[test]
fn snapshot_diff_hides_old_contextual_values() {
    let server = Server::one(reply(r#"{"password":"required","status":"active"}"#));
    let dir = TestDir::new("contextual-old-snapshot");
    dir.write(
        "api.http",
        &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
    );
    fs::create_dir_all(dir.0.join("api.http.snapshots")).unwrap();
    fs::write(
        dir.0.join("api.http.snapshots/saved.json"),
        json!({
            "suzi_snapshot": 1,
            "status": 200,
            "json": {"password": "old-contextual", "status": "active"}
        })
        .to_string(),
    )
    .unwrap();
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let output = text(&out);
    assert!(!output.contains("old-contextual"), "{output}");
    assert!(!output.contains("required"), "{output}");
    assert!(output.contains("***"), "{output}");
}

#[test]
fn stream_short_sensitive_value_keeps_ordinary_word_readable() {
    let body = "data: {\"token\":\"active\",\"status\":\"active\"}\n\n";
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("contextual-stream-word");
    dir.write(
        "api.http",
        &format!("# @name sse\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--record",
            "fixtures",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    assert_eq!(
        response["body"],
        "data: {\"token\":\"***\",\"status\":\"active\"}\n\n"
    );
    assert_eq!(
        response["stream"]["events"][0]["data"],
        r#"{"token":"***","status":"active"}"#
    );
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(
        fixture_body.contains(r#""status":"active""#),
        "{fixture_body}"
    );
    assert!(
        !fixture_body.contains(r#""token":"active""#),
        "{fixture_body}"
    );
    let redacted = fixture["redacted"].to_string();
    assert!(!redacted.contains("active"), "{redacted}");
}

#[test]
fn stream_holds_secret_split_across_events() {
    let secret = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
    let (first, rest) = secret.split_at(16);
    let dir = TestDir::new("stream-split-secret");
    for (content_type, body) in [
        (
            "text/event-stream",
            format!("data: before {first}\n\ndata: {rest} after\n\n"),
        ),
        (
            "application/x-ndjson",
            format!("before {first}\n{rest} after\n"),
        ),
    ] {
        let server = Server::one(reply(body).header("Content-Type", content_type));
        dir.write(
            "api.http",
            &format!("POST http://{}/x\n\n{{{{secret:one}}}}\n", server.addr),
        );
        let out = command(
            &dir.0,
            &[
                "run",
                "api.http",
                "--stream",
                "--json",
                "--body-limit",
                "full",
            ],
            &[("one", secret), ("two", "x-unused-x")],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let rendered = text(&out);
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(!rendered.contains(first), "{rendered}");
        assert!(!rendered.contains(rest), "{rendered}");
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        let body = document["results"][0]["response"]["body"].as_str().unwrap();
        assert!(!body.contains(secret), "{body}");
        assert!(!body.contains(first), "{body}");
        assert!(!body.contains(rest), "{body}");
        let events = document["results"][0]["response"]["stream"]["events"]
            .as_array()
            .unwrap();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(
            !events[0]["data"].as_str().unwrap().contains(first),
            "{events:?}"
        );
        assert!(
            events[1]["data"].as_str().unwrap().contains("***"),
            "{events:?}"
        );
        assert!(
            events[1]["data"].as_str().unwrap().contains("after"),
            "{events:?}"
        );
    }

    let base64 = STANDARD.encode(secret);
    let (b64_first, b64_rest) = base64.split_at(22);
    let server = Server::one(
        reply(format!(
            "data: before {b64_first}\n\ndata: {b64_rest} after\n\n"
        ))
        .header("Content-Type", "text/event-stream"),
    );
    dir.write(
        "api.http",
        &format!("POST http://{}/x\n\n{{{{secret:one}}}}\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[("one", secret), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains(base64.as_str()), "{body}");
    assert!(!body.contains(b64_first), "{body}");
    assert!(!body.contains(b64_rest), "{body}");
    let events = document["results"][0]["response"]["stream"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    for event in events {
        let data = event["data"].as_str().unwrap();
        assert!(!data.contains(base64.as_str()), "{data}");
        assert!(!data.contains(b64_first), "{data}");
        assert!(!data.contains(b64_rest), "{data}");
    }

    let short_server =
        Server::one(reply("data: ab\n\ndata: cd\n\n").header("Content-Type", "text/event-stream"));
    dir.write(
        "api.http",
        &format!(
            "POST http://{}/x\n\n{{{{secret:one}}}}\n",
            short_server.addr
        ),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[("one", "abcd"), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains("abcd"), "{body}");
    assert!(!body.contains("ab"), "{body}");
    assert!(!body.contains("cd"), "{body}");
    let events = document["results"][0]["response"]["stream"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(
        !events
            .iter()
            .any(|event| { event["data"].as_str().unwrap().contains("abcd") })
    );

    let unicode_secret = "ééééé";
    let unicode_server =
        Server::one(reply("data: pre éé\n\n").header("Content-Type", "text/event-stream"));
    dir.write(
        "api.http",
        &format!(
            "POST http://{}/x\n\n{{{{secret:one}}}}\n",
            unicode_server.addr
        ),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[("one", unicode_secret), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let events = document["results"][0]["response"]["stream"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["index"], 1);
    let data = events[0]["data"].as_str().unwrap();
    assert!(data.contains("***"), "{data}");
    assert!(!data.contains("éé"), "{data}");

    let eof_secret = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
    let eof_first = &eof_secret[..20];
    let eof_server = Server::one(
        reply(format!("data: pre {eof_first}\n\n")).header("Content-Type", "text/event-stream"),
    );
    dir.write(
        "api.http",
        &format!("POST http://{}/x\n\n{{{{secret:one}}}}\n", eof_server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[("one", eof_secret), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let events = document["results"][0]["response"]["stream"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["index"], 1);
    let data = events[0]["data"].as_str().unwrap();
    assert!(data.starts_with("pre "), "{data}");
    assert!(data.ends_with("***"), "{data}");
    assert!(!data.contains(eof_first), "{data}");
}

#[test]
fn stream_releases_non_continuing_tail_and_handles_double_percent_splits() {
    let secret = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
    let dir = TestDir::new("stream-tail-release");
    let ordinary = Server::one(
        reply("data: endZ\n\ndata: hello\n\n").header("Content-Type", "text/event-stream"),
    );
    dir.write(
        "api.http",
        &format!("POST http://{}/x\n\n{{{{secret:one}}}}\n", ordinary.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[("one", secret), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(body.contains("endZ"), "{body}");
    assert!(body.contains("hello"), "{body}");
    let events = document["results"][0]["response"]["stream"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["data"], "endZ");
    assert_eq!(events[1]["data"], "hello");

    let special = "Zx9/Kq2+Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
    let encoded = special.replace('/', "%252F").replace('+', "%252B");
    let (first, rest) = encoded.split_at(encoded.len() / 2);
    let server = Server::one(
        reply(format!("data: pre {first}\n\ndata: {rest} post\n\n"))
            .header("Content-Type", "text/event-stream"),
    );
    dir.write(
        "api.http",
        &format!("POST http://{}/x\n\n{{{{secret:one}}}}\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[("one", special), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains(first), "{rendered}");
    assert!(!rendered.contains(rest), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains(first), "{body}");
    assert!(!body.contains(rest), "{body}");

    let long = "Ab3dE5fG7hI9jK1lM2nO4pQ6".repeat(200);
    let (long_first, long_rest) = long.split_at(long.len() / 2);
    let long_server = Server::one(
        reply(format!(
            "data: pre {long_first}\n\ndata: {long_rest} post\n\n"
        ))
        .header("Content-Type", "text/event-stream"),
    );
    dir.write(
        "api.http",
        &format!("POST http://{}/x\n\n{{{{secret:one}}}}\n", long_server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[("one", &long), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains(long_first), "{rendered}");
    assert!(!rendered.contains(long_rest), "{rendered}");
}

#[test]
fn stream_holds_unicode_capped_lowercase_percent_and_colonless_sse_splits() {
    let dir = TestDir::new("stream-split-round3");
    let run_stream = |body: String, secret: &str| -> (String, Value) {
        let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
        dir.write(
            "api.http",
            &format!("POST http://{}/x\n\n{{{{secret:one}}}}\n", server.addr),
        );
        let out = command(
            &dir.0,
            &[
                "run",
                "api.http",
                "--stream",
                "--json",
                "--body-limit",
                "full",
            ],
            &[("one", secret), ("two", "x-unused-x")],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let rendered = text(&out);
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        (rendered, document)
    };

    let (rendered, document) = run_stream(
        "data: pre caf\\u00\n\ndata: e9 x post\n\n".to_string(),
        "café",
    );
    assert!(!rendered.contains("caf"), "unicode escape secret leaked");
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body, "data: pre \n\ndata: *** x post\n\n");
    let events = document["results"][0]["response"]["stream"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["data"], "pre ");
    assert_eq!(events[1]["data"], "*** x post");

    let (rendered, document) = run_stream(
        "data: pre \\u0073e\n\ndata: cret x post\n\n".to_string(),
        "secret",
    );
    assert!(!rendered.contains("secret"), "ascii unicode escape leaked");
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body, "data: pre \n\ndata: *** x post\n\n");

    let (rendered, document) =
        run_stream("data: pre a%2\n\ndata: bb x post\n\n".to_string(), "a+b");
    assert!(
        !rendered.contains("a%2bb"),
        "lowercase percent secret leaked"
    );
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body, "data: pre \n\ndata: *** x post\n\n");

    let long = "Ab3dE5fG7hI9jK1lM2nO4pQ6".repeat(200);
    let (rendered, document) = run_stream(format!("data: pre {}\n\n", &long[..4096]), &long);
    assert!(!rendered.contains(&long[..4096]), "capped secret leaked");
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body, "data: pre ***\n\n");

    let (first, rest) = long.split_at(3000);
    let (middle, remaining) = rest.split_at(1096);
    let (rendered, document) =
        run_stream(format!("data: pre {first}\n\ndata: {middle}\n\n"), &long);
    assert!(!rendered.contains(first), "capped split secret leaked");
    assert!(!rendered.contains(middle), "capped split secret leaked");
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body, "data: pre \n\ndata: ***\n\n");

    let (rendered, document) = run_stream(
        format!("data: pre {first}\n\ndata: {middle}\n\ndata: {remaining} post\n\n"),
        &long,
    );
    assert!(!rendered.contains(first), "capped complete secret leaked");
    assert!(!rendered.contains(middle), "capped complete secret leaked");
    assert!(
        !rendered.contains(remaining),
        "capped complete secret leaked"
    );
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body, "data: pre \n\ndata: \n\ndata: *** post\n\n");

    let secret = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
    let (first, rest) = secret.split_at(16);
    let (rendered, document) = run_stream(
        format!("data\n\ndata: pre {first}\n\ndata: {rest} post\n\n"),
        secret,
    );
    assert!(!rendered.contains(secret), "colonless sse secret leaked");
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body, "data: \n\ndata: pre \n\ndata: *** post\n\n");
    let events = document["results"][0]["response"]["stream"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["data"], "");
    assert_eq!(events[1]["data"], "pre ");
    assert_eq!(events[2]["data"], "*** post");
}

#[test]
fn truncated_stream_sensitive_array_is_hidden() {
    let body = r#"data: {"password":["required"]"#;
    let mut response = reply(body);
    response
        .headers
        .push(("Content-Type".into(), "text/event-stream".into()));
    response.missing = 100;
    let server = Server::one(response);
    let dir = TestDir::new("contextual-array-cut");
    dir.write(
        "api.http",
        &format!("# @name cut\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains("required"), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains("required"), "{body}");
    assert!(body.contains("***"), "{body}");
}

#[test]
fn buffered_streaming_bodies_scan_events_and_sse_lines() {
    let token = concat!(
        "ghp_FA", "KEFake", "Fake01", "234567", "89abcd", "efgh3z", "mABh"
    );
    let sse = format!(
        ": {token}\n\ndata: {{\"token\":\"active\",\"apikey\":\"{token}\",\"status\":\"active\"}}\n\n"
    );
    let server = Server::one(reply(sse.clone()).header("Content-Type", "text/event-stream"));
    for stream in [false, true] {
        let dir = TestDir::new("buffered-sse");
        dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
        let mut args = vec!["run", "api.http", "--json", "--body-limit", "full"];
        if stream {
            args.push("--stream");
        }
        let out = command(&dir.0, &args, &[]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let rendered = text(&out);
        assert!(!rendered.contains(token), "stream={stream} {rendered}");
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        let response_body = document["results"][0]["response"]["body"].as_str().unwrap();
        assert!(!response_body.contains(token), "{response_body}");
        assert!(
            !response_body.contains(r#""token":"active""#),
            "{response_body}"
        );
        assert!(
            response_body.contains(r#""token":"***""#),
            "{response_body}"
        );
        assert!(
            response_body.contains(r#""status":"active""#),
            "{response_body}"
        );
    }

    let ndjson = format!(
        "{{\"token\":\"active\",\"apikey\":\"{token}\",\"status\":\"active\"}}\n{{\"token\":\"other\",\"status\":\"active\"}}\n"
    );
    let server = Server::one(reply(ndjson).header("Content-Type", "application/x-ndjson"));
    let dir = TestDir::new("buffered-ndjson");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains(token), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains(token), "{body}");
    assert!(!body.contains(r#""token":"active""#), "{body}");
    assert!(!body.contains(r#""token":"other""#), "{body}");
    assert_eq!(body.matches(r#""status":"active""#).count(), 2, "{body}");
}

#[test]
fn raw_stream_fixture_replay_hides_tokens_and_contextual_fields() {
    let token = concat!(
        "ghp_FA", "KEFake", "Fake01", "234567", "89abcd", "efgh3z", "mABh"
    );
    let body = format!(
        ": {token}\n\nevent: ping\ndata: {{\"token\":\"active\",\"apikey\":\"{token}\",\"status\":\"active\"}}\n\n"
    );
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("raw-sse-replay");
    dir.write(
        "api.http",
        &format!("# @name raw\nGET http://{}/x\n", server.addr),
    );
    let record = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--record-raw",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(record.status.code(), Some(0), "{}", text(&record));
    let replay = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--replay",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(replay.status.code(), Some(0), "{}", text(&replay));
    let rendered = text(&replay);
    assert!(!rendered.contains(token), "{rendered}");
    let document: Value = serde_json::from_slice(&replay.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains(token), "{body}");
    assert!(!body.contains(r#""token":"active""#), "{body}");
    assert!(body.contains(r#""token":"***""#), "{body}");
    assert!(body.contains(r#""status":"active""#), "{body}");
}

#[test]
fn padded_contextual_values_hide_in_json_and_truncated_streams() {
    let body = r#"{"token":" active ","status":"active","password":" 4930 "}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("contextual-padded");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains(r#""token":" active ""#), "{rendered}");
    assert!(!rendered.contains(r#""password":" 4930 ""#), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["body"],
        r#"{"token":"***","status":"active","password":"***"}"#
    );
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body: Value = serde_json::from_str(fixture["body"].as_str().unwrap()).unwrap();
    assert_ne!(fixture_body["token"], " active ");
    assert_ne!(fixture_body["token"], "***");
    assert_eq!(fixture_body["status"], "active");
    assert_ne!(fixture_body["password"], " 4930 ");
    assert_ne!(fixture_body["password"], "***");
    let redacted: Vec<&str> = fixture["redacted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(redacted.contains(&fixture_body["token"].as_str().unwrap()));
    assert!(redacted.contains(&fixture_body["password"].as_str().unwrap()));

    let body = r#"data: {"token":" active ""#;
    let mut response = reply(body);
    response
        .headers
        .push(("Content-Type".into(), "text/event-stream".into()));
    response.missing = 100;
    let server = Server::one(response);
    let dir = TestDir::new("contextual-padded-cut");
    dir.write(
        "api.http",
        &format!("# @name cut\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains("active"), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains("active"), "{body}");
    assert!(body.contains(r#""***""#), "{body}");
}

#[test]
fn malformed_and_out_of_range_json_keeps_contextual_fields_hidden() {
    let body = r#"{"token":"abc","n":1e400,"status":"active"}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("malformed-json");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains(r#""token":"abc""#), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["body"],
        r#"{"token":"***","n":1e400,"status":"active"}"#
    );

    let body = r#"{"token":"available" "password":"available"}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("malformed-shared-value");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains("available"), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["body"],
        r#"{"token":"***" "password":"***"}"#
    );

    let body = "data: {\"token\":\"abc\",\"status\":\"active\"\n\n";
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("malformed-event");
    dir.write(
        "api.http",
        &format!("# @name bad\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains(r#""token":"abc""#), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    let event = response["stream"]["events"][0]["data"].as_str().unwrap();
    assert_eq!(event, r#"{"token":"***","status":"active""#);
    assert_eq!(
        response["body"],
        "data: {\"token\":\"***\",\"status\":\"active\"\n\n"
    );
}

#[test]
fn malformed_json_missing_separators_cover_all_sensitive_fields() {
    for (body, expected_body, secrets) in [
        (
            r#"{"token":"available" "token":"available"}"#,
            r#"{"token":"***" "token":"***"}"#,
            &["available"][..],
        ),
        (
            r#"{"token":"available" "password":"available"}"#,
            r#"{"token":"***" "password":"***"}"#,
            &["available"][..],
        ),
        (
            r#"{"token":"abc" "password":"xyz"}"#,
            r#"{"token":"***" "password":"***"}"#,
            &["abc", "xyz"][..],
        ),
        (
            r#"{"password":4930 "token":5678}"#,
            r#"{"password":"***" "token":"***"}"#,
            &["4930", "5678"][..],
        ),
        (
            r#"{"items":[1,2,],"password":"abc"}"#,
            r#"{"items":[1,2,],"password":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"{"a": ,"password":"abc"}"#,
            r#"{"a": ,"password":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"{"a":1,,"password":"abc"}"#,
            r#"{"a":1,,"password":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"{"a":1}
{"token":"abc"}"#,
            r#"{"a":1}
{"token":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"{"a":"1":,"token":"abc"}"#,
            r#"{"a":"1":,"token":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"{"a":"1" /* c */,"token":"abc"}"#,
            r#"{"a":"1" /* c */,"token":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"[{"password":"aaa"} x {"password":"bbb"}]"#,
            r#"[{"password":"***"} x {"password":"***"}]"#,
            &["aaa", "bbb"][..],
        ),
        (
            r#"[{"password":"aaa"} /* c */ {"password":"bbb"}]"#,
            r#"[{"password":"***"} /* c */ {"password":"***"}]"#,
            &["aaa", "bbb"][..],
        ),
        (
            r#"{"a":1, /* c */ "password":4930}"#,
            r#"{"a":1, /* c */ "password":"***"}"#,
            &["4930"][..],
        ),
        (
            r#"{/* c */ "password":4930}"#,
            r#"{/* c */ "password":"***"}"#,
            &["4930"][..],
        ),
        (
            r#"{"a":1 /* c */ "password":4930}"#,
            r#"{"a":1 /* c */ "password":"***"}"#,
            &["4930"][..],
        ),
        (
            r#"{"a":1, /* c */ "password":"abc"}"#,
            r#"{"a":1, /* c */ "password":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"{"password": /* c */ 4930}"#,
            r#"{"password": /* c */ "***"}"#,
            &["4930"][..],
        ),
        (
            "{\"password\": // c\n4930}",
            "{\"password\": // c\n\"***\"}",
            &["4930"][..],
        ),
        (
            r#"/* c */ {"password":4930}"#,
            r#"/* c */ {"password":"***"}"#,
            &["4930"][..],
        ),
        (
            "// c\n{\"password\":\"abc\"}",
            "// c\n{\"password\":\"***\"}",
            &["abc"][..],
        ),
        (
            r#"{"password":[/* c */ 4930]}"#,
            r#"{"password":[/* c */ "***"]}"#,
            &["4930"][..],
        ),
        (
            r#"{"password" /* c */ : "open-Sesame-42"}"#,
            r#"{"password" /* c */ : "***"}"#,
            &["open-Sesame-42"][..],
        ),
        (
            r#"{"password" /* c */ : 4930}"#,
            r#"{"password" /* c */ : "***"}"#,
            &["4930"][..],
        ),
        (
            r#"{"a":1 /* } */, "password": 4930}"#,
            r#"{"a":1 /* } */, "password": "***"}"#,
            &["4930"][..],
        ),
        (
            r#"{"token":[4930 /* c */, 5]}"#,
            r#"{"token":["***" /* c */, "***"]}"#,
            &["4930"][..],
        ),
        (
            r#"{"a\q":1,"password":"abc"}"#,
            r#"{"a\q":1,"password":"***"}"#,
            &["abc"][..],
        ),
        (
            r#"{"a\ud800":1,"password":4930}"#,
            r#"{"a\ud800":1,"password":"***"}"#,
            &["4930"][..],
        ),
        (
            r#"{"password":"abc\q"}"#,
            r#"{"password":"***"}"#,
            &[r#"abc\q"#][..],
        ),
        (
            "{\"password\":\"a\nbc\"}",
            r#"{"password":"***"}"#,
            &["a\nbc"][..],
        ),
        (
            r#"{"password" "oldpw","status":"active"}"#,
            r#"{"password" "***","status":"active"}"#,
            &["oldpw"][..],
        ),
        (
            r#"{"password" 4930,"status":"active"}"#,
            r#"{"password" "***","status":"active"}"#,
            &["4930"][..],
        ),
        (
            r#"{"password"/*c*/"oldpw"}"#,
            r#"{"password"/*c*/"***"}"#,
            &["oldpw"][..],
        ),
    ] {
        let server = Server::one(reply(body));
        let dir = TestDir::new("malformed-separators");
        dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
        let out = command(
            &dir.0,
            &[
                "run",
                "api.http",
                "--record",
                "fixtures",
                "--json",
                "--body-limit",
                "full",
            ],
            &[],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{body}: {}", text(&out));
        let rendered = text(&out);
        for secret in secrets {
            assert!(
                !rendered.contains(secret),
                "rendered output leaked a malformed-field secret"
            );
        }
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            document["results"][0]["response"]["body"], expected_body,
            "{body}"
        );
        let fixture_path = fs::read_dir(dir.0.join("fixtures"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let fixture: Value =
            serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
        let fixture_body = fixture["body"].as_str().unwrap();
        for secret in secrets {
            assert!(
                !fixture_body.contains(secret),
                "fixture body leaked a malformed-field secret"
            );
        }
        assert!(
            !fixture["redacted"].as_array().unwrap().is_empty(),
            "{body}: {fixture}"
        );
    }
}

#[test]
fn malformed_stream_contextual_words_stay_field_scoped() {
    let body = "data: {\"token\":\"active\" \"status\":\"active\"}\n\ndata: {\"token\":\"active\" \"status\":\"active\"}\n\n";
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("malformed-stream-word");
    dir.write(
        "api.http",
        &format!("# @name sse\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    let response_body = response["body"].as_str().unwrap();
    assert_eq!(response_body.matches(r#""status":"active""#).count(), 2);
    assert_eq!(response_body.matches(r#""token":"***""#).count(), 2);
    let events = response["stream"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event["data"], r#"{"token":"***" "status":"active"}"#);
    }
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert_eq!(fixture_body.matches(r#""status":"active""#).count(), 2);
    assert!(
        !fixture_body.contains(r#""token":"active""#),
        "{fixture_body}"
    );
    assert!(!fixture["redacted"].to_string().contains("active"));

    let body = r#"{"token":"active" "token":"active","status":"active"}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("malformed-duplicate-word");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["body"],
        r#"{"token":"***" "token":"***","status":"active"}"#
    );
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(
        fixture_body.contains(r#""status":"active""#),
        "{fixture_body}"
    );
    assert!(
        !fixture_body.contains(r#""token":"active""#),
        "{fixture_body}"
    );
    assert!(!fixture["redacted"].to_string().contains("active"));
}

#[test]
fn fixture_placeholders_never_repeat_original_values() {
    let body = r#"{"password":1001,"token":"active"}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("fixture-placeholder-original");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(!fixture_body.contains("1001"), "{fixture_body}");
    let parsed: Value = serde_json::from_str(fixture_body).unwrap();
    assert_ne!(parsed["password"], 1001);
    assert!(!fixture["redacted"].as_array().unwrap().is_empty());
}

#[test]
fn fixture_placeholders_reserve_values_across_recordings() {
    let server = Server::start(BTreeMap::from([
        ("one".to_string(), reply(r#"{"token":1001}"#)),
        (
            "two".to_string(),
            reply(r#"{"token":1001,"password":1002}"#),
        ),
    ]));
    let dir = TestDir::new("fixture-reserved-multi");
    dir.write(
        "api.http",
        &format!(
            "# @name one\nGET http://{}/one\n###\n# @name two\nGET http://{}/two\n",
            server.addr, server.addr
        ),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let mut fixtures = 0;
    for entry in fs::read_dir(dir.0.join("fixtures")).unwrap() {
        let fixture: Value =
            serde_json::from_str(&fs::read_to_string(entry.unwrap().path()).unwrap()).unwrap();
        let body = fixture["body"].as_str().unwrap();
        assert!(!body.contains("1001"), "{body}");
        assert!(!body.contains("1002"), "{body}");
        assert!(!fixture["redacted"].as_array().unwrap().is_empty());
        fixtures += 1;
    }
    assert_eq!(fixtures, 2);
}

#[test]
fn sse_comments_and_fields_hide_contextual_values() {
    for (body, expected_body, secret) in [
        (
            ": {\"token\":\"abc\"}\n\ndata: {\"status\":\"ok\"}\n\n",
            ": {\"token\":\"***\"}\n\ndata: {\"status\":\"ok\"}\n\n",
            "abc",
        ),
        (
            "event: {\"token\":4930}\n\n",
            "event: {\"token\":\"***\"}\n\n",
            "4930",
        ),
        (
            "foo: {\"token\":4930}\n\n",
            "foo: {\"token\":\"***\"}\n\n",
            "4930",
        ),
    ] {
        let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
        let dir = TestDir::new("sse-comment-field");
        dir.write(
            "api.http",
            &format!("# @name sse\nGET http://{}/x\n", server.addr),
        );
        let out = command(
            &dir.0,
            &[
                "run",
                "api.http",
                "--record",
                "fixtures",
                "--json",
                "--body-limit",
                "full",
            ],
            &[],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let rendered = text(&out);
        assert!(!rendered.contains(secret), "{rendered}");
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(document["results"][0]["response"]["body"], expected_body);
        let fixture_path = fs::read_dir(dir.0.join("fixtures"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let fixture: Value =
            serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
        let fixture_body = fixture["body"].as_str().unwrap();
        assert!(!fixture_body.contains(secret), "{fixture_body}");
        assert!(!fixture["redacted"].as_array().unwrap().is_empty());
    }
}

#[test]
fn snapshot_diff_hides_values_under_already_redacted_keys() {
    let server = Server::one(reply(r#"{"password":"newpw"}"#));
    let dir = TestDir::new("snapshot-redacted-key");
    dir.write(
        "api.http",
        &format!(
            "# @name saved\n# @snapshot\nGET http://{}/x\nX-Pass: {{{{secret:PASS}}}}\n",
            server.addr
        ),
    );
    fs::create_dir_all(dir.0.join("api.http.snapshots")).unwrap();
    fs::write(
        dir.0.join("api.http.snapshots/saved.json"),
        json!({
            "suzi_snapshot": 1,
            "status": 200,
            "json": {"***word": "oldpw", "***extra": "gone"}
        })
        .to_string(),
    )
    .unwrap();
    let out = command(&dir.0, &["run", "api.http", "--json"], &[("PASS", "pass")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let output = text(&out);
    assert!(!output.contains("oldpw"), "{output}");
    assert!(!output.contains("gone"), "{output}");
}

#[test]
fn snapshot_diff_pairs_redacted_keys_with_sensitive_fields() {
    let server = Server::one(reply(r#"{"keyword":"foo","password":"newpw"}"#));
    let dir = TestDir::new("snapshot-redacted-key-pair");
    dir.write(
        "api.http",
        &format!(
            "# @name saved\n# @snapshot\nGET http://{}/x\nX-Pass: {{{{secret:PASS}}}}\n",
            server.addr
        ),
    );
    fs::create_dir_all(dir.0.join("api.http.snapshots")).unwrap();
    fs::write(
        dir.0.join("api.http.snapshots/saved.json"),
        json!({
            "suzi_snapshot": 1,
            "status": 200,
            "json": {"***word": "oldpw"}
        })
        .to_string(),
    )
    .unwrap();
    let out = command(&dir.0, &["run", "api.http", "--json"], &[("PASS", "pass")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let output = text(&out);
    assert!(!output.contains("oldpw"), "{output}");
    assert!(!output.contains("~ $.keyword"), "{output}");
    assert!(output.contains("+ $.keyword:"), "{output}");
}

#[test]
fn text_snapshot_hides_contextual_value_when_secret_in_key() {
    let server = Server::one(reply(r#"log {"password":"oldpw"}"#));
    let dir = TestDir::new("snapshot-secret-key-text");
    let source = |addr: std::net::SocketAddr| {
        format!("# @name saved\n# @snapshot\nGET http://{addr}/x\nX-Pass: {{{{secret:PASS}}}}\n")
    };
    dir.write("api.http", &source(server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--update-snapshots", "--json"],
        &[("PASS", "pass")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let snapshot_path = dir.0.join("api.http.snapshots/saved.json");
    let snapshot_text = fs::read_to_string(&snapshot_path).unwrap();
    assert!(!snapshot_text.contains("oldpw"), "{snapshot_text}");
    assert!(snapshot_text.contains("***"), "{snapshot_text}");
    let snapshot: Value = serde_json::from_str(&snapshot_text).unwrap();
    assert!(snapshot["text"][0].as_str().unwrap().contains("***word"));

    let server = Server::one(reply(r#"log2 {"password":"newpw"}"#));
    dir.write("api.http", &source(server.addr));
    let out = command(&dir.0, &["run", "api.http", "--json"], &[("PASS", "pass")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let actual = document["results"][0]["assertions"][0]["actual"]
        .as_str()
        .unwrap();
    assert!(!actual.contains("oldpw"), "{actual}");
    assert!(!actual.contains("newpw"), "{actual}");
    assert!(actual.contains("***"), "{actual}");
}

#[test]
fn snapshots_detect_changes_in_booleans_and_nested_arrays() {
    for (first, second, value_path) in [
        (r#"{"token":true}"#, r#"{"token":false}"#, "$.token"),
        (
            r#"{"password":[["abc"]]}"#,
            r#"{"password":[["xyz"]]}"#,
            "$.password[0][0]",
        ),
    ] {
        let server = Server::one(reply(first));
        let dir = TestDir::new("snapshot-non-contextual");
        dir.write(
            "api.http",
            &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
        );
        let out = command(&dir.0, &["run", "api.http", "--update-snapshots"], &[])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let snapshot: Value = serde_json::from_str(
            &fs::read_to_string(dir.0.join("api.http.snapshots/saved.json")).unwrap(),
        )
        .unwrap();
        if first.contains("token") {
            assert_eq!(snapshot["json"]["token"], true);
        } else {
            assert_eq!(snapshot["json"]["password"][0][0], "abc");
        }
        let server = Server::one(reply(second));
        dir.write(
            "api.http",
            &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
        );
        let out = command(&dir.0, &["run", "api.http", "--json"], &[])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let output = text(&out);
        assert!(output.contains(value_path), "{output}");
    }
}

#[test]
fn snapshot_keeps_ordinary_fields_under_sensitive_objects() {
    let server = Server::one(reply(r#"{"token":{"hint":"abc","n":5}}"#));
    let dir = TestDir::new("snapshot-sensitive-object");
    dir.write(
        "api.http",
        &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
    );
    let out = command(&dir.0, &["run", "api.http", "--update-snapshots"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let snapshot_path = dir.0.join("api.http.snapshots/saved.json");
    let snapshot: Value =
        serde_json::from_str(&fs::read_to_string(snapshot_path).unwrap()).unwrap();
    assert_eq!(snapshot["json"]["token"]["hint"], "abc");
    assert_eq!(snapshot["json"]["token"]["n"], 5);

    let server = Server::one(reply(r#"{"token":{"hint":"xyz","n":6}}"#));
    dir.write(
        "api.http",
        &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
    );
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let output = text(&out);
    assert!(output.contains(".token.hint"), "{output}");
}

#[test]
fn fixture_placeholders_do_not_repeat_other_contextual_values() {
    let body = r#"{"token":1001,"password":1002}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("fixture-reserved-values");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(!fixture_body.contains("1001"), "{fixture_body}");
    assert!(!fixture_body.contains("1002"), "{fixture_body}");
    let parsed: Value = serde_json::from_str(fixture_body).unwrap();
    assert!(parsed["token"].is_number());
    assert!(parsed["password"].is_number());
    assert!(!fixture["redacted"].as_array().unwrap().is_empty());
}

#[test]
fn out_of_range_number_fixture_stays_valid_json() {
    let body = r#"{"password":1e400,"status":"active"}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("fixture-out-of-range");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains("1e400"), "{rendered}");
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(!fixture_body.contains("1e400"), "{fixture_body}");
    let parsed: Value = serde_json::from_str(fixture_body).expect("valid fixture JSON");
    assert_eq!(parsed["status"], "active");
    assert!(!fixture["redacted"].as_array().unwrap().is_empty());
}

#[test]
fn non_utf8_contextual_value_is_not_recorded_raw() {
    let body = b"{\"password\":\"hunter2\",\"note\":\"caf\xe9\"}".to_vec();
    let server = Server::one(reply(body).header("Content-Type", "application/json"));
    let dir = TestDir::new("fixture-non-utf8");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains("hunter2"), "{rendered}");
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let recorded = match fixture["body_base64"].as_str() {
        Some(encoded) => STANDARD.decode(encoded).unwrap(),
        None => fixture["body"].as_str().unwrap().as_bytes().to_vec(),
    };
    assert!(
        !String::from_utf8_lossy(&recorded).contains("hunter2"),
        "{}",
        String::from_utf8_lossy(&recorded)
    );
    assert!(!fixture["redacted"].as_array().unwrap().is_empty());
}

#[test]
fn sse_non_data_json_line_is_scrubbed_in_fixtures() {
    let body = "{\"password\":\"hunter2\"}\n\n";
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("sse-plain-json");
    dir.write(
        "api.http",
        &format!("# @name sse\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains("hunter2"), "{rendered}");
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(!fixture_body.contains("hunter2"), "{fixture_body}");
    assert!(!fixture["redacted"].as_array().unwrap().is_empty());
}

#[test]
fn high_precision_json_numbers_hide_in_output_and_fixtures() {
    for body in [
        r#"{"password":1.234567890123456789,"status":"active"}"#,
        r#"{"password":18446744073709551616,"status":"active"}"#,
    ] {
        let server = Server::one(reply(body));
        let dir = TestDir::new("high-precision-number");
        dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
        let out = command(
            &dir.0,
            &[
                "run",
                "api.http",
                "--record",
                "fixtures",
                "--json",
                "--body-limit",
                "full",
            ],
            &[],
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let rendered = text(&out);
        assert!(!rendered.contains("1.234567890123456789"), "{rendered}");
        assert!(!rendered.contains("18446744073709551616"), "{rendered}");
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            document["results"][0]["response"]["body"],
            r#"{"password":"***","status":"active"}"#
        );
        let fixture_path = fs::read_dir(dir.0.join("fixtures"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let fixture: Value =
            serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
        let fixture_body = fixture["body"].as_str().unwrap();
        assert!(
            !fixture_body.contains(r#""password":1.234567890123456789"#),
            "{fixture_body}"
        );
        assert!(
            !fixture_body.contains(r#""password":18446744073709551616"#),
            "{fixture_body}"
        );
        let parsed: Value = serde_json::from_str(fixture_body).unwrap();
        assert_eq!(parsed["status"], "active");
        assert!(!fixture["redacted"].as_array().unwrap().is_empty());
    }
}

#[test]
fn wrapped_text_snapshot_diff_hides_old_contextual_values() {
    for (saved_lines, new_body, content_type) in [
        (
            vec!["data: {\"password\":\"oldpw\"}"],
            "data: {\"password\":\"newpw\"}",
            "text/event-stream",
        ),
        (
            vec!["{\"other\":\"x\"}", "{\"password\":\"oldpw\"}"],
            "{\"other\":\"x\"}\n{\"password\":\"newpw\"}",
            "application/x-ndjson",
        ),
    ] {
        let server = Server::one(reply(new_body).header("Content-Type", content_type));
        let dir = TestDir::new("contextual-wrapped-text-snapshot");
        dir.write(
            "api.http",
            &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
        );
        fs::create_dir_all(dir.0.join("api.http.snapshots")).unwrap();
        fs::write(
            dir.0.join("api.http.snapshots/saved.json"),
            json!({
                "suzi_snapshot": 1,
                "status": 200,
                "text": saved_lines
            })
            .to_string(),
        )
        .unwrap();
        let out = command(&dir.0, &["run", "api.http", "--json"], &[])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let output = text(&out);
        assert!(!output.contains("oldpw"), "{output}");
        assert!(!output.contains("newpw"), "{output}");
        assert!(output.contains("***"), "{output}");
    }
}

#[test]
fn text_snapshot_diff_hides_old_contextual_values() {
    let server = Server::one(reply(r#"{"password":"oldpw" x}"#));
    let dir = TestDir::new("contextual-text-snapshot");
    dir.write(
        "api.http",
        &format!("# @name saved\n# @snapshot\nGET http://{}/x\n", server.addr),
    );
    fs::create_dir_all(dir.0.join("api.http.snapshots")).unwrap();
    fs::write(
        dir.0.join("api.http.snapshots/saved.json"),
        json!({
            "suzi_snapshot": 1,
            "status": 200,
            "text": ["{\"password\":\"oldpw\" y}"]
        })
        .to_string(),
    )
    .unwrap();
    let out = command(&dir.0, &["run", "api.http", "--json"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let output = text(&out);
    assert!(!output.contains("oldpw"), "{output}");
    assert!(output.contains("***"), "{output}");
}

#[test]
fn deep_values_keep_later_sensitive_fields_hidden() {
    for depth in [128usize, 200] {
        for (field, value) in [("password", "oldpw"), ("token", "abc")] {
            let body = format!(
                "{{\"a\":{}{},\"{field}\":\"{value}\"}}",
                "[".repeat(depth),
                "]".repeat(depth)
            );
            let server = Server::one(reply(body));
            let dir = TestDir::new("deep-value-later-field");
            dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
            let out = command(
                &dir.0,
                &[
                    "run",
                    "api.http",
                    "--record",
                    "fixtures",
                    "--json",
                    "--body-limit",
                    "full",
                ],
                &[],
            )
            .output()
            .unwrap();
            assert_eq!(out.status.code(), Some(0), "{}", text(&out));
            let document: Value = serde_json::from_slice(&out.stdout).unwrap();
            let response_body = document["results"][0]["response"]["body"].as_str().unwrap();
            assert!(
                response_body.contains(&format!("\"{field}\":\"***\"")),
                "depth={depth}: {response_body}"
            );
            assert!(
                !response_body.contains(value),
                "depth={depth}: {response_body}"
            );
            let fixture_path = fs::read_dir(dir.0.join("fixtures"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let fixture: Value =
                serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
            let fixture_body = fixture["body"].as_str().unwrap();
            assert!(!fixture_body.contains(value), "{fixture_body}");
            assert!(!fixture["redacted"].as_array().unwrap().is_empty());
        }
    }
}

#[test]
fn multiline_sse_value_is_sanitized_in_output_and_fixtures() {
    let body = "data: {\"password\":\"a\ndata: bc\"}\n\n";
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("sse-multiline-value");
    dir.write(
        "api.http",
        &format!("# @name sse\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(!rendered.contains("bc"), "{rendered}");
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    assert!(!response["body"].as_str().unwrap().contains("bc"));
    assert_eq!(
        response["stream"]["events"][0]["data"],
        r#"{"password":"***"}"#
    );
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body = fixture["body"].as_str().unwrap();
    assert!(!fixture_body.contains("bc"), "{fixture_body}");
    assert!(!fixture["redacted"].as_array().unwrap().is_empty());
}

#[test]
fn utf8_bom_stream_lines_are_sanitized() {
    for (content_type, body) in [
        (
            "text/event-stream",
            "\u{feff}data: {\"password\":\"oldpw\"}\n\n",
        ),
        ("application/x-ndjson", "\u{feff}{\"password\":\"oldpw\"}\n"),
    ] {
        for stream in [false, true] {
            let server = Server::one(reply(body).header("Content-Type", content_type));
            let dir = TestDir::new("stream-bom");
            dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
            let mut args = vec![
                "run",
                "api.http",
                "--record",
                "fixtures",
                "--json",
                "--body-limit",
                "full",
            ];
            if stream {
                args.push("--stream");
            }
            let out = command(&dir.0, &args, &[]).output().unwrap();
            assert_eq!(
                out.status.code(),
                Some(0),
                "{content_type} stream={stream}: {}",
                text(&out)
            );
            let rendered = text(&out);
            assert!(
                !rendered.contains("oldpw"),
                "{content_type} stream={stream}: {rendered}"
            );
            let document: Value = serde_json::from_slice(&out.stdout).unwrap();
            let response_body = document["results"][0]["response"]["body"].as_str().unwrap();
            assert!(!response_body.contains("oldpw"), "{response_body}");
            let fixture_path = fs::read_dir(dir.0.join("fixtures"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let fixture: Value =
                serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
            let fixture_body = fixture["body"].as_str().unwrap();
            assert!(!fixture_body.contains("oldpw"), "{fixture_body}");
            assert!(!fixture["redacted"].as_array().unwrap().is_empty());
        }
    }
}

#[test]
fn replay_keeps_contextual_placeholders_field_scoped() {
    let body = r#"{"password":4930,"ordinary":1001,"note":"value 1001 ok"}"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("replay-contextual-placeholder");
    dir.write(
        "api.http",
        &format!("# @name raw\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let live: Value = serde_json::from_slice(&out.stdout).unwrap();
    let expected = r#"{"password":"***","ordinary":1001,"note":"value 1001 ok"}"#;
    assert_eq!(live["results"][0]["response"]["body"], expected);

    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    assert_eq!(fixture["contextual_redacted"][0], "1001");

    let replay = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--replay",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(replay.status.code(), Some(0), "{}", text(&replay));
    let replayed: Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replayed["results"][0]["response"]["body"], expected);
}

#[test]
fn decimal_and_exponent_numbers_stay_contextual() {
    let value = "123456789012.5";
    let body = format!(r#"{{"password":{value},"note":"value {value}"}}"#);
    let server = Server::one(reply(body).header("X-Api-Key", value));
    let dir = TestDir::new("decimal-contextual");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    assert_eq!(
        response["body"],
        format!(r#"{{"password":"***","note":"value {value}"}}"#)
    );
    assert_eq!(response["headers"]["x-api-key"], "***");
    let fixture_path = fs::read_dir(dir.0.join("fixtures"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let fixture_body: Value = serde_json::from_str(fixture["body"].as_str().unwrap()).unwrap();
    assert_eq!(fixture_body["note"], format!("value {value}"));
    let redacted: Vec<&str> = fixture["redacted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(!redacted.is_empty());
    let placeholder = redacted[0];
    assert_ne!(placeholder, value);
    assert_eq!(fixture["headers"]["x-api-key"], placeholder);
    assert_eq!(fixture_body["password"].to_string(), placeholder);

    let body = r#"{"password":1.234567890123456789,"status":1.234567890123456789} trailing"#;
    let server = Server::one(reply(body));
    let dir = TestDir::new("decimal-contextual-malformed");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["body"],
        r#"{"password":"***","status":1.234567890123456789} trailing"#
    );
}

#[test]
fn malformed_scanner_matches_valid_non_contextual_values() {
    for (valid, malformed) in [
        (
            r#"{"token":true,"status":"active"}"#,
            r#"{"token":true,"status":"active"} x"#,
        ),
        (r#"{"password":null}"#, r#"{"password":null} x"#),
        (r#"{"password":[["abc"]]}"#, r#"{"password":[["abc"]]} x"#),
    ] {
        for (body, expect_equal) in [(valid, valid), (malformed, malformed)] {
            let server = Server::one(reply(body));
            let dir = TestDir::new("malformed-non-contextual");
            dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
            let out = command(
                &dir.0,
                &[
                    "run",
                    "api.http",
                    "--record",
                    "fixtures",
                    "--json",
                    "--body-limit",
                    "full",
                ],
                &[],
            )
            .output()
            .unwrap();
            assert_eq!(out.status.code(), Some(0), "{}", text(&out));
            let document: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(document["results"][0]["response"]["body"], expect_equal);
            let fixture_path = fs::read_dir(dir.0.join("fixtures"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let fixture: Value =
                serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
            assert_eq!(fixture["body"], expect_equal);
            assert!(fixture["redacted"].as_array().is_none_or(Vec::is_empty));
        }
    }
}

#[test]
fn deeply_nested_malformed_stream_does_not_overflow_stack() {
    let mut body = String::from("data: {\"token\":\"abc\",\"x\":");
    body.push_str(&"[".repeat(50_000));
    body.push_str("\n\n");
    let server = Server::one(reply(body).header("Content-Type", "text/event-stream"));
    let dir = TestDir::new("deep-stream");
    dir.write(
        "api.http",
        &format!("# @name deep\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body = document["results"][0]["response"]["body"].as_str().unwrap();
    assert!(!body.contains(r#""token":"abc""#), "{body}");
    assert!(body.contains(r#""token":"***""#), "{body}");
}

#[test]
fn parse_errors_do_not_quote_credentials() {
    let literal = "typed-Literal-9";
    let mut leaks = Vec::new();
    for directive in [
        "auth me:LITERAL",
        "auth basic user=me pass=LITERAL",
        "oauth client_credentials https://x.invalid client_secret=LITERAL",
        "form-field LITERAL",
        "form-field a LITERAL=x",
        "password=LITERAL",
    ] {
        let source = format!(
            "# @{}\nPOST http://127.0.0.1:1/x\n",
            directive.replace("LITERAL", literal)
        );
        let dir = TestDir::new("parse");
        dir.write("api.http", &source);
        let mut outputs = Vec::new();
        for args in [
            &["run", "api.http"][..],
            &["run", "api.http", "--json", "--error-json"],
            &["list", "api.http", "--error-json"],
            &["list", "api.http", "--detailed", "--json"],
            &["check", "api.http"],
            &["check", "api.http", "--json"],
        ] {
            let out = command(&dir.0, args, &[]).output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{directive}: {}", text(&out));
            outputs.push((args.join(" "), text(&out)));
        }
        for tool in ["run_requests", "list_requests", "describe_requests"] {
            let raw = mcp_call(&dir.0, &[], tool, json!({"pattern": "api.http"}));
            outputs.push((format!("mcp {tool}"), raw));
        }
        for (surface, output) in outputs {
            assert!(output.contains("directive") || output.contains("@form-field"));
            if output.contains(literal) {
                leaks.push(format!("{directive}: {surface}"));
            }
        }
    }
    assert_no_leaks(leaks);
}

#[test]
fn literal_request_credentials_are_hidden_and_ordinary_values_are_not() {
    let literal = "typed-Literal-9";
    let basic = STANDARD.encode(format!("me:{literal}"));
    let source = format!(
        "POST {{{{base}}}}/x?api_key={literal}&page=ordinary-page\nAuthorization: Bearer {literal}\nProxy-Authorization: Basic {basic}\nCookie: sid={literal}\nX-Api-Key: {literal}\nX-Trace: 01ARZ3NDEKTSV4RRFFQ69G5FAV\nContent-Type: application/json\n\n{{\"password\":\"{literal}\",\"cursor\":\"Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0\",\"id\":\"123e4567-e89b-12d3-a456-426614174000\"}}\n"
    );
    let server = Server::one(reply(format!("echo {literal} {basic}")));
    let dir = TestDir::new("literal");
    dir.write(
        "api.http",
        &source.replace("{{base}}", &format!("http://{}", server.addr)),
    );
    for (surface, output) in all_surfaces(&dir, &[]) {
        for needle in [literal, &basic] {
            assert!(!output.contains(needle), "{surface}: {output}");
        }
    }
    for args in [
        &["run", "api.http", "--dry-run"][..],
        &["run", "api.http", "--dry-run", "--json"],
    ] {
        let output = text(&command(&dir.0, args, &[]).output().unwrap());
        assert!(!output.contains(literal), "{output}");
        for ordinary in [
            "ordinary-page",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0",
            "123e4567-e89b-12d3-a456-426614174000",
            "password",
        ] {
            assert!(output.contains(ordinary), "{ordinary}: {output}");
        }
    }
}

#[test]
fn curl_import_keeps_literals_out_of_files_and_warnings() {
    let dir = TestDir::new("import");
    dir.write(
        "in.sh",
        "curl -X POST -u 'me:typed-Literal-9' -b 'sid=typed-Literal-9' -H 'Authorization: Bearer typed-Literal-9' -H 'X-Api-Key: typed-Literal-9' -d '{\"password\":\"typed-Literal-9\"}' 'https://x.invalid/a?api_key=typed-Literal-9'\n",
    );
    for args in [
        &["import", "curl", "in.sh"][..],
        &["import", "curl", "in.sh", "--out", "out"],
    ] {
        let out = command(&dir.0, args, &[]).output().unwrap();
        assert!(out.status.success(), "{}", text(&out));
        assert!(!text(&out).contains("typed-Literal"), "{}", text(&out));
    }
    for entry in fs::read_dir(dir.0.join("out")).unwrap() {
        let content = fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!content.contains("typed-Literal"), "{content}");
    }
}

/// The limits stated in docs-src/secrets.md. If one of these starts passing the other
/// way, update the documentation.
#[test]
fn documented_limits_are_accurate() {
    let secret = "limit-Secret-0123456789";
    let reversed: String = secret.chars().rev().collect();
    let twice = STANDARD.encode(STANDARD.encode(secret));
    let (upper, lower) = (secret.to_uppercase(), secret.to_lowercase());
    let start = &secret[..12];
    let server = Server::one(reply(format!(
        "{reversed} {twice} {upper} {lower} {start}..."
    )));
    let dir = TestDir::new("limits");
    dir.write(
        "api.http",
        &SEND.replace("{{base}}", &format!("http://{}", server.addr)),
    );
    let out = command(
        &dir.0,
        &["run", "api.http", "--verbose"],
        &[("one", secret), ("two", "x-unused-x")],
    )
    .output()
    .unwrap();
    assert!(
        text(&out).contains(&reversed),
        "reversed value is hidden now"
    );
    assert!(text(&out).contains(start), "word-like piece was hidden now");
    for hidden in [twice.as_str(), upper.as_str(), lower.as_str()] {
        assert!(!text(&out).contains(hidden), "value spelling leaked");
    }
}

#[test]
fn recorded_stream_fixtures_use_configured_redaction_rules() {
    let dir = TestDir::new("stream-record-rules");
    let server = Server::one(
        reply("data: {\"vault_code\":\"432100\",\"pin\":\"1001\",\"status\":\"ok\"}\n\n")
            .header("Content-Type", "text/event-stream"),
    );
    dir.write("suzi.toml", "[redact]\nkeys = [\"vault_code\"]\n");
    dir.write(
        "api.http",
        &format!("# @name stream\nGET http://{}/x\n", server.addr),
    );
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--record",
            "fixtures",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let mut fixtures = 0;
    for entry in fs::read_dir(dir.0.join("fixtures")).unwrap() {
        fixtures += 1;
        let content = fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(
            !content.contains("432100"),
            "configured key leaked into fixture"
        );
        assert!(
            !content.contains("\"pin\":\"1001\""),
            "pin leaked into fixture"
        );
    }
    assert_eq!(fixtures, 1);
}

#[test]
fn json_output_explains_redactions_without_values() {
    let server = Server::one(
        reply(r#"{"data":{"pin":"4930","status":"ok"}}"#)
            .header("Content-Type", "application/json"),
    );
    let dir = TestDir::new("json-redactions");
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let body: Value =
        serde_json::from_str(document["results"][0]["response"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["data"]["pin"], "***");
    assert_eq!(body["data"]["status"], "ok");
    assert_eq!(
        document["redactions"],
        json!([{"where": "$.data.pin", "rule": "key:pin", "count": 1}])
    );
    assert!(!text(&out).contains("4930"), "{}", text(&out));

    let compact = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--json",
            "--compact",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(compact.status.code(), Some(0), "{}", text(&compact));
    let compact_doc: Value = serde_json::from_slice(&compact.stdout).unwrap();
    assert_eq!(compact_doc["redactions"], document["redactions"]);
}

#[test]
fn standalone_redact_and_explain_test_rules_without_values() {
    let dir = TestDir::new("redact-command");
    dir.write(
        "suzi.toml",
        r#"
[redact]
packs = ["pii"]

[[redact.rules]]
name = "ticket"
pattern = "ticket-[0-9]{8}"
"#,
    );
    dir.write(
        "response.json",
        r#"{"data":{"pin":"4930","notes":"ticket-12345678 and ticket-87654321"},"email":"ops@example.test","page":{"cursor":"keep-visible"}}"#,
    );

    let out = command(&dir.0, &["redact", "response.json"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let shown: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(shown["data"]["pin"], "***");
    assert_eq!(shown["data"]["notes"], "*** and ***");
    assert_eq!(shown["email"], "***");
    assert_eq!(shown["page"]["cursor"], "keep-visible");
    let rendered = text(&out);
    for value in [
        "4930",
        "ticket-12345678",
        "ticket-87654321",
        "ops@example.test",
    ] {
        assert!(!rendered.contains(value), "{rendered}");
    }

    let explain = command(&dir.0, &["redact", "--explain", "response.json"], &[])
        .output()
        .unwrap();
    assert_eq!(explain.status.code(), Some(0), "{}", text(&explain));
    let entries: Value = serde_json::from_slice(&explain.stdout).unwrap();
    assert_eq!(
        entries,
        json!([
            {"where": "$.data.notes", "rule": "ticket", "count": 2},
            {"where": "$.data.pin", "rule": "key:pin", "count": 1},
            {"where": "$.email", "rule": "pii:email", "count": 1},
        ])
    );
    let explained = text(&explain);
    for value in [
        "4930",
        "ticket-12345678",
        "ticket-87654321",
        "ops@example.test",
    ] {
        assert!(!explained.contains(value), "{explained}");
    }

    let mut child = command(
        &dir.0,
        &["redact"],
        &[("LOGS_TOKEN", "stored-log-secret-42")],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Authorization: Bearer fakeBearerToken123456\nplain stored-log-secret-42\n")
        .unwrap();
    let piped = child.wait_with_output().unwrap();
    assert_eq!(piped.status.code(), Some(0), "{}", text(&piped));
    let rendered = text(&piped);
    for value in ["fakeBearerToken123456", "stored-log-secret-42"] {
        assert!(!rendered.contains(value), "{rendered}");
    }
    assert!(rendered.contains("***"), "{rendered}");
}

#[test]
fn redact_command_reports_config_errors() {
    let dir = TestDir::new("redact-config-error");
    dir.write(
        "suzi.toml",
        "[[redact.allow]]\njsonpath = \"$.page.cursor\"\n",
    );
    let out = command(&dir.0, &["redact", "--explain", "--error-json"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(out.stdout.is_empty());
    let envelope: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(envelope["error"]["code"], "config");
    assert_eq!(envelope["error"]["context"]["command"], "redact");
}

#[test]
fn json_output_explains_global_rules_with_json_paths() {
    let dir = TestDir::new("json-global-redactions");
    dir.write(
        "suzi.toml",
        r#"
[redact]
packs = ["pii"]

[[redact.rules]]
name = "ticket"
pattern = "ticket-[0-9]{8}"
"#,
    );
    let server = Server::one(
        reply(
            r#"{"data":{"pin":"4930","notes":"ticket-12345678 and ticket-87654321"},"email":"ops@example.test"}"#,
        )
        .header("Content-Type", "application/json"),
    );
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["redactions"],
        json!([
            {"where": "$.data.notes", "rule": "ticket", "count": 2},
            {"where": "$.data.pin", "rule": "key:pin", "count": 1},
            {"where": "$.email", "rule": "pii:email", "count": 1},
        ])
    );
    let rendered = text(&out);
    for value in [
        "4930",
        "ticket-12345678",
        "ticket-87654321",
        "ops@example.test",
    ] {
        assert!(!rendered.contains(value), "{rendered}");
    }
}

#[test]
fn json_output_reports_key_redactions_and_hides_contextual_locations() {
    let dir = TestDir::new("json-key-redactions");
    dir.write(
        "suzi.toml",
        r#"
[[redact.rules]]
name = "ticket"
pattern = "ticket-[0-9]{8}"
"#,
    );
    let server = Server::one(
        reply(r#"{"ticket-12345678":{"pin":"4930"}}"#).header("Content-Type", "application/json"),
    );
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        document["results"][0]["response"]["body"],
        r#"{"***":{"pin":"***"}}"#
    );
    assert_eq!(
        document["redactions"],
        json!([
            {"where": "$['***']", "rule": "ticket", "count": 1},
            {"where": "$['***'].pin", "rule": "key:pin", "count": 1},
        ])
    );
    let rendered = text(&out);
    for value in ["ticket-12345678", "4930"] {
        assert!(!rendered.contains(value), "{rendered}");
    }
}

#[test]
fn standalone_redact_uses_configured_variables_and_headers() {
    let dir = TestDir::new("redact-variables-headers");
    dir.write(
        "suzi.toml",
        r#"
[redact]
variables = ["LOGS_TOKEN"]
headers = ["X-Custom-*"]

[[redact.rules]]
name = "ticket"
pattern = "ticket-[0-9]{8}"

[environments.dev]
LOGS_TOKEN = "config-variable-value-111"
"#,
    );
    dir.write(
        "log.txt",
        "X-Custom-Foo: header-value-123\nX-Custom-Bar: active\nplain config-variable-value-111\n",
    );
    let out = command(&dir.0, &["redact", "--env", "dev", "log.txt"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(rendered.contains("X-Custom-Foo: ***"), "{rendered}");
    assert!(rendered.contains("X-Custom-Bar: ***"), "{rendered}");
    assert!(rendered.contains("plain ***"), "{rendered}");
    for value in ["header-value-123", "config-variable-value-111", "active"] {
        assert!(!rendered.contains(value), "{rendered}");
    }

    let explain = command(
        &dir.0,
        &["redact", "--explain", "--env", "dev", "log.txt"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(explain.status.code(), Some(0), "{}", text(&explain));
    let entries: Value = serde_json::from_slice(&explain.stdout).unwrap();
    assert_eq!(
        entries,
        json!([
            {"where": "$", "rule": "variable:LOGS_TOKEN", "count": 1},
            {"where": "header:x-custom-bar", "rule": "header:x-custom-bar", "count": 1},
            {"where": "header:x-custom-foo", "rule": "header:x-custom-foo", "count": 1},
        ])
    );
    let explained = text(&explain);
    for value in ["header-value-123", "config-variable-value-111", "active"] {
        assert!(!explained.contains(value), "{explained}");
    }

    dir.write("key.json", r#"{"ticket-12345678":{"pin":"4930"}}"#);
    let explain = command(
        &dir.0,
        &["redact", "--explain", "--env", "dev", "key.json"],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(explain.status.code(), Some(0), "{}", text(&explain));
    let entries: Value = serde_json::from_slice(&explain.stdout).unwrap();
    assert_eq!(
        entries,
        json!([
            {"where": "$['***']", "rule": "ticket", "count": 1},
            {"where": "$['***'].pin", "rule": "key:pin", "count": 1},
        ])
    );
    let explained = text(&explain);
    for value in ["ticket-12345678", "4930"] {
        assert!(!explained.contains(value), "{explained}");
    }

    dir.write(
        "override.txt",
        "plain process-variable-value-222 and config-variable-value-111\n",
    );
    let out = command(&dir.0, &["redact", "--env", "dev", "override.txt"], &[])
        .env("LOGS_TOKEN", "process-variable-value-222")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let rendered = text(&out);
    assert!(
        !rendered.contains("process-variable-value-222"),
        "{rendered}"
    );
    assert!(
        rendered.contains("config-variable-value-111"),
        "process environment must override the configured variable: {rendered}"
    );
}

#[test]
fn json_output_reports_stream_redactions_without_values() {
    let dir = TestDir::new("json-stream-redactions");
    dir.write(
        "suzi.toml",
        r#"
[[redact.rules]]
name = "ticket"
pattern = "ticket-[0-9]{8}"
"#,
    );
    let server = Server::one(
        reply("data: {\"ticket\":\"ticket-12345678\",\"status\":\"ticket-87654321\"}\n\n")
            .header("Content-Type", "text/event-stream"),
    );
    dir.write("api.http", &format!("GET http://{}/x\n", server.addr));
    let out = command(
        &dir.0,
        &[
            "run",
            "api.http",
            "--stream",
            "--json",
            "--body-limit",
            "full",
        ],
        &[],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let response = &document["results"][0]["response"];
    assert!(
        response["body"]
            .as_str()
            .unwrap()
            .contains("\"ticket\":\"***\"")
    );
    assert!(
        response["stream"]["events"][0]["data"]
            .as_str()
            .unwrap()
            .contains("\"status\":\"***\"")
    );
    assert_eq!(
        document["redactions"],
        json!([
            {"where": "$.status", "rule": "ticket", "count": 1},
            {"where": "$.ticket", "rule": "ticket", "count": 1},
        ])
    );
    let rendered = text(&out);
    for value in ["ticket-12345678", "ticket-87654321"] {
        assert!(!rendered.contains(value), "{rendered}");
    }
}

#[test]
fn dry_run_short_sensitive_headers_are_hidden_and_reported() {
    let dir = TestDir::new("dry-run-short-headers");
    dir.write(
        "api.http",
        "GET https://x.invalid/\nX-Api-Key: abc\nAuthorization: Bearer abc\n",
    );
    let out = command(&dir.0, &["run", "api.http", "--dry-run", "--json"], &[])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let document: Value = serde_json::from_slice(&out.stdout).unwrap();
    let headers = &document["results"][0]["request"]["headers"];
    assert_eq!(headers["authorization"], "***");
    assert_eq!(headers["x-api-key"], "***");
    assert_eq!(
        document["redactions"],
        json!([
            {"where": "header:authorization", "rule": "header:authorization", "count": 1},
            {"where": "header:x-api-key", "rule": "header:x-api-key", "count": 1},
        ])
    );
    assert!(!text(&out).contains("abc"), "{}", text(&out));

    let human = command(&dir.0, &["run", "api.http", "--dry-run"], &[])
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(0), "{}", text(&human));
    let rendered = text(&human);
    assert!(rendered.contains("  Authorization: ***"), "{rendered}");
    assert!(rendered.contains("  X-Api-Key: ***"), "{rendered}");
    assert!(!rendered.contains("abc"), "{rendered}");
}

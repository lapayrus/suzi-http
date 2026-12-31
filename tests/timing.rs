//! The `timing` breakdown of `suzi run --json` and `--verbose`.
//!
//! The server delays one phase at a time. Checks use lower bounds and compare phases with each other
//! instead of with a fixed upper bound, so a slow machine does not fail them.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, sleep};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;

const DELAY_MS: u64 = 500;
const SECRET: &str = "timing-dummy-secret-6317";
const CAPTURED: &str = "timing-dummy-capture-2045";

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("suzi-timing-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, source: &str) {
        fs::write(self.0.join(name), source).unwrap();
    }

    fn suzi(&self, args: &[&str]) -> Output {
        suzi_bin()
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_IT_TIMING", SECRET)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .output()
            .unwrap()
    }

    /// Run `a.http` with `source` and return its results.
    fn results(&self, source: &str, extra: &[&str], code: i32) -> Vec<Value> {
        self.write("a.http", source);
        let out = self.suzi(&[&["run", "a.http", "--json"], extra].concat());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "stderr: {stderr}");
        let mut document: Value = serde_json::from_slice(&out.stdout).unwrap();
        serde_json::from_value(document["results"].take()).unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pause() {
    sleep(Duration::from_millis(DELAY_MS));
}

fn ok(body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}")
}

/// Answer requests on one keep-alive connection, by path. `X-Served` says how many requests the
/// connection answered before. `hits` counts requests to counted paths.
fn answer(stream: &mut (impl Read + Write), hits: &AtomicUsize) {
    let mut reader = BufReader::new(stream);
    for served in 0.. {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let mut line = String::new();
        while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
            line.clear();
        }
        let out = reader.get_mut();
        let mut send = |text: &str| {
            let text = text.replace(" 200 OK\r\n", &format!(" 200 OK\r\nX-Served: {served}\r\n"));
            let _ = out.write_all(text.as_bytes());
            let _ = out.flush();
        };
        match request_line.split(' ').nth(1).unwrap_or("") {
            "/slow-headers" => {
                pause();
                send(&ok("done"));
            }
            "/slow-body" => {
                send("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhalf");
                pause();
                send("done");
            }
            "/slow-events" => {
                send(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 18\r\n\r\ndata: a\n\n",
                );
                pause();
                send("data: b\n\n");
            }
            "/redirect" => {
                pause();
                send("HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n");
            }
            "/slow-then-ready" => {
                if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                    pause();
                    send("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
                } else {
                    send(&ok("ready"));
                }
            }
            "/truncated" => {
                send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
                return;
            }
            _ => send(&ok(&format!(r#"{{"id":"{CAPTURED}","note":"{SECRET}"}}"#))),
        }
    }
}

/// Start a plain server and return its port.
fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let hits = Arc::clone(&hits);
            thread::spawn(move || answer(&mut stream, &hits));
        }
    });
    port
}

/// Start a TLS server that waits before each handshake. Returns the CA certificate and the port.
fn serve_slow_tls() -> (String, u16) {
    let named = |name: &str| {
        let mut distinguished = DistinguishedName::new();
        distinguished.push(DnType::CommonName, name);
        distinguished
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name = named("suzi timing CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    leaf.distinguished_name = named("suzi timing server");
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    let cert = leaf
        .signed_by(&key, &Issuer::from_params(&ca, &ca_key))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let connection = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            thread::spawn(move || {
                pause();
                let mut tls = rustls::StreamOwned::new(connection, stream);
                answer(&mut tls, &AtomicUsize::new(0));
            });
        }
    });
    (ca_pem, port)
}

/// `[dns, connect, headers, download]`, after checking the object has exactly those keys and that
/// the phases fit inside each other and inside `duration_ms`.
fn phases(result: &Value) -> [Option<u64>; 4] {
    let timing = result["timing"].as_object().expect("timing object");
    assert_eq!(timing.len(), 4, "{timing:?}");
    let phases = ["dns_ms", "connect_ms", "headers_ms", "download_ms"].map(|key| {
        let value = &timing[key];
        assert!(value.is_null() || value.is_u64(), "{timing:?}");
        value.as_u64()
    });
    let [dns, connect, headers, download] = phases.map(Option::unwrap_or_default);
    assert!(dns + connect <= headers, "{timing:?}");
    let duration = result["duration_ms"].as_u64().unwrap();
    assert!(headers + download <= duration, "{duration}: {timing:?}");
    phases
}

/// Nothing was looked up or opened for a request on a connection that had served another one. The
/// client may open a second connection while the first is still being returned to its pool, so ask
/// the server which it was.
fn check_reuse(result: &Value) {
    let [dns, connect, ..] = phases(result);
    if result["response"]["headers"]["x-served"] != "0" {
        assert_eq!((dns, connect), (None, None), "{result}");
    }
}

/// The server's pause starts when it sends the headers, slightly before the client has read them, so
/// only both phases together are sure to cover it (less a millisecond of rounding).
fn check_slow_body(result: &Value) {
    let [_, _, headers, download] = phases(result);
    let (headers, download) = (headers.unwrap(), download.unwrap());
    assert!(headers + download + 1 >= DELAY_MS, "{result}");
    assert!(headers < download, "{result}");
}

#[test]
fn each_delay_shows_up_in_its_own_phase() {
    let dir = TestDir::new("phases");
    let port = serve();
    let source = format!(
        "GET http://127.0.0.1:{port}/slow-headers\n\n###\nGET http://127.0.0.1:{port}/slow-body\n\n###\n# @stream\nGET http://127.0.0.1:{port}/slow-events\n\n###\n# @download out.bin\nGET http://127.0.0.1:{port}/slow-body\n"
    );
    let results = dir.results(&source, &[], 0);

    let [dns, connect, headers, download] = phases(&results[0]);
    assert_eq!(dns, None, "an IP address needs no lookup");
    assert!(connect.is_some());
    assert!(headers.unwrap() >= DELAY_MS && download < headers);

    for result in &results[1..] {
        check_reuse(result);
        check_slow_body(result);
    }
}

#[test]
fn dns_and_connect_belong_to_the_request_that_opened_the_connection() {
    let dir = TestDir::new("connect");
    let port = serve();
    let get = format!("GET http://localhost:{port}/ok\n");
    let results = dir.results(&format!("{get}\n###\n{get}"), &[], 0);
    let [dns, connect, ..] = phases(&results[0]);
    assert!(dns.is_some() && connect.is_some(), "{}", results[0]);
    check_reuse(&results[1]);

    // The TLS handshake is part of connect.
    let (ca, port) = serve_slow_tls();
    dir.write("ca.pem", &ca);
    let get = format!("GET https://127.0.0.1:{port}/ok\n");
    let results = dir.results(
        &format!("{get}\n###\n{get}"),
        &["--cacert", "ca.pem", "--timeout", "60"],
        0,
    );
    let [dns, connect, ..] = phases(&results[0]);
    assert_eq!(dns, None);
    assert!(connect.unwrap() >= DELAY_MS, "{}", results[0]);
    check_reuse(&results[1]);
}

#[test]
fn parallel_requests_keep_their_own_timing() {
    let dir = TestDir::new("jobs");
    let port = serve();
    let source = ["slow-headers", "slow-body"]
        .map(|path| format!("GET http://127.0.0.1:{port}/{path}\n"))
        .join("\n###\n");
    let results = dir.results(&source, &["--jobs", "2"], 0);
    let [_, connect, headers, download] = phases(&results[0]);
    assert!(connect.is_some() && headers.unwrap() >= DELAY_MS && download < headers);
    check_slow_body(&results[1]);
}

#[test]
fn redirects_count_as_headers_and_only_the_last_attempt_is_timed() {
    let dir = TestDir::new("attempts");
    let redirect = dir.results(
        &format!("GET http://127.0.0.1:{}/redirect\n", serve()),
        &[],
        0,
    );
    let [_, connect, headers, _] = phases(&redirect[0]);
    assert!(connect.is_some() && headers.unwrap() >= DELAY_MS);

    // The slow first attempt is in duration_ms only.
    let retry = dir.results(
        &format!(
            "# @retry 2 delay=1ms\nGET http://127.0.0.1:{}/slow-then-ready\n",
            serve()
        ),
        &[],
        0,
    );
    let [_, _, headers, download] = phases(&retry[0]);
    let duration = retry[0]["duration_ms"].as_u64().unwrap();
    assert!(headers.unwrap() + download.unwrap() + DELAY_MS <= duration);

    // With @poll, both cover the last attempt.
    let poll = dir.results(
        &format!(
            "# @poll 2 interval=1ms\n# @assert status == 200\nGET http://127.0.0.1:{}/slow-then-ready\n",
            serve()
        ),
        &[],
        0,
    );
    assert!(phases(&poll[0])[3].is_some());
}

#[test]
fn unmeasured_phases_are_null_and_timing_is_absent_without_a_live_response() {
    let dir = TestDir::new("absent");
    let port = serve();
    let url = format!("http://127.0.0.1:{port}");

    let cut = dir.results(&format!("GET {url}/truncated\n"), &[], 1);
    let [_, connect, headers, download] = phases(&cut[0]);
    assert!(connect.is_some() && headers.is_some());
    assert_eq!(download, None, "the body never completed");

    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = unused.local_addr().unwrap();
    drop(unused);
    let refused = dir.results(&format!("GET http://{closed}/\n"), &[], 1);
    assert!(refused[0].get("timing").is_none());

    let source = format!("# @name ok\nGET {url}/ok\n");
    dir.results(&source, &["--record", "fixtures"], 0);
    for args in [&["--replay", "fixtures"][..], &["--dry-run"]] {
        let result = &dir.results(&source, args, 0)[0];
        assert!(result.get("timing").is_none(), "{args:?}: {result}");
    }
}

#[test]
fn compact_drops_timing_from_passing_results_only() {
    let dir = TestDir::new("compact");
    let url = format!("http://127.0.0.1:{}/ok", serve());
    let results = dir.results(
        &format!("GET {url}\n\n###\n# @assert status == 201\nGET {url}\n"),
        &["--compact"],
        1,
    );
    assert!(results[0].get("timing").is_none());
    phases(&results[1]);
}

#[test]
fn verbose_shows_measured_phases_and_output_stays_redacted() {
    let dir = TestDir::new("verbose");
    let url = format!("http://127.0.0.1:{}/ok", serve());
    dir.write(
        "a.http",
        &format!(
            "# @capture id = jsonpath $.id\nGET {url}?key={{{{secret:IT_TIMING}}}}\n\n###\nGET {url}?id={{{{id}}}}\n"
        ),
    );
    let run = |flag: &str| {
        let out = dir.suzi(&["run", "a.http", flag]);
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(0), "{text}");
        assert!(
            !text.contains(SECRET) && !text.contains(CAPTURED),
            "leaked: {text}"
        );
        text
    };
    let verbose = run("--verbose");
    let timing: Vec<&str> = verbose
        .lines()
        .filter(|line| line.starts_with("  timing: "))
        .collect();
    assert_eq!(timing.len(), 2, "{verbose}");
    assert!(timing[0].starts_with("  timing: connect "), "{verbose}");
    assert!(timing[1].contains("headers ") && timing[1].contains("ms, download "));
    assert!(run("--json").contains("\"timing\""));
    assert!(!run("--no-ignore").contains("timing"));
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

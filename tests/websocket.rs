//! WebSocket exchanges against a local server.
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
use tokio_tungstenite::tungstenite::{Message, WebSocket, accept_hdr};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
const SECRET: &str = "fake-ws-secret-5521";

struct Project(PathBuf);

impl Project {
    fn new(http: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("suzi-ws-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.http"), http).unwrap();
        Self(dir)
    }

    fn suzi(&self, args: &[&str]) -> Output {
        suzi_bin()
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_WS_TOKEN", SECRET)
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .output()
            .unwrap()
    }

    fn run(&self, args: &[&str]) -> (i32, Value) {
        let out = self.suzi(&[&["run", "a.http", "--json"], args].concat());
        let text = String::from_utf8(out.stdout).unwrap();
        let json = serde_json::from_str(&text)
            .unwrap_or_else(|_| panic!("{text}{}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code().unwrap(), json)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Socket = WebSocket<TcpStream>;

/// Accept connections and run `talk` on each; returns the server's `ws://` URL.
fn serve(talk: impl Fn(&mut Socket) + Send + Sync + 'static) -> String {
    serve_with_headers(talk, &[])
}

fn serve_with_headers(
    talk: impl Fn(&mut Socket) + Send + Sync + 'static,
    extra_headers: &'static [(&'static str, &'static str)],
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            #[allow(clippy::result_large_err)]
            let headers = |request: &Request, mut response: Response| {
                if let Some(protocol) = request.headers().get("sec-websocket-protocol") {
                    let name = "sec-websocket-protocol";
                    response.headers_mut().insert(name, protocol.clone());
                }
                for (name, value) in extra_headers {
                    response.headers_mut().insert(
                        tokio_tungstenite::tungstenite::http::HeaderName::from_static(name),
                        tokio_tungstenite::tungstenite::http::HeaderValue::from_static(value),
                    );
                }
                Ok(response)
            };
            let Ok(mut socket) = accept_hdr(stream.unwrap(), headers) else {
                continue;
            };
            talk(&mut socket);
        }
    });
    url
}

fn send(socket: &mut Socket, text: &str) {
    let _ = socket.send(Message::text(text));
}

fn read(socket: &mut Socket) -> String {
    match socket.read() {
        Ok(Message::Text(text)) => text.as_str().to_string(),
        other => format!("{other:?}"),
    }
}

/// Read until the client has closed.
fn finish(socket: &mut Socket) {
    while socket.read().is_ok() {}
}

fn close(socket: &mut Socket, code: u16, reason: &str) {
    let _ = socket.close(Some(CloseFrame {
        code: code.into(),
        reason: reason.to_string().into(),
    }));
    finish(socket);
}

fn echo(socket: &mut Socket) {
    while let Ok(message) = socket.read() {
        if message.is_text() {
            let _ = socket.send(message);
        }
    }
}

#[test]
fn steps_assertions_and_captures() {
    let url = serve(|socket| {
        assert_eq!(read(socket), r#"{"type":"init"}"#);
        send(socket, r#"{"type":"ping"}"#);
        let _ = socket.send(Message::binary(vec![0, 1, 2]));
        send(socket, r#"{"type":"ack"}"#);
        assert_eq!(read(socket), "subscribe");
        send(socket, r#"{"type":"next","id":"order-12345","n":3}"#);
        finish(socket);
    });
    let project = Project::new(&format!(
        r#"### updates
# @assert status == 101
# @assert header sec-websocket-protocol == json
# @assert message update jsonpath $.n >= 3
# @capture order = message update jsonpath $.id
WEBSOCKET {url}/feed
Sec-WebSocket-Protocol: json

{{"type":"init"}}
=== expect ack jsonpath $.type == ack
subscribe
=== expect update jsonpath $.type == next

### echo
WEBSOCKET {url}/again

{{"type":"init"}}
=== wait-for-server
"#
    ));
    let (code, json) = project.run(&["--request", "updates"]);
    assert_eq!(code, 0, "{json:#}");
    let result = &json["results"][0];
    assert_eq!(result["status"], 101);
    assert_eq!(result["assertions"].as_array().unwrap().len(), 5);
    assert!(result["unasserted"].is_null());
    let socket = &result["response"]["websocket"];
    assert_eq!(socket["sent_count"], 2);
    assert_eq!(socket["received_count"], 4);
    assert_eq!(socket["close"]["by"], "client");
    assert_eq!(socket["close"]["code"], 1000);
    let messages = socket["messages"].as_array().unwrap();
    assert_eq!(messages[2]["binary_bytes"], 3);
    assert_eq!(messages[3]["name"], "ack");
    assert_eq!(messages[5]["name"], "update");
    // Captured values are hidden everywhere, as for HTTP.
    assert!(!json.to_string().contains("order-12345"));

    let (code, json) = project.run(&["--request", "updates", "--compact"]);
    assert_eq!(code, 0);
    let socket = &json["results"][0]["response"]["websocket"];
    assert_eq!(socket["received_count"], 4);
    assert!(socket["messages"].is_null());

    let (code, json) = project.run(&["--request", "echo"]);
    assert_eq!(code, 0);
    assert_eq!(json["results"][0]["unasserted"], true);
}

#[test]
fn repeated_contextual_messages_are_hidden_each_time() {
    let body = r#"{"token":"abc","password":4930}"#;
    let url = serve(move |socket| {
        let _ = read(socket);
        send(socket, body);
        send(socket, body);
        finish(socket);
    });
    let project = Project::new(&format!(
        "WEBSOCKET {url}/repeat\n\nhello\n=== wait-for-server\n=== wait-for-server\n"
    ));
    let (code, json) = project.run(&[]);
    assert_eq!(code, 0, "{json:#}");
    let messages = json["results"][0]["response"]["websocket"]["messages"]
        .as_array()
        .unwrap();
    let received: Vec<&str> = messages
        .iter()
        .filter_map(|message| message["data"].as_str())
        .filter(|data| *data == r#"{"token":"***","password":"***"}"#)
        .collect();
    assert_eq!(received.len(), 2, "{json:#}");
    let text = json.to_string();
    assert!(!text.contains(r#""token":"abc""#), "{text}");
    assert!(!text.contains("4930"), "{text}");
}

#[test]
fn malformed_json_message_keeps_contextual_fields_hidden() {
    let url = serve(|socket| {
        let _ = read(socket);
        send(socket, r#"{"token":"abc","status":"active""#);
        send(socket, r#"{"token":"abc","status":"active"}"#);
        finish(socket);
    });
    let project = Project::new(&format!(
        "WEBSOCKET {url}/bad\n\nhello\n=== wait-for-server\n=== wait-for-server\n"
    ));
    let (code, json) = project.run(&[]);
    assert_eq!(code, 0, "{json:#}");
    let messages = json["results"][0]["response"]["websocket"]["messages"]
        .as_array()
        .unwrap();
    let received: Vec<&str> = messages
        .iter()
        .filter(|message| message["direction"] == "received")
        .filter_map(|message| message["data"].as_str())
        .collect();
    assert_eq!(
        received,
        [
            r#"{"token":"***","status":"active""#,
            r#"{"token":"***","status":"active"}"#
        ],
        "{json:#}"
    );
    let text = json.to_string();
    assert!(!text.contains(r#""token":"abc""#), "{text}");
}

#[test]
fn websocket_header_assertion_actual_hides_contextual_value() {
    let url = serve_with_headers(
        |socket| {
            let _ = read(socket);
            send(socket, r#"{"type":"ack"}"#);
            finish(socket);
        },
        &[("x-api-key", "active")],
    );
    let project = Project::new(&format!(
        "### headers\n# @assert header x-api-key == nope\nWEBSOCKET {url}/headers\n\nhello\n=== expect ack jsonpath $.type == ack\n"
    ));
    let (code, json) = project.run(&[]);
    assert_eq!(code, 1, "{json:#}");
    let result = &json["results"][0];
    assert_eq!(result["response"]["headers"]["x-api-key"], "***");
    let header_assertion = result["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|assertion| assertion["expr"] == "header x-api-key == nope")
        .expect("header assertion");
    assert_eq!(header_assertion["actual"], "***");
    assert!(!json.to_string().contains("active"), "{json:#}");
}

#[test]
fn failures_name_the_step() {
    let url = serve(|socket| {
        let mode = read(socket);
        send(socket, "hello");
        match mode.as_str() {
            "close" => close(socket, 1008, "policy"),
            "drop" => {}
            _ => finish(socket),
        }
    });
    let request = |mode: &str, steps: &str| {
        Project::new(&format!(
            "# @timeout 1\nWEBSOCKET {url}\n\n{mode}\n=== wait-for-server\n{steps}"
        ))
    };
    for (mode, steps, passed, error) in [
        ("close", "=== expect-close 1008", true, ""),
        ("close", "=== expect-close", true, ""),
        ("close", "=== expect-close 1000", false, ""),
        (
            "close",
            "=== expect ack body contains x",
            false,
            "server closed the connection with code 1008 while waiting for \"ack\" (1 message received)",
        ),
        (
            "drop",
            "=== expect-close",
            false,
            "connection lost while waiting",
        ),
        (
            "wait",
            "=== expect ack body contains x",
            false,
            "timed out waiting for \"ack\" (1 message received)",
        ),
    ] {
        let (code, json) = request(mode, steps).run(&[]);
        let result = &json["results"][0];
        assert_eq!(code == 0, passed, "{mode} {steps}: {result:#}");
        let last = result["assertions"].as_array().unwrap().last().unwrap();
        assert_eq!(last["passed"], passed, "{mode} {steps}");
        let shown = result["error"].as_str().unwrap_or_default();
        assert!(shown.contains(error), "{mode} {steps}: {shown}");
        assert_eq!(
            shown.is_empty(),
            error.is_empty(),
            "{mode} {steps}: {shown}"
        );
    }
    let out = request("close", "=== expect-close 1000").suzi(&["run", "a.http"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("closed by server with code 1008"), "{text}");
    assert!(text.contains("last message:"), "{text}");
}

#[test]
fn a_refused_upgrade_is_an_http_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope",
            );
        }
    });
    let project = Project::new(&format!(
        "# @assert status == 401\n# @assert body contains nope\nWEBSOCKET {url}\n"
    ));
    assert_eq!(project.run(&[]).0, 0);
    let project = Project::new(&format!("WEBSOCKET {url}\n\nhi\n"));
    let (code, json) = project.run(&[]);
    assert_eq!(code, 1);
    let error = json["results"][0]["error"].as_str().unwrap();
    assert_eq!(error, "WebSocket upgrade refused: status 401");
}

/// Everything suzi prints about a run, in every format.
fn all_output(project: &Project) -> String {
    let mut all = String::new();
    for args in [
        &["--json", "--body-limit", "full"][..],
        &["--json", "--compact"],
        &["--json", "--body-limit", "30"],
        &["--verbose"],
        &["--junit", "report.xml"],
        &["--error-json"],
    ] {
        let out = project.suzi(&[&["run", "a.http"], args].concat());
        all.push_str(&String::from_utf8(out.stdout).unwrap());
        all.push_str(&String::from_utf8(out.stderr).unwrap());
    }
    all.push_str(&fs::read_to_string(project.0.join("report.xml")).unwrap());
    all
}

#[test]
fn secrets_and_captures_stay_hidden() {
    let captured = "captured-value-7788";
    let url = serve(move |socket| {
        let sent = read(socket);
        assert!(sent.contains(SECRET), "{sent}");
        // Before the capture that makes it known.
        send(socket, &format!("early {captured}"));
        // One message in two frames.
        let (a, b) = SECRET.split_at(8);
        let text = OpCode::Data(Data::Text);
        let rest = OpCode::Data(Data::Continue);
        let _ = socket.send(Message::Frame(Frame::message(a.to_string(), text, false)));
        let _ = socket.send(Message::Frame(Frame::message(b.to_string(), rest, true)));
        send(socket, &format!(r#"{{"id":"{captured}"}}"#));
        close(socket, 4000, &format!("bye {SECRET} {captured}"));
    });
    for last in [
        "=== expect-close 4000",
        "=== expect-close 1000",
        "=== expect no body contains zz",
    ] {
        let project = Project::new(&format!(
            "# @capture id = message got jsonpath $.id\nWEBSOCKET {url}\n\n\
             token {{{{secret:ws_token}}}}\n=== expect got jsonpath $.id exists\n{last}\n"
        ));
        let all = all_output(&project);
        assert!(all.contains("bye ***"), "{all}");
        assert!(!all.contains(SECRET), "{last}: {all}");
        // A failed step means that nothing was captured, so only success makes the value known.
        if last.ends_with("4000") {
            assert!(!all.contains(captured), "{last}: {all}");
        }
    }
}

#[test]
fn host_binding_refuses_secret_in_step_message_before_connecting() {
    let connects = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&connects);
    let url = serve(move |socket| {
        seen.fetch_add(1, Ordering::SeqCst);
        finish(socket);
    });
    let project = Project::new(&format!(
        "WEBSOCKET {url}/feed\n\nhello {{{{secret:ws_token}}}}\n"
    ));
    fs::write(
        project.0.join("suzi.toml"),
        "[secrets.hosts]\nws_token = [\"allowed.example.test\"]\n",
    )
    .unwrap();
    let (code, json) = project.run(&[]);
    assert_eq!(code, 1, "{json:#}");
    let error = json["results"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("refused") && error.contains("not bound"),
        "{error}"
    );
    assert_eq!(connects.load(Ordering::SeqCst), 0);
}

#[test]
fn a_secret_split_over_messages_hides_that_direction() {
    let url = serve(|socket| {
        let _ = read(socket);
        let (a, b) = SECRET.split_at(8);
        send(socket, a);
        send(socket, b);
        finish(socket);
    });
    let project = Project::new(&format!(
        "WEBSOCKET {url}\nX-Token: {{{{secret:ws_token}}}}\n\nhello\n=== wait-for-server\n=== wait-for-server\n"
    ));
    let (_, json) = project.run(&[]);
    let messages = &json["results"][0]["response"]["websocket"]["messages"];
    assert_eq!(messages[0]["data"], "hello");
    assert_eq!(messages[1]["data"], "***");
    assert_eq!(messages[2]["data"], "***");
    let all = all_output(&project);
    assert!(
        !all.contains(&SECRET[..8]) && !all.contains(&SECRET[8..]),
        "{all}"
    );
}

#[test]
fn record_scrubs_and_replay_needs_no_server() {
    let url = serve(|socket| {
        let _ = read(socket);
        send(socket, &format!(r#"{{"type":"noise","echo":"{SECRET}"}}"#));
        send(socket, r#"{"type":"done","id":"captured-value-7788"}"#);
        close(socket, 1000, "done");
    });
    let source = |url: &str| {
        format!(
            "# @name one\n# @capture id = message done jsonpath $.id\nWEBSOCKET {url}\n\n\
             {{{{secret:ws_token}}}}\n=== expect done jsonpath $.type == done\n=== expect-close 1000\n"
        )
    };
    let project = Project::new(&source(&url));
    let (code, json) = project.run(&["--record", "fx"]);
    assert_eq!(code, 0, "{json:#}");
    let fixture = fs::read_dir(project.0.join("fx")).unwrap().next().unwrap();
    let fixture = fs::read_to_string(fixture.unwrap().path()).unwrap();
    assert!(fixture.contains("noise") && fixture.contains("\"websocket\""));
    assert!(!fixture.contains(SECRET) && !fixture.contains("captured-value-7788"));

    fs::write(project.0.join("a.http"), source("ws://127.0.0.1:9")).unwrap();
    let (code, json) = project.run(&["--replay", "fx"]);
    assert_eq!(code, 0, "{json:#}");
    let socket = &json["results"][0]["response"]["websocket"];
    assert_eq!(socket["received_count"], 2);
    assert_eq!(socket["close"]["by"], "server");

    let out = project.suzi(&["mock", "fx"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("WebSocket exchange"));
}

#[test]
fn record_preserves_websocket_contextual_values_and_replays_hidden() {
    let message = r#"{"type":"ack","password":9876,"token":"ctx-token-abc"}"#;
    let url = serve(move |socket| {
        let _ = read(socket);
        send(socket, message);
        close(socket, 1000, "done");
    });
    let source = |url: &str| {
        format!(
            "# @name ws\n# @assert message ack jsonpath $.password == 9876\nWEBSOCKET {url}\n\nhello\n=== expect ack jsonpath $.type == ack\n=== expect-close 1000\n"
        )
    };
    let project = Project::new(&source(&url));
    let (code, json) = project.run(&["--record", "raw", "--record-raw"]);
    assert_eq!(code, 0, "{json:#}");
    let raw_fixture = fs::read_dir(project.0.join("raw"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let raw_text = fs::read_to_string(raw_fixture).unwrap();
    assert!(raw_text.contains("9876"), "{raw_text}");
    assert!(raw_text.contains("ctx-token-abc"), "{raw_text}");

    fs::write(project.0.join("a.http"), source("ws://127.0.0.1:9")).unwrap();
    let (code, json) = project.run(&["--replay", "raw"]);
    assert_eq!(code, 0, "{json:#}");
    let response = json["results"][0]["response"].to_string();
    assert!(!response.contains("9876"), "{response}");
    assert!(!response.contains("ctx-token-abc"), "{response}");
    let messages = json["results"][0]["response"]["websocket"]["messages"]
        .as_array()
        .unwrap();
    assert_eq!(
        messages[1]["data"],
        r#"{"type":"ack","password":"***","token":"***"}"#
    );
    let assertion = json["results"][0]["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|assertion| {
            assertion["expr"]
                .as_str()
                .is_some_and(|expr| expr.contains("$.password == 9876"))
        })
        .expect("password assertion");
    assert_eq!(assertion["actual"], "***");

    fs::write(project.0.join("a.http"), source(&url)).unwrap();
    let (code, json) = project.run(&["--record", "fx"]);
    assert_eq!(code, 0, "{json:#}");
    let warnings = json["warnings"].to_string();
    assert!(warnings.contains("will replay differently"), "{warnings}");
    assert!(warnings.contains("$.password == 9876"), "{warnings}");
    let fixture_path = fs::read_dir(project.0.join("fx"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let fixture_text = fs::read_to_string(fixture_path).unwrap();
    assert!(!fixture_text.contains("9876"), "{fixture_text}");
    assert!(!fixture_text.contains("ctx-token-abc"), "{fixture_text}");
    let fixture: Value = serde_json::from_str(&fixture_text).unwrap();
    let redacted = fixture["redacted"].as_array().unwrap();
    assert!(redacted.len() >= 2, "{fixture_text}");
}

#[test]
fn offline_commands() {
    let project = Project::new(
        "# @name live\n# @assert message a jsonpath $.x == {{want}}\nWEBSOCKET ws://127.0.0.1:9/{{secret:ws_token}}\n\n\
         hi {{secret:ws_token}}\n=== expect a jsonpath $.type == {{kind}}\n=== expect-close\n",
    );
    let vars = ["--var", "kind=k", "--var", "want=1"];
    let (code, json) = project.run(&[&["--dry-run"], &vars[..]].concat());
    assert_eq!(code, 0, "{json:#}");
    let steps = &json["results"][0]["request"]["steps"];
    assert_eq!(steps[0]["data"], "hi ***");
    assert_eq!(steps[1]["name"], "a");
    assert_eq!(steps[2]["step"], "expect-close");

    // A missing variable fails before anything is sent.
    let (code, json) = project.run(&["--var", "want=1"]);
    assert_eq!(code, 1);
    assert!(
        json["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("kind")
    );

    let out = project.suzi(&["list", "a.http", "--detailed", "--json"]);
    let list: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list[0]["body_type"], "websocket");
    assert_eq!(list[0]["mutating"], true);
    assert_eq!(list[0]["requires"], serde_json::json!(["kind", "want"]));
    assert_eq!(list[0]["steps"][0]["data"], "hi ***");

    let out = project.suzi(&["export", "curl", "a.http", "--request", "live"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("WebSocket exchange"));
}

#[test]
fn large_and_parallel_exchanges() {
    let url = serve(echo);
    let one = |name: &str| {
        format!("### {name}\nWEBSOCKET {url}\n\n{name}\n=== expect back body contains {name}\n\n")
    };
    let project = Project::new(&["a1", "b2", "c3"].map(one).concat());
    assert_eq!(project.run(&["--jobs", "3"]).0, 0);

    let url = serve(|socket| {
        for _ in 0..5 {
            send(socket, &"x".repeat(1024 * 1024));
        }
        finish(socket);
    });
    let project = Project::new(&format!("WEBSOCKET {url}\n\n=== expect-close\n"));
    let (code, json) = project.run(&[]);
    assert_eq!(code, 1);
    let error = json["results"][0]["error"].as_str().unwrap();
    assert!(error.contains("exceed the maximum total size"), "{error}");
}

mod tls {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use std::io::{Read, Write};
    use std::sync::Arc;

    /// An echo server that requires a client certificate; writes `ca.pem`, `cert.pem`, `key.pem`.
    fn serve_tls(dir: &std::path::Path) -> String {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issue = |names: Vec<String>, usage| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(names).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            params.use_authority_key_identifier_extension = true;
            let issuer = Issuer::from_params(&ca, &ca_key);
            (params.signed_by(&key, &issuer).unwrap(), key)
        };
        let names = vec!["127.0.0.1".to_string()];
        let (server, server_key) = issue(names, ExtendedKeyUsagePurpose::ServerAuth);
        let (client, client_key) = issue(Vec::new(), ExtendedKeyUsagePurpose::ClientAuth);
        fs::write(dir.join("ca.pem"), ca_cert.pem()).unwrap();
        fs::write(dir.join("cert.pem"), client.pem()).unwrap();
        fs::write(dir.join("key.pem"), client_key.serialize_pem()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let connection = ServerConnection::new(Arc::clone(&config)).unwrap();
                let tls = StreamOwned::new(connection, stream.unwrap());
                let Ok(mut socket) = tokio_tungstenite::tungstenite::accept(tls) else {
                    continue;
                };
                while let Ok(message) = socket.read() {
                    if message.is_text() {
                        let _ = socket.send(message);
                    }
                }
            }
        });
        address
    }

    /// A proxy that only knows `CONNECT`; returns its URL and how often it was used.
    fn serve_proxy() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let used = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&used);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut client = stream.unwrap();
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).unwrap() == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                let target = head.strip_prefix("CONNECT ").expect(&head);
                let target = target.split(' ').next().unwrap();
                let mut server = TcpStream::connect(target).unwrap();
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let mut from = (client.try_clone().unwrap(), server.try_clone().unwrap());
                std::thread::spawn(move || std::io::copy(&mut from.0, &mut from.1));
                std::thread::spawn(move || std::io::copy(&mut server, &mut client));
            }
        });
        (url, used)
    }

    #[test]
    fn wss_uses_the_custom_ca_client_certificate_and_proxy() {
        let project = Project::new("");
        let address = serve_tls(&project.0);
        fs::write(
            project.0.join("a.http"),
            format!("WEBSOCKET wss://{address}/\n\nhi\n=== expect back body contains hi\n"),
        )
        .unwrap();
        let trusted = ["--cacert", "ca.pem"];
        let known = ["--client-cert", "cert.pem", "--client-key", "key.pem"];
        assert_eq!(project.run(&[]).0, 1);
        assert_eq!(project.run(&trusted).0, 1);
        let all = [&trusted[..], &known[..]].concat();
        let (code, json) = project.run(&all);
        assert_eq!(code, 0, "{json:#}");

        let (proxy, used) = serve_proxy();
        let out = suzi_bin()
            .args([&["run", "a.http"], &all[..]].concat())
            .current_dir(&project.0)
            .env("HTTPS_PROXY", proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(used.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn cancelling_a_run_ends_a_waiting_exchange() {
    use std::time::{Duration, Instant};
    let url = serve(finish);
    let project = Project::new(&format!("WEBSOCKET {url}\n\n=== wait-for-server\n"));
    let options = suzi_http::run::RunOptions::new(project.0.clone());
    let started = Instant::now();
    let files = vec![("a.http".to_string(), project.0.join("a.http"))];
    let result = suzi_http::run::run_file_groups_with_cancel(files, &options, || {
        started.elapsed() > Duration::from_millis(300)
    });
    assert!(result.unwrap_err().to_string().contains("cancelled"));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn mcp_needs_allow_mutating() {
    let url = serve(echo);
    let project = Project::new(&format!("WEBSOCKET {url}\n"));
    let mut options = suzi_http::run::RunOptions::new(project.0.clone());
    options.mutation_guard = true;
    let files = vec![("a.http".to_string(), project.0.join("a.http"))];
    let error = suzi_http::run::run_file_groups(files, &options).unwrap_err();
    assert!(error.to_string().contains("allow_mutating=true"), "{error}");
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

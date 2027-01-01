//! Unary gRPC calls against a local HTTP/2 server.
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::HeaderMap;
use prost_reflect::prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
const SECRET: &str = "fake-grpc-secret-7741";

const USERS_PROTO: &str = r#"syntax = "proto3";
package acme.users;
import "acme/common.proto";
import "google/protobuf/timestamp.proto";
import "vendor/labels.proto";

service Users {
  rpc Get(GetRequest) returns (User);
  rpc Watch(GetRequest) returns (stream User);
}
message GetRequest { string user_id = 1; bytes key = 2; int64 version = 3; }
message User {
  string user_id = 1;
  bytes blob = 2;
  int32 count = 3;
  acme.Kind kind = 4;
  google.protobuf.Timestamp created_at = 5;
  repeated vendor.Label labels = 6;
  int64 total = 7;
}
"#;
const COMMON_PROTO: &str = r#"syntax = "proto3";
package acme;
enum Kind { KIND_UNSPECIFIED = 0; KIND_ADMIN = 1; }
"#;
const LABELS_PROTO: &str =
    "syntax = \"proto3\"; package vendor; message Label { string name = 1; }";

struct Project(PathBuf);

impl Project {
    /// A project whose requests call `Get` with `# @proto` in place.
    fn new(http: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("suzi-grpc-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let project = Self(dir);
        let http = http.replace("@PROTO", "@proto protos/acme/users.proto third_party");
        project.write("a.http", &http);
        project.write("protos/acme/users.proto", USERS_PROTO);
        project.write("protos/acme/common.proto", COMMON_PROTO);
        project.write("third_party/vendor/labels.proto", LABELS_PROTO);
        project
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn suzi(&self, args: &[&str]) -> Output {
        suzi_bin()
            .args(args)
            .current_dir(&self.0)
            .env("SUZI_SECRET_GRPC_TOKEN", SECRET)
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .output()
            .unwrap()
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let out = self.suzi(args);
        let text = String::from_utf8(out.stdout).unwrap();
        let json = serde_json::from_str(&text)
            .unwrap_or_else(|_| panic!("{text}{}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code().unwrap(), json)
    }

    fn run(&self, args: &[&str]) -> (i32, Value) {
        self.json(&[&["run", "a.http", "--json"], args].concat())
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pool() -> DescriptorPool {
    struct Sources;
    impl protox::file::FileResolver for Sources {
        fn open_file(&self, name: &str) -> Result<protox::file::File, protox::Error> {
            let text = match name {
                "users.proto" => USERS_PROTO,
                "acme/common.proto" => COMMON_PROTO,
                "vendor/labels.proto" => LABELS_PROTO,
                _ => return protox::file::GoogleFileResolver::new().open_file(name),
            };
            protox::file::File::from_source(name, text)
        }
    }
    let mut compiler = protox::Compiler::with_file_resolver(Sources);
    compiler.open_file("users.proto").unwrap();
    compiler.descriptor_pool()
}

fn frame(message: &[u8]) -> Vec<u8> {
    let mut framed = vec![0];
    framed.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(message);
    framed
}

/// A framed `User`.
fn user(value: Value) -> Vec<u8> {
    let user = pool().get_message_by_name("acme.users.User").unwrap();
    let message = DynamicMessage::deserialize(user, value).unwrap();
    frame(&message.encode_to_vec())
}

struct Call {
    path: String,
    headers: HeaderMap,
    message: Value,
}

struct Answer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    trailers: Vec<(&'static str, String)>,
    delay: Duration,
}

impl Answer {
    fn ok(value: Value) -> Self {
        Self::new(user(value), &[("grpc-status", "0")])
    }

    fn new(body: Vec<u8>, trailers: &[(&'static str, &str)]) -> Self {
        Self {
            status: 200,
            headers: vec![("content-type", "application/grpc+proto".to_string())],
            body,
            trailers: trailers
                .iter()
                .map(|(name, value)| (*name, value.to_string()))
                .collect(),
            delay: Duration::ZERO,
        }
    }
}

type Handler = Arc<dyn Fn(usize, Call) -> Answer + Send + Sync>;

async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    count: Arc<AtomicUsize>,
    handler: Handler,
) {
    let Ok(mut connection) = h2::server::handshake(stream).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let (count, handler) = (Arc::clone(&count), Arc::clone(&handler));
        tokio::spawn(async move {
            let (parts, mut body) = request.into_parts();
            let mut bytes = Vec::new();
            while let Some(Ok(data)) = body.data().await {
                bytes.extend_from_slice(&data);
            }
            assert_eq!(bytes[0], 0);
            let message = pool().get_message_by_name("acme.users.GetRequest").unwrap();
            let message = DynamicMessage::decode(message, &bytes[5..]).unwrap();
            let answer = handler(
                count.fetch_add(1, Ordering::SeqCst),
                Call {
                    path: parts.uri.path().to_string(),
                    headers: parts.headers,
                    message: serde_json::to_value(&message).unwrap(),
                },
            );
            tokio::time::sleep(answer.delay).await;
            let mut response = http::Response::builder().status(answer.status);
            for (name, value) in answer.headers {
                response = response.header(name, value);
            }
            let response = response.body(()).unwrap();
            let Ok(mut send) = respond.send_response(response, false) else {
                return;
            };
            // Split, so that a message spans frames.
            let middle = answer.body.len() / 2;
            let last = Bytes::copy_from_slice(&answer.body[middle..]);
            let _ = send.send_data(Bytes::copy_from_slice(&answer.body[..middle]), false);
            let _ = send.send_data(last, false);
            let mut trailers = HeaderMap::new();
            for (name, value) in answer.trailers {
                trailers.append(name, value.parse().unwrap());
            }
            let _ = send.send_trailers(trailers);
        });
    }
}

/// Serve on a free port, with TLS if there is a configuration for it; returns `host:port`.
fn serve_with(
    tls: Option<rustls::ServerConfig>,
    handler: impl Fn(usize, Call) -> Answer + Send + Sync + 'static,
) -> String {
    let (send, receive) = std::sync::mpsc::channel();
    let handler: Handler = Arc::new(handler);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            send.send(listener.local_addr().unwrap().to_string())
                .unwrap();
            let tls = tls.map(|config| tokio_rustls::TlsAcceptor::from(Arc::new(config)));
            let count = Arc::new(AtomicUsize::new(0));
            while let Ok((stream, _)) = listener.accept().await {
                let (count, handler, tls) = (Arc::clone(&count), Arc::clone(&handler), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        None => serve_connection(stream, count, handler).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                serve_connection(stream, count, handler).await;
                            }
                        }
                    }
                });
            }
        });
    });
    receive.recv().unwrap()
}

fn serve(handler: impl Fn(usize, Call) -> Answer + Send + Sync + 'static) -> String {
    serve_with(None, handler)
}

#[test]
fn a_call_checks_and_captures_the_response() {
    let host = serve(|_, call| {
        assert_eq!(call.path, "/acme.users.Users/Get");
        assert_eq!(call.headers["content-type"], "application/grpc");
        assert_eq!(call.headers["te"], "trailers");
        assert_eq!(call.headers["grpc-timeout"], "7S");
        assert_eq!(call.headers["x-team"], "blue");
        if call.message["userId"] == "order-12345" {
            return Answer::ok(json!({"userId": "second"}));
        }
        assert_eq!(call.message, json!({"userId": "u1", "version": "9"}));
        let mut answer = Answer::ok(json!({
            "userId": "order-12345", "kind": "KIND_ADMIN", "total": "12",
            "createdAt": "2026-01-02T03:04:05Z", "labels": [{"name": "a"}, {"name": "b"}],
        }));
        answer.trailers.push(("x-cost", "3".to_string()));
        answer
    });
    let project = Project::new(&format!(
        r#"@id = u1

### first
# @PROTO
# @timeout 7
# @assert status == OK
# @assert status == 0
# @assert header x-cost == 3
# @assert jsonpath $.kind == KIND_ADMIN
# @assert jsonpath $.count == 0
# @assert jsonpath $.total == 12
# @assert jsonpath $.createdAt == 2026-01-02T03:04:05Z
# @assert jsonpath $.labels length == 2
# @capture user = jsonpath $.userId
GRPC http://{host}/acme.users.Users/Get
X-Team: blue

{{"userId": "{{{{id}}}}", "version": 9}}

### second
# @PROTO
# @timeout 7
# @assert jsonpath $.userId == second
GRPC http://{host}/acme.users.Users/Get
X-Team: blue

{{"user_id": "{{{{user}}}}"}}
"#
    ));
    let (code, output) = project.run(&[]);
    assert_eq!(code, 0, "{output:#}");
    assert_eq!(output["results"][0]["status"], 0);
    assert_eq!(output["results"][0]["method"], "GRPC");
    assert!(!output.to_string().contains("order-12345"));

    let out = project.suzi(&["run", "a.http"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("PASS  first  0 OK"), "{text}");

    let out = project.suzi(&["check", "a.http"]);
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn an_error_status_is_a_result() {
    let host = serve(|_, _| {
        Answer::new(
            Vec::new(),
            &[("grpc-status", "5"), ("grpc-message", "no%20such user")],
        )
    });
    let request = |assert: &str| {
        Project::new(&format!(
            "# @PROTO\n{assert}GRPC http://{host}/acme.users.Users/Get\n"
        ))
    };
    let expected = "# @assert status == NOT_FOUND\n# @assert header grpc-message == no such user\n";
    let (code, output) = request(expected).run(&[]);
    assert_eq!(code, 0, "{output:#}");
    let (code, output) = request("# @assert status == OK\n").run(&[]);
    assert_eq!(code, 1);
    assert_eq!(output["results"][0]["assertions"][0]["actual"], "5");

    let project = request("");
    let (code, output) = project.run(&[]);
    assert_eq!(
        (code, &output["results"][0]["unasserted"]),
        (0, &json!(true))
    );
    let (code, output) = project.run(&["--fail-on-status"]);
    assert_eq!(code, 1);
    let error = output["results"][0]["error"].as_str().unwrap();
    assert!(error.contains("unexpected status 5 NOT_FOUND"), "{error}");
}

#[test]
fn broken_answers_are_errors() {
    let host = serve(|_, call| {
        let ok = [("grpc-status", "0")];
        match call.message["userId"].as_str().unwrap() {
            "html" => {
                let mut answer = Answer::new(b"<p>".to_vec(), &[]);
                answer.status = 404;
                answer.headers = vec![("content-type", "text/html".to_string())];
                answer
            }
            "none" => Answer::new(user(json!({})), &[]),
            "empty" => Answer::new(Vec::new(), &ok),
            "short" => Answer::new(vec![0, 0, 0, 0, 9, 1], &ok),
            "two" => Answer::new([frame(&[]), frame(&[])].concat(), &ok),
            "zip" => Answer::new(vec![1, 0, 0, 0, 0], &ok),
            "junk" => Answer::new(frame(&[0xff, 0xff]), &ok),
            _ => {
                let mut answer = Answer::ok(json!({}));
                answer.delay = Duration::from_secs(5);
                answer
            }
        }
    });
    for (id, error) in [
        (
            "html",
            "did not answer with gRPC: HTTP status 404, content type `text/html`",
        ),
        ("none", "ended without a grpc-status"),
        ("empty", "the response has no message"),
        ("short", "the response message is incomplete"),
        ("two", "more than one message"),
        ("zip", "is compressed"),
        ("junk", "not a valid `acme.users.User` message"),
        ("slow", "timed out"),
    ] {
        let project = Project::new(&format!(
            "# @PROTO\n# @timeout 1\nGRPC http://{host}/acme.users.Users/Get\n\n{{\"userId\": \"{id}\"}}\n"
        ));
        let (code, output) = project.run(&[]);
        assert_eq!(code, 1, "{id}");
        let actual = output["results"][0]["error"].as_str().unwrap();
        assert!(actual.contains(error), "{id}: {actual}");
    }
}

#[test]
fn host_binding_refuses_secret_in_grpc_body_before_connecting() {
    let project = Project::new(
        "# @PROTO\nGRPC http://127.0.0.1:9/acme.users.Users/Get\n\n{\"userId\":\"{{secret:GRPC_TOKEN}}\"}\n",
    );
    fs::write(
        project.0.join("suzi.toml"),
        "[secrets.hosts]\ngrpc_token = [\"allowed.example.test\"]\n",
    )
    .unwrap();
    let (code, json) = project.run(&[]);
    assert_eq!(code, 1, "{json:#}");
    let error = json["results"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("refused") && error.contains("not bound"),
        "{error}"
    );
}

#[test]
fn secrets_and_captures_stay_hidden() {
    let wrapped = STANDARD.encode(format!("x{SECRET}yy"));
    let blob = wrapped.clone();
    let host = serve(move |_, call| {
        assert_eq!(call.headers["authorization"], format!("Bearer {SECRET}"));
        let mut answer = Answer::ok(json!({
            "userId": "captured-88412", "blob": blob, "labels": [{"name": SECRET}],
        }));
        answer.headers.push(("x-echo", SECRET.to_string()));
        answer.trailers.push(("x-data-bin", blob.clone()));
        answer
            .trailers
            .push(("grpc-message", format!("for%20{SECRET}")));
        answer
    });
    let project = Project::new(&format!(
        "# @name get\n# @PROTO\n# @assert status == OK\n# @assert jsonpath $.labels[0].name == other\n# @capture user = jsonpath $.userId\nGRPC http://{host}/acme.users.Users/Get\nAuthorization: Bearer {{{{secret:GRPC_TOKEN}}}}\n\n{{\"userId\": \"{{{{secret:GRPC_TOKEN}}}}\"}}\n"
    ));
    let hidden = |what: &str, text: &str| {
        for value in [
            SECRET,
            "captured-88412",
            &wrapped,
            &wrapped[4..wrapped.len() - 4],
        ] {
            assert!(!text.contains(value), "{what}: {text}");
        }
    };
    for args in [
        &["run", "a.http", "--json"][..],
        &["run", "a.http", "--verbose"],
        &["run", "a.http", "--dry-run", "--json"],
        &["run", "a.http", "--record", "fixtures"],
    ] {
        let out = project.suzi(args);
        assert!(!out.stdout.is_empty());
        hidden("stdout", &String::from_utf8_lossy(&out.stdout));
        hidden("stderr", &String::from_utf8_lossy(&out.stderr));
    }
    for entry in fs::read_dir(project.0.join("fixtures")).unwrap() {
        hidden(
            "fixture",
            &fs::read_to_string(entry.unwrap().path()).unwrap(),
        );
    }

    // A value of the wrong type is quoted in the error.
    project.write(
        "a.http",
        "# @proto protos/acme/users.proto third_party\nGRPC http://127.0.0.1:1/acme.users.Users/Get\n\n{\"version\": \"{{secret:GRPC_TOKEN}}\"}\n",
    );
    let (code, output) = project.run(&[]);
    assert_eq!(code, 1);
    let error = output["results"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("not a valid `acme.users.GetRequest`"),
        "{error}"
    );
    hidden("error", &output.to_string());
}

#[test]
fn replay_needs_no_server_or_proto_file() {
    let host = serve(|_, _| Answer::ok(json!({"userId": "u1", "count": 3})));
    let project = Project::new(&format!(
        "# @name get\n# @PROTO\n# @assert status == OK\n# @assert jsonpath $.count == 3\nGRPC http://{host}/acme.users.Users/Get\n"
    ));
    assert_eq!(project.run(&["--record", "fixtures"]).0, 0);
    fs::remove_dir_all(project.0.join("protos")).unwrap();
    let (code, output) = project.run(&["--replay", "fixtures"]);
    assert_eq!(code, 0, "{output:#}");
    assert_eq!(output["results"][0]["status"], 0);

    let out = project.suzi(&["mock", "fixtures"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("gRPC call"));
    let out = project.suzi(&["export", "curl", "a.http", "--request", "get"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("gRPC call"));
}

#[test]
fn retry_poll_and_snapshot() {
    let host = serve(|count, _| match count {
        0 => Answer::new(Vec::new(), &[("grpc-status", "14")]),
        1 => Answer::ok(json!({"count": 1})),
        _ => Answer::ok(json!({"count": 2})),
    });
    let project = Project::new(&format!(
        "# @name get\n# @PROTO\n# @retry 2 delay=1ms\n# @poll 3 interval=1ms\n# @assert jsonpath $.count == 2\n# @snapshot\nGRPC http://{host}/acme.users.Users/Get\n"
    ));
    let (code, output) = project.run(&["--update-snapshots"]);
    assert_eq!(code, 0, "{output:#}");
    let (code, output) = project.run(&[]);
    assert_eq!(code, 0, "{output:#}");
}

#[test]
fn proto_problems_are_found_offline() {
    let url = "GRPC http://127.0.0.1:1/acme.users.Users";
    for (http, error) in [
        (
            format!("# @PROTO\n{url}/Nope\n"),
            "has no method `Nope`; it has `Get`, `Watch`",
        ),
        (format!("# @PROTO\n{url}/Watch\n"), "is a streaming method"),
        (
            "# @PROTO\nGRPC http://127.0.0.1:1/acme.Nope/Get\n".to_string(),
            "no service `acme.Nope` in proto file `protos/acme/users.proto`; it has `acme.users.Users`",
        ),
        (
            "# @PROTO\nGRPC http://127.0.0.1:1/Get\n".to_string(),
            "must end in /package.Service/Method",
        ),
        (format!("# @PROTO\n{url}/Get\n\n{{\"nope\": 1}}\n"), "nope"),
        (
            format!("# @proto protos/acme/users.proto\n{url}/Get\n"),
            "vendor/labels.proto",
        ),
        (
            format!("# @proto missing.proto\n{url}/Get\n"),
            "missing.proto",
        ),
    ] {
        let project = Project::new(&http);
        let (code, output) = project.json(&["check", "a.http", "--json"]);
        assert_eq!(code, 2, "{http}{output:#}");
        let message = output["errors"][0]["message"].as_str().unwrap();
        assert!(message.contains(error), "{message}");
        let (code, output) = project.run(&["--dry-run"]);
        assert_eq!(code, 1, "{http}");
        let message = output["results"][0]["error"].as_str().unwrap();
        assert!(message.contains(error), "{message}");
    }
}

/// Compiler errors quote the file, so a file that is not a `.proto` file must not get that far.
#[cfg(unix)]
#[test]
fn other_files_cannot_be_read_as_proto_files() {
    let project = Project::new(
        "# @proto linked.proto\nGRPC http://127.0.0.1:1/a.B/C\n\n### two\n# @proto importer.proto\nGRPC http://127.0.0.1:1/a.B/C\n\n### three\n# @proto outside.proto\nGRPC http://127.0.0.1:1/a.B/C\n",
    );
    project.write("notes.env", &format!("{SECRET}-other = 1\n"));
    std::os::unix::fs::symlink("notes.env", project.0.join("linked.proto")).unwrap();
    project.write(
        "importer.proto",
        "syntax = \"proto3\"; import \"notes.env\";",
    );
    let outside = project.0.with_extension("proto");
    fs::write(&outside, format!("{SECRET}-other")).unwrap();
    std::os::unix::fs::symlink(&outside, project.0.join("outside.proto")).unwrap();
    let out = project.suzi(&["check", "a.http"]);
    fs::remove_file(&outside).unwrap();
    assert_eq!(out.status.code(), Some(2));
    let text = format!("{out:?}");
    assert!(!text.contains("-other"), "{text}");
    assert!(
        text.contains("links to a file that does not end in .proto"),
        "{text}"
    );
    assert!(text.contains("must end in .proto"), "{text}");
    assert!(text.contains("escapes the request directory"), "{text}");
}

#[test]
fn tls_uses_the_custom_ca() {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let host =
        serve_with(Some(config), |_, _| Answer::ok(json!({}))).replace("127.0.0.1", "localhost");
    let project = Project::new(&format!(
        "# @PROTO\n# @assert status == OK\nGRPC https://{host}/acme.users.Users/Get\n"
    ));
    project.write("ca.pem", &cert.cert.pem());
    assert_eq!(project.run(&[]).0, 1);
    let (code, output) = project.run(&["--cacert", "ca.pem"]);
    assert_eq!(code, 0, "{output:#}");
}

#[test]
fn mcp_blocks_calls_unless_allowed() {
    use std::io::Write as _;
    let host = serve(|_, _| Answer::ok(json!({})));
    let project = Project::new(&format!(
        "# @PROTO\n# @assert status == OK\nGRPC http://{host}/acme.users.Users/Get\n"
    ));
    let call = |id: u32, extra: Value| {
        let mut arguments = json!({"pattern": "a.http"});
        arguments
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": "run_requests", "arguments": arguments}})
    };
    let messages = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        call(2, json!({})),
        call(3, json!({"allow_mutating": true})),
    ];
    let mut child = suzi_bin()
        .arg("mcp")
        .current_dir(&project.0)
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = std::io::BufRead::lines(std::io::BufReader::new(child.stdout.take().unwrap()));
    let mut answers = Vec::new();
    for message in &messages {
        writeln!(stdin, "{message}").unwrap();
        if message.get("id").is_some() {
            answers.push(lines.next().unwrap().unwrap());
        }
    }
    drop(stdin);
    child.wait().unwrap();
    assert!(answers[1].contains("is blocked"), "{}", answers[1]);
    assert!(!answers[2].contains("is blocked"), "{}", answers[2]);
    assert!(answers[2].contains("GRPC"), "{}", answers[2]);
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home).env("XDG_CONFIG_HOME", &home);
    cmd
}

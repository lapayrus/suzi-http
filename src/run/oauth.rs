//! OAuth grants, browser login, token caching, and refresh.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::body::ResolvedRequest;
use super::client::DEFAULT_REDIRECTS;
use super::redirect::{
    apply_redirect, blocked_redirect_message, followed_redirect_status, redact_blocked_origin,
    redact_origin_with_literals, redact_refused_error_message, redirect_carries_cookies,
    redirect_target, same_origin,
};
use crate::parser::{OAuthDirective, OAuthGrant};
use crate::redact::{Findings, Redactor, collect_lowercased_values};
use crate::vars::{ResolvedValue, Vars};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OAuthSession {
    pub(super) cache_key: String,
    pub(super) secret_names: BTreeSet<String>,
    pub(super) other_sensitive: bool,
}

#[derive(Debug, Clone)]
pub(super) struct CachedOAuthToken {
    pub(super) access_token: String,
    pub(super) expires_at: Option<u64>,
    pub(super) refresh_token: Option<String>,
    /// True when the refresh token came from a server response, not a configured secret.
    pub(super) server_refresh_token: bool,
    pub(super) token_url: String,
    pub(super) grant: CachedOAuthGrant,
}

#[derive(Debug, Clone)]
pub(super) enum CachedOAuthGrant {
    ClientCredentials {
        client_id: String,
        client_secret: String,
        scope: Option<String>,
    },
    Refreshable {
        client_id: String,
        client_secret: Option<String>,
        scope: Option<String>,
    },
}

pub(super) fn cached_grant_from_session(
    grant: &crate::session::SessionOAuthGrant,
) -> CachedOAuthGrant {
    match grant {
        crate::session::SessionOAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => CachedOAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
        crate::session::SessionOAuthGrant::Refreshable {
            client_id,
            client_secret,
            scope,
        } => CachedOAuthGrant::Refreshable {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
    }
}

pub(super) fn session_grant_from_cached(
    grant: &CachedOAuthGrant,
) -> crate::session::SessionOAuthGrant {
    match grant {
        CachedOAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => crate::session::SessionOAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
        CachedOAuthGrant::Refreshable {
            client_id,
            client_secret,
            scope,
        } => crate::session::SessionOAuthGrant::Refreshable {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
    }
}

fn oauth_cache_key(token_url: &str, form_body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token_url.as_bytes());
    hasher.update([0u8]);
    hasher.update(form_body.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

impl CachedOAuthToken {
    fn is_expired(&self) -> bool {
        self.expires_at
            .is_some_and(|expires_at| unix_millis_now() >= expires_at)
    }

    pub(super) fn can_refresh(&self) -> bool {
        match &self.grant {
            CachedOAuthGrant::ClientCredentials { .. } => true,
            CachedOAuthGrant::Refreshable { .. } => self
                .refresh_token
                .as_deref()
                .is_some_and(|token| !token.is_empty()),
        }
    }
}

fn record_url_credentials(known: &mut Findings, value: &str) {
    if let Ok(url) = url::Url::parse(value) {
        if !url.username().is_empty() {
            known.insert(url.username().to_string());
        }
        if let Some(password) = url.password()
            && !password.is_empty()
        {
            known.insert(password.to_string());
        }
    }
}

fn value_has_literal_credential(
    known: &mut Findings,
    value: &str,
    literals: &mut BTreeSet<String>,
) -> bool {
    if let Ok(url) = url::Url::parse(value)
        && (!url.username().is_empty() || url.password().is_some())
    {
        return true;
    }
    crate::redact::request_has_credentials("", &[], Some(value), known, literals)
}

fn resolve_tracked(
    vars: &Vars<'_>,
    raw: &str,
    known_values: &mut Findings,
    literals: &mut BTreeSet<String>,
    secret_names: &mut BTreeSet<String>,
    other_sensitive: &mut bool,
    credential: bool,
) -> Result<String, String> {
    let ResolvedValue {
        value,
        secrets,
        other_sensitive: other,
    } = vars.resolve_inner(raw, known_values)?;
    let has_secret = !secrets.is_empty();
    secret_names.extend(secrets);
    *other_sensitive |= other;
    record_url_credentials(known_values, &value);
    let _ = crate::redact::request_has_credentials(&value, &[], None, known_values, literals);
    if crate::vars::has_mixed_secret_transform(raw) {
        *other_sensitive = true;
    }
    if has_secret {
        if super::body::record_masked_literal("value", raw, vars, known_values, literals)? {
            *other_sensitive = true;
        }
    } else if credential || value_has_literal_credential(known_values, &value, literals) {
        *other_sensitive = true;
    }
    Ok(value)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_oauth(
    directive: &OAuthDirective,
    resolved: &mut ResolvedRequest,
    vars: &Vars<'_>,
    client: &reqwest::blocking::Client,
    cookie_jar: &crate::session::SessionCookieJar,
    timeout: Duration,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut Findings,
    literals: &mut BTreeSet<String>,
    no_browser: bool,
    login_timeout_secs: u64,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    has_client_identity: bool,
) -> Result<Option<OAuthSession>, String> {
    if resolved
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    {
        return Ok(None);
    }
    collect_directive_credentials(directive, vars, known_values, literals);
    let ResolvedValue {
        value: token_url,
        secrets: mut secret_names,
        mut other_sensitive,
    } = vars.resolve_inner(&directive.token_url, known_values)?;
    record_url_credentials(known_values, &token_url);
    if has_client_identity {
        other_sensitive = true;
    }
    if super::body::url_secret_in_key_position(&directive.token_url) {
        other_sensitive = true;
    }
    if !other_sensitive {
        let detection_url = if secret_names.is_empty() {
            token_url.clone()
        } else {
            let masked = vars.resolve_without_secrets(&directive.token_url, known_values)?;
            super::body::strip_empty_sensitive_query(&masked, known_values)
        };
        if super::body::url_has_literal_credentials(known_values, &detection_url, literals) {
            other_sensitive = true;
        }
    }
    let (token, cache_key) = match &directive.grant {
        OAuthGrant::Browser {
            authorize_url,
            client_id,
            client_secret,
            scope,
        } => {
            let ResolvedValue {
                value: authorize_url,
                secrets: authorize_secrets,
                other_sensitive: authorize_other,
            } = vars.resolve_inner(authorize_url, known_values)?;
            record_url_credentials(known_values, &authorize_url);
            let mut authorize_names = authorize_secrets;
            other_sensitive |= authorize_other;
            let ResolvedValue {
                value: client_id,
                secrets: client_id_secrets,
                other_sensitive: client_id_other,
            } = vars.resolve_inner(client_id, known_values)?;
            record_url_credentials(known_values, &client_id);
            authorize_names.extend(client_id_secrets.iter().cloned());
            secret_names.extend(client_id_secrets);
            other_sensitive |= client_id_other;
            let client_secret = resolve_oauth_optional_sensitive(
                client_secret,
                vars,
                known_values,
                literals,
                &mut secret_names,
                &mut other_sensitive,
            )?;
            let scope = match scope {
                Some(raw) => {
                    let ResolvedValue {
                        value: scope,
                        secrets: scope_secrets,
                        other_sensitive: _,
                    } = vars.resolve_inner(raw, known_values)?;
                    record_url_credentials(known_values, &scope);
                    authorize_names.extend(scope_secrets.iter().cloned());
                    secret_names.extend(scope_secrets);
                    Some(scope)
                }
                None => None,
            };
            // Generated callback code and PKCE verifier are sent by this flow.
            other_sensitive = true;
            if !secret_names.is_empty() && oauth_has_literal_transform(directive) {
                other_sensitive = true;
            }
            crate::policy::check(&token_url, "POST", &secret_names, secret_hosts)?;
            crate::policy::check(&authorize_url, "GET", &authorize_names, secret_hosts)?;
            acquire_browser_oauth_token(
                &token_url,
                &authorize_url,
                &client_id,
                client_secret,
                scope,
                client,
                cookie_jar,
                timeout,
                token_cache,
                known_values,
                no_browser,
                login_timeout_secs,
                secret_hosts,
                &secret_names,
                other_sensitive,
            )?
        }
        grant => {
            let grant = resolve_oauth_grant(
                grant,
                vars,
                known_values,
                literals,
                &mut secret_names,
                &mut other_sensitive,
            )?;
            if !secret_names.is_empty() && oauth_has_literal_transform(directive) {
                other_sensitive = true;
            }
            crate::policy::check(&token_url, "POST", &secret_names, secret_hosts)?;
            acquire_cached_oauth_token(
                &token_url,
                &grant,
                client,
                cookie_jar,
                timeout,
                token_cache,
                known_values,
                secret_hosts,
                &secret_names,
                other_sensitive,
            )?
        }
    };
    resolved
        .headers
        .push(("Authorization".to_string(), format!("Bearer {token}")));
    Ok(Some(OAuthSession {
        cache_key,
        secret_names,
        other_sensitive,
    }))
}

#[allow(clippy::too_many_arguments)]
fn acquire_browser_oauth_token(
    token_url: &str,
    authorize_url: &str,
    client_id: &str,
    client_secret: Option<String>,
    scope: Option<String>,
    client: &reqwest::blocking::Client,
    cookie_jar: &crate::session::SessionCookieJar,
    timeout: Duration,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut Findings,
    no_browser: bool,
    login_timeout_secs: u64,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    secret_names: &BTreeSet<String>,
    other_sensitive: bool,
) -> Result<(String, String), String> {
    let token_url = validate_endpoint(token_url, "token")?;
    let mut authorize_url = validate_endpoint(authorize_url, "authorization")?;

    let code_verifier = generate_oauth_random(32)?;
    let state = generate_oauth_random(24)?;
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|err| format!("failed to bind OAuth callback listener: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("failed to determine OAuth callback port: {err}"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    append_authorize_params(
        &mut authorize_url,
        client_id,
        &redirect_uri,
        &code_challenge,
        &state,
        scope.as_deref(),
    );

    let authorization_url = authorize_url.as_str().to_string();
    {
        let redactor = Redactor::new(known_values.iter().cloned());
        let printed = redactor.redact(&authorization_url);
        let printed =
            crate::run::redact_url_literals(&printed, known_values, known_values.url_literals());
        eprintln!("{printed}");
        let _ = std::io::stderr().flush();
    }
    known_values.insert(state.clone());
    known_values.insert(code_verifier.clone());
    if !no_browser {
        open_browser(&authorization_url);
    }

    let code = wait_for_oauth_callback(listener, &state, Duration::from_secs(login_timeout_secs))?;
    known_values.insert(code.clone());

    let grant = OAuthGrant::AuthorizationCode {
        client_id: client_id.to_string(),
        client_secret,
        code,
        redirect_uri,
        code_verifier: Some(code_verifier),
        scope,
    };
    acquire_cached_oauth_token(
        token_url.as_str(),
        &grant,
        client,
        cookie_jar,
        timeout,
        token_cache,
        known_values,
        secret_hosts,
        secret_names,
        other_sensitive,
    )
}

fn validate_endpoint(raw: &str, label: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(raw).map_err(|_| format!("invalid OAuth {label} URL"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none_or(str::is_empty) {
        return Err(format!("OAuth {label} URL must be an absolute http(s) URL"));
    }
    Ok(url)
}

fn append_authorize_params(
    url: &mut url::Url,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
    scope: Option<&str>,
) {
    let mut pairs = url.query_pairs_mut();
    pairs.append_pair("response_type", "code");
    pairs.append_pair("client_id", client_id);
    pairs.append_pair("redirect_uri", redirect_uri);
    pairs.append_pair("code_challenge", code_challenge);
    pairs.append_pair("code_challenge_method", "S256");
    pairs.append_pair("state", state);
    if let Some(scope) = scope {
        pairs.append_pair("scope", scope);
    }
}

fn generate_oauth_random(byte_len: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; byte_len];
    getrandom::fill(&mut bytes)
        .map_err(|err| format!("failed to generate OAuth PKCE randomness: {err}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let command = {
        let mut command = Command::new("open");
        command.arg(url);
        command
    };
    #[cfg(target_os = "windows")]
    let command = {
        let mut command = Command::new("cmd");
        command.args(["/C", "start", "", url]);
        command
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let command = {
        let mut command = Command::new("xdg-open");
        command.arg(url);
        command
    };
    spawn_browser_command(command);
}

fn spawn_browser_command(mut command: Command) {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else {
        return;
    };
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

fn wait_for_oauth_callback(
    listener: TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String, String> {
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("failed to configure OAuth callback listener: {err}"))?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "oauth login timeout is too large".to_string())?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("OAuth login timed out waiting for callback".to_string());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let read_timeout = remaining
                    .min(Duration::from_secs(2))
                    .max(Duration::from_millis(1));
                let _ = stream.set_read_timeout(Some(read_timeout));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                let Some((method, target)) = read_callback_request(&mut stream) else {
                    continue;
                };
                let path = target.split('?').next().unwrap_or("");
                if method != "GET" {
                    write_callback_response(
                        &mut stream,
                        405,
                        "Method Not Allowed",
                        "Method Not Allowed\n",
                        "Allow: GET\r\n",
                    );
                    continue;
                }
                if path != "/callback" {
                    write_callback_response(&mut stream, 404, "Not Found", "Not Found\n", "");
                    continue;
                }
                let query = target.split_once('?').map(|(_, query)| query).unwrap_or("");
                match validate_oauth_callback_query(query, expected_state) {
                    Ok(code) => {
                        write_callback_response(
                            &mut stream,
                            200,
                            "OK",
                            "suzi: OAuth login complete. You can close this window.\n",
                            "",
                        );
                        return Ok(code);
                    }
                    Err(err) => {
                        write_callback_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            "suzi: OAuth login failed. You can close this window.\n",
                            "",
                        );
                        return Err(err);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("OAuth callback listener failed: {err}")),
        }
    }
}

fn read_callback_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|window| window == b"\r\n\r\n") || buf.ends_with(b"\n\n") {
                    break;
                }
                if buf.len() > 16 * 1024 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    Some((method, target))
}

fn write_callback_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    extra_header: &str,
) {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n{extra_header}\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn validate_oauth_callback_query(query: &str, expected_state: &str) -> Result<String, String> {
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = form_decode(raw_key);
        let value = form_decode(raw_value);
        if params.insert(key, value).is_some() {
            return Err("OAuth callback has duplicate parameters".to_string());
        }
    }
    let error = params.get("error").map(String::as_str).unwrap_or("");
    let error_description = params
        .get("error_description")
        .map(String::as_str)
        .unwrap_or("");
    if !error.is_empty() || !error_description.is_empty() {
        return Err(match (error.is_empty(), error_description.is_empty()) {
            (false, false) => {
                format!("OAuth authorization failed: {error}: {error_description}")
            }
            (false, true) => format!("OAuth authorization failed: {error}"),
            (true, false) => format!("OAuth authorization failed: {error_description}"),
            (true, true) => unreachable!(),
        });
    }
    let state = params.get("state").map(String::as_str).unwrap_or("");
    if state.is_empty() {
        return Err("OAuth callback missing `state`".to_string());
    }
    if state != expected_state {
        return Err("OAuth callback state mismatch".to_string());
    }
    let code = params.get("code").map(String::as_str).unwrap_or("");
    if code.is_empty() {
        return Err("OAuth callback missing `code`".to_string());
    }
    Ok(code.to_string())
}

fn form_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                match (hex_value(bytes[index + 1]), hex_value(bytes[index + 2])) {
                    (Some(high), Some(low)) => {
                        out.push((high << 4) | low);
                        index += 3;
                    }
                    _ => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn cached_oauth_grant(grant: &OAuthGrant) -> Result<CachedOAuthGrant, String> {
    match grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => Ok(CachedOAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        }),
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            scope,
            ..
        }
        | OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            scope,
            ..
        } => Ok(CachedOAuthGrant::Refreshable {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        }),
        OAuthGrant::Browser { .. } => {
            Err("browser OAuth flow requires the interactive login path".to_string())
        }
    }
}

fn register_oauth_token_values(response: &OAuthTokenResponse, known_values: &mut Findings) {
    if !response.access_token.is_empty() {
        known_values.insert(response.access_token.clone());
    }
    if let Some(refresh_token) = &response.refresh_token
        && !refresh_token.is_empty()
    {
        known_values.insert(refresh_token.clone());
    }
    if let Some(id_token) = response.id_token.clone()
        && !id_token.is_empty()
    {
        known_values.add_certain(id_token, "oauth");
    }
}

#[allow(clippy::too_many_arguments)]
fn request_refreshed_oauth_token(
    token_url: &str,
    grant: &CachedOAuthGrant,
    refresh_token: Option<&str>,
    client: &reqwest::blocking::Client,
    cookie_jar: &crate::session::SessionCookieJar,
    timeout: Duration,
    known_values: &mut Findings,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    secret_names: &BTreeSet<String>,
    other_sensitive: bool,
) -> Result<OAuthTokenResponse, String> {
    let form_grant = match grant {
        CachedOAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => OAuthGrant::ClientCredentials {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            scope: scope.clone(),
        },
        CachedOAuthGrant::Refreshable {
            client_id,
            client_secret,
            scope,
        } => {
            let refresh_token = refresh_token
                .filter(|token| !token.is_empty())
                .ok_or_else(|| "OAuth token expired and cannot be refreshed".to_string())?;
            OAuthGrant::RefreshToken {
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
                refresh_token: refresh_token.to_string(),
                scope: scope.clone(),
            }
        }
    };
    let form = oauth_form_body(&form_grant);
    let response = acquire_oauth_token(
        token_url,
        &form,
        client,
        cookie_jar,
        timeout,
        known_values,
        secret_hosts,
        secret_names,
        other_sensitive,
    )?;
    register_oauth_token_values(&response, known_values);
    Ok(response)
}

fn apply_refreshed_oauth_token(entry: &mut CachedOAuthToken, response: OAuthTokenResponse) {
    entry.access_token = response.access_token;
    entry.expires_at = response.expires_at;
    if let Some(refresh_token) = response.refresh_token {
        entry.refresh_token = Some(refresh_token);
        entry.server_refresh_token = true;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn refresh_cached_oauth_token(
    key: &str,
    client: &reqwest::blocking::Client,
    cookie_jar: &crate::session::SessionCookieJar,
    timeout: Duration,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut Findings,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    secret_names: &BTreeSet<String>,
    other_sensitive: bool,
) -> Result<String, String> {
    let (token_url, grant, refresh_token, server_refresh_token) = {
        let entry = token_cache
            .get(key)
            .ok_or_else(|| "OAuth token cache entry is missing".to_string())?;
        (
            entry.token_url.clone(),
            entry.grant.clone(),
            entry.refresh_token.clone(),
            entry.server_refresh_token,
        )
    };
    let response = request_refreshed_oauth_token(
        &token_url,
        &grant,
        refresh_token.as_deref(),
        client,
        cookie_jar,
        timeout,
        known_values,
        secret_hosts,
        secret_names,
        other_sensitive || server_refresh_token,
    )?;
    let entry = token_cache
        .get_mut(key)
        .ok_or_else(|| "OAuth token cache entry is missing".to_string())?;
    apply_refreshed_oauth_token(entry, response);
    Ok(entry.access_token.clone())
}

#[allow(clippy::too_many_arguments)]
fn acquire_cached_oauth_token(
    token_url: &str,
    grant: &OAuthGrant,
    client: &reqwest::blocking::Client,
    cookie_jar: &crate::session::SessionCookieJar,
    timeout: Duration,
    token_cache: &mut BTreeMap<String, CachedOAuthToken>,
    known_values: &mut Findings,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    secret_names: &BTreeSet<String>,
    other_sensitive: bool,
) -> Result<(String, String), String> {
    let form = oauth_form_body(grant);
    let key = oauth_cache_key(token_url, &form);
    if let Some(entry) = token_cache.get(&key) {
        if !entry.is_expired() {
            return Ok((entry.access_token.clone(), key));
        }
        if !entry.can_refresh() {
            return Err("OAuth token expired and cannot be refreshed".to_string());
        }
        let token = refresh_cached_oauth_token(
            &key,
            client,
            cookie_jar,
            timeout,
            token_cache,
            known_values,
            secret_hosts,
            secret_names,
            other_sensitive,
        )?;
        return Ok((token, key));
    }
    let cached_grant = cached_oauth_grant(grant)?;
    let initial_refresh_token = match grant {
        OAuthGrant::RefreshToken { refresh_token, .. } => Some(refresh_token.clone()),
        _ => None,
    };
    let acquired = acquire_oauth_token(
        token_url,
        &form,
        client,
        cookie_jar,
        timeout,
        known_values,
        secret_hosts,
        secret_names,
        other_sensitive,
    )?;
    register_oauth_token_values(&acquired, known_values);
    let access_token = acquired.access_token.clone();
    let server_refresh_token = acquired.refresh_token.is_some();
    let refresh_token = acquired.refresh_token.or(initial_refresh_token);
    token_cache.insert(
        key.clone(),
        CachedOAuthToken {
            access_token: access_token.clone(),
            expires_at: acquired.expires_at,
            refresh_token,
            server_refresh_token,
            token_url: token_url.to_string(),
            grant: cached_grant,
        },
    );
    Ok((access_token, key))
}

fn collect_template_secrets(input: &str, names: &mut BTreeSet<String>) {
    for (name, secret) in crate::vars::template_refs(input) {
        if secret {
            names.insert(name);
        }
    }
}

fn oauth_has_literal_transform(directive: &OAuthDirective) -> bool {
    let check = crate::vars::has_literal_transform;
    if check(&directive.token_url) {
        return true;
    }
    match &directive.grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => check(client_id) || check(client_secret) || scope.as_deref().is_some_and(check),
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            refresh_token,
            scope,
        } => {
            check(client_id)
                || client_secret.as_deref().is_some_and(check)
                || check(refresh_token)
                || scope.as_deref().is_some_and(check)
        }
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            scope,
        } => {
            check(client_id)
                || client_secret.as_deref().is_some_and(check)
                || check(code)
                || check(redirect_uri)
                || code_verifier.as_deref().is_some_and(check)
                || scope.as_deref().is_some_and(check)
        }
        OAuthGrant::Browser {
            authorize_url,
            client_id,
            client_secret,
            scope,
        } => {
            check(authorize_url)
                || check(client_id)
                || client_secret.as_deref().is_some_and(check)
                || scope.as_deref().is_some_and(check)
        }
    }
}

fn collect_oauth_field_credentials(
    name: &str,
    raw: &str,
    sensitive: bool,
    vars: &Vars<'_>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) {
    let Ok(ResolvedValue { value, .. }) = vars.resolve_inner(raw, known) else {
        return;
    };
    if sensitive && !value.is_empty() {
        known.insert(value.clone());
        literals.insert(value.clone());
    }
    let _ = crate::redact::request_has_credentials(
        &value,
        &[],
        Some(&format!("{name}={value}")),
        known,
        literals,
    );
    let _ = super::body::record_masked_literal(name, raw, vars, known, literals);
}

pub(super) fn collect_directive_credentials(
    directive: &OAuthDirective,
    vars: &Vars<'_>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) {
    collect_oauth_field_credentials(
        "token_url",
        &directive.token_url,
        false,
        vars,
        known,
        literals,
    );
    match &directive.grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => {
            collect_oauth_field_credentials("client_id", client_id, false, vars, known, literals);
            collect_oauth_field_credentials(
                "client_secret",
                client_secret,
                true,
                vars,
                known,
                literals,
            );
            if let Some(scope) = scope {
                collect_oauth_field_credentials("scope", scope, false, vars, known, literals);
            }
        }
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            refresh_token,
            scope,
        } => {
            collect_oauth_field_credentials("client_id", client_id, false, vars, known, literals);
            if let Some(secret) = client_secret {
                collect_oauth_field_credentials(
                    "client_secret",
                    secret,
                    true,
                    vars,
                    known,
                    literals,
                );
            }
            collect_oauth_field_credentials(
                "refresh_token",
                refresh_token,
                true,
                vars,
                known,
                literals,
            );
            if let Some(scope) = scope {
                collect_oauth_field_credentials("scope", scope, false, vars, known, literals);
            }
        }
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            scope,
        } => {
            collect_oauth_field_credentials("client_id", client_id, false, vars, known, literals);
            if let Some(secret) = client_secret {
                collect_oauth_field_credentials(
                    "client_secret",
                    secret,
                    true,
                    vars,
                    known,
                    literals,
                );
            }
            collect_oauth_field_credentials("code", code, true, vars, known, literals);
            collect_oauth_field_credentials(
                "redirect_uri",
                redirect_uri,
                false,
                vars,
                known,
                literals,
            );
            if let Some(verifier) = code_verifier {
                collect_oauth_field_credentials(
                    "code_verifier",
                    verifier,
                    true,
                    vars,
                    known,
                    literals,
                );
            }
            if let Some(scope) = scope {
                collect_oauth_field_credentials("scope", scope, false, vars, known, literals);
            }
        }
        OAuthGrant::Browser {
            authorize_url,
            client_id,
            client_secret,
            scope,
        } => {
            collect_oauth_field_credentials(
                "authorize_url",
                authorize_url,
                false,
                vars,
                known,
                literals,
            );
            collect_oauth_field_credentials("client_id", client_id, false, vars, known, literals);
            if let Some(secret) = client_secret {
                collect_oauth_field_credentials(
                    "client_secret",
                    secret,
                    true,
                    vars,
                    known,
                    literals,
                );
            }
            if let Some(scope) = scope {
                collect_oauth_field_credentials("scope", scope, false, vars, known, literals);
            }
        }
    }
}

/// Check the `@oauth` token and authorize URLs for host-bound secrets during `--dry-run`,
/// without sending anything.
pub(super) fn check_directive_hosts(
    directive: &OAuthDirective,
    vars: &Vars<'_>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    secret_hosts: &BTreeMap<String, Vec<String>>,
) -> Result<(), String> {
    collect_directive_credentials(directive, vars, known, literals);
    let mut token_names = BTreeSet::new();
    collect_template_secrets(&directive.token_url, &mut token_names);
    let mut authorize_names = BTreeSet::new();
    let mut browser_authorize = None;
    match &directive.grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => {
            collect_template_secrets(client_id, &mut token_names);
            collect_template_secrets(client_secret, &mut token_names);
            if let Some(scope) = scope {
                collect_template_secrets(scope, &mut token_names);
            }
        }
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            refresh_token,
            scope,
        } => {
            collect_template_secrets(client_id, &mut token_names);
            if let Some(secret) = client_secret {
                collect_template_secrets(secret, &mut token_names);
            }
            collect_template_secrets(refresh_token, &mut token_names);
            if let Some(scope) = scope {
                collect_template_secrets(scope, &mut token_names);
            }
        }
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            scope,
        } => {
            collect_template_secrets(client_id, &mut token_names);
            if let Some(secret) = client_secret {
                collect_template_secrets(secret, &mut token_names);
            }
            collect_template_secrets(code, &mut token_names);
            collect_template_secrets(redirect_uri, &mut token_names);
            if let Some(verifier) = code_verifier {
                collect_template_secrets(verifier, &mut token_names);
            }
            if let Some(scope) = scope {
                collect_template_secrets(scope, &mut token_names);
            }
        }
        OAuthGrant::Browser {
            authorize_url,
            client_id,
            client_secret,
            scope,
        } => {
            browser_authorize = Some(authorize_url.as_str());
            collect_template_secrets(authorize_url, &mut authorize_names);
            collect_template_secrets(client_id, &mut token_names);
            collect_template_secrets(client_id, &mut authorize_names);
            if let Some(secret) = client_secret {
                collect_template_secrets(secret, &mut token_names);
            }
            if let Some(scope) = scope {
                collect_template_secrets(scope, &mut token_names);
                collect_template_secrets(scope, &mut authorize_names);
            }
        }
    }
    if let Ok(ResolvedValue {
        value: token_url,
        secrets,
        other_sensitive: _,
    }) = vars.resolve_inner(&directive.token_url, known)
    {
        token_names.extend(secrets);
        crate::policy::check(&token_url, "POST", &token_names, secret_hosts)?;
    }
    if let Some(authorize_url) = browser_authorize
        && let Ok(ResolvedValue {
            value: authorize_url,
            secrets,
            other_sensitive: _,
        }) = vars.resolve_inner(authorize_url, known)
    {
        authorize_names.extend(secrets);
        crate::policy::check(&authorize_url, "GET", &authorize_names, secret_hosts)?;
    }
    Ok(())
}

fn resolve_oauth_optional(
    raw: &Option<String>,
    vars: &Vars<'_>,
    known_values: &mut Findings,
    literals: &mut BTreeSet<String>,
    secret_names: &mut BTreeSet<String>,
    other_sensitive: &mut bool,
) -> Result<Option<String>, String> {
    match raw {
        Some(raw) => Ok(Some(resolve_tracked(
            vars,
            raw,
            known_values,
            literals,
            secret_names,
            other_sensitive,
            false,
        )?)),
        None => Ok(None),
    }
}

fn resolve_oauth_sensitive(
    raw: &str,
    vars: &Vars<'_>,
    known_values: &mut Findings,
    literals: &mut BTreeSet<String>,
    secret_names: &mut BTreeSet<String>,
    other_sensitive: &mut bool,
) -> Result<String, String> {
    let value = resolve_tracked(
        vars,
        raw,
        known_values,
        literals,
        secret_names,
        other_sensitive,
        true,
    )?;
    if !value.is_empty() {
        known_values.insert(value.clone());
    }
    Ok(value)
}

fn resolve_oauth_optional_sensitive(
    raw: &Option<String>,
    vars: &Vars<'_>,
    known_values: &mut Findings,
    literals: &mut BTreeSet<String>,
    secret_names: &mut BTreeSet<String>,
    other_sensitive: &mut bool,
) -> Result<Option<String>, String> {
    match raw {
        Some(raw) => Ok(Some(resolve_oauth_sensitive(
            raw,
            vars,
            known_values,
            literals,
            secret_names,
            other_sensitive,
        )?)),
        None => Ok(None),
    }
}

fn resolve_oauth_grant(
    grant: &OAuthGrant,
    vars: &Vars<'_>,
    known_values: &mut Findings,
    literals: &mut BTreeSet<String>,
    secret_names: &mut BTreeSet<String>,
    other_sensitive: &mut bool,
) -> Result<OAuthGrant, String> {
    match grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => {
            let client_id = resolve_tracked(
                vars,
                client_id,
                known_values,
                literals,
                secret_names,
                other_sensitive,
                false,
            )?;
            let client_secret = resolve_oauth_sensitive(
                client_secret,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            let scope = resolve_oauth_optional(
                scope,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            Ok(OAuthGrant::ClientCredentials {
                client_id,
                client_secret,
                scope,
            })
        }
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            refresh_token,
            scope,
        } => {
            let client_id = resolve_tracked(
                vars,
                client_id,
                known_values,
                literals,
                secret_names,
                other_sensitive,
                false,
            )?;
            let client_secret = resolve_oauth_optional_sensitive(
                client_secret,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            let refresh_token = resolve_oauth_sensitive(
                refresh_token,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            let scope = resolve_oauth_optional(
                scope,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            Ok(OAuthGrant::RefreshToken {
                client_id,
                client_secret,
                refresh_token,
                scope,
            })
        }
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            scope,
        } => {
            let client_id = resolve_tracked(
                vars,
                client_id,
                known_values,
                literals,
                secret_names,
                other_sensitive,
                false,
            )?;
            let client_secret = resolve_oauth_optional_sensitive(
                client_secret,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            let code = resolve_oauth_sensitive(
                code,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            let redirect_uri = resolve_tracked(
                vars,
                redirect_uri,
                known_values,
                literals,
                secret_names,
                other_sensitive,
                false,
            )?;
            let code_verifier = resolve_oauth_optional_sensitive(
                code_verifier,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            let scope = resolve_oauth_optional(
                scope,
                vars,
                known_values,
                literals,
                secret_names,
                other_sensitive,
            )?;
            Ok(OAuthGrant::AuthorizationCode {
                client_id,
                client_secret,
                code,
                redirect_uri,
                code_verifier,
                scope,
            })
        }
        OAuthGrant::Browser { .. } => {
            Err("browser OAuth flow requires the interactive login path".to_string())
        }
    }
}

fn oauth_form_body(grant: &OAuthGrant) -> String {
    let mut body = String::new();
    let mut push = |key: &str, value: &str| {
        if !body.is_empty() {
            body.push('&');
        }
        body.push_str(key);
        body.push('=');
        body.push_str(&form_encode(value));
    };
    match grant {
        OAuthGrant::ClientCredentials {
            client_id,
            client_secret,
            scope,
        } => {
            push("grant_type", "client_credentials");
            push("client_id", client_id);
            push("client_secret", client_secret);
            if let Some(scope) = scope {
                push("scope", scope);
            }
        }
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            refresh_token,
            scope,
        } => {
            push("grant_type", "refresh_token");
            push("client_id", client_id);
            push("refresh_token", refresh_token);
            if let Some(client_secret) = client_secret {
                push("client_secret", client_secret);
            }
            if let Some(scope) = scope {
                push("scope", scope);
            }
        }
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            code,
            redirect_uri,
            code_verifier,
            scope,
        } => {
            push("grant_type", "authorization_code");
            push("client_id", client_id);
            push("code", code);
            push("redirect_uri", redirect_uri);
            if let Some(client_secret) = client_secret {
                push("client_secret", client_secret);
            }
            if let Some(code_verifier) = code_verifier {
                push("code_verifier", code_verifier);
            }
            if let Some(scope) = scope {
                push("scope", scope);
            }
        }
        OAuthGrant::Browser { .. } => {
            unreachable!("browser grant is converted before form encoding")
        }
    }
    body
}

struct OAuthTokenResponse {
    access_token: String,
    id_token: Option<String>,
    refresh_token: Option<String>,
    expires_at: Option<u64>,
}

fn oauth_expires_at(value: &Value) -> Option<u64> {
    let seconds = value.get("expires_in")?.as_f64()?;
    if !seconds.is_finite() {
        return None;
    }
    let remaining = seconds - 30.0;
    let now = unix_millis_now();
    if remaining <= 0.0 {
        return Some(now);
    }
    const MAX_AGE_SECS: f64 = 100.0 * 365.0 * 24.0 * 60.0 * 60.0;
    let millis = (remaining.min(MAX_AGE_SECS) * 1000.0) as u64;
    Some(now.saturating_add(millis))
}

#[allow(clippy::too_many_arguments)]
fn acquire_oauth_token(
    token_url: &str,
    form_body: &str,
    client: &reqwest::blocking::Client,
    cookie_jar: &crate::session::SessionCookieJar,
    timeout: Duration,
    known_values: &mut Findings,
    secret_hosts: &BTreeMap<String, Vec<String>>,
    secret_names: &BTreeSet<String>,
    other_sensitive: bool,
) -> Result<OAuthTokenResponse, String> {
    let mut literals = BTreeSet::new();
    let _ = crate::redact::request_has_credentials(
        token_url,
        &[],
        Some(form_body),
        known_values,
        &mut literals,
    );
    literals.extend(known_values.url_literals().iter().cloned());
    let mut method = "POST".to_string();
    let mut url = token_url.to_string();
    let mut headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let mut body = Some(form_body.as_bytes().to_vec());
    let mut hops = 0usize;
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return Err("OAuth token request failed: timeout is too large".to_string());
    };
    let response = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("OAuth token request failed: timed out".to_string());
        }
        if let Err(message) = crate::policy::check(&url, &method, secret_names, secret_hosts) {
            let message = redact_refused_error_message(&message, known_values, &literals);
            collect_lowercased_values(&message, known_values);
            return Err(Redactor::new(known_values.iter().cloned()).redact(&message));
        }
        let method_value = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|err| format!("OAuth token request failed: invalid method: {err}"))?;
        // Bound OAuth secrets are refused over HTTP outside loopback by policy::check above.
        let mut builder = client.request(method_value, &url);
        for (name, value) in &headers {
            builder = builder.header(name, value);
        }
        if let Some(body) = &body {
            builder = builder.body(body.clone());
        }
        builder = builder.timeout(remaining);
        let response = builder.send().map_err(|err| {
            let message = format!("OAuth token request failed: {err}");
            redact_origin_with_literals(&message, known_values, &literals)
        })?;
        cookie_jar.add_known_values(known_values);
        let status = response.status().as_u16();
        if followed_redirect_status(status)
            && let Some(next) = redirect_target(&response)
        {
            if hops >= DEFAULT_REDIRECTS as usize {
                return Err("OAuth token request failed: too many redirects".to_string());
            }
            if !matches!(next.scheme(), "http" | "https") {
                return Err(
                    "OAuth token request failed: redirected to an unsupported URL scheme"
                        .to_string(),
                );
            }
            let current = response.url().clone();
            apply_redirect(
                status,
                &current,
                &next,
                &mut method,
                &mut headers,
                &mut body,
            );
            if let Err(message) =
                crate::policy::check(next.as_str(), &method, secret_names, secret_hosts)
            {
                let message = redact_refused_error_message(&message, known_values, &literals);
                collect_lowercased_values(&message, known_values);
                return Err(Redactor::new(known_values.iter().cloned()).redact(&message));
            }
            let policy_governed = !secret_names.is_empty()
                && secret_names
                    .iter()
                    .all(|name| crate::policy::is_bound(name, secret_hosts))
                && !other_sensitive;
            if !same_origin(&current, &next)
                && ((!policy_governed) || redirect_carries_cookies(cookie_jar, &current, &next))
            {
                let origin = crate::policy::origin_label(&next);
                let origin = redact_blocked_origin(&origin, known_values, &literals);
                let message = blocked_redirect_message(&origin);
                collect_lowercased_values(&message, known_values);
                return Err(Redactor::new(known_values.iter().cloned()).redact(&message));
            }
            url = next.to_string();
            hops += 1;
            continue;
        }
        break response;
    };
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "OAuth token request failed with HTTP {}",
            status.as_u16()
        ));
    }
    let bytes = response.bytes().map_err(|err| {
        let message = format!("OAuth token request failed: {err}");
        redact_origin_with_literals(&message, known_values, &literals)
    })?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "OAuth token response is not valid JSON".to_string())?;
    let token = value
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "OAuth token response missing `access_token`".to_string())?;
    if token.trim().is_empty() {
        return Err("OAuth token response has empty `access_token`".to_string());
    }
    let refresh_token = value
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .map(str::to_string);
    let expires_at = oauth_expires_at(&value);
    Ok(OAuthTokenResponse {
        access_token: token.to_string(),
        id_token: value
            .get("id_token")
            .and_then(Value::as_str)
            .map(str::to_string),
        refresh_token,
        expires_at,
    })
}

fn form_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            other => {
                out.push('%');
                out.push(HEX[(other >> 4) as usize] as char);
                out.push(HEX[(other & 0x0f) as usize] as char);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::{fs, path::PathBuf};

    #[test]
    fn oauth_form_encode_escapes_reserved_bytes() {
        assert_eq!(form_encode("a b&c=d/%+~-._"), "a+b%26c%3Dd%2F%25%2B~-._");
    }

    #[test]
    fn oauth_form_bodies_cover_all_grants_and_optional_fields() {
        let credentials = OAuthGrant::ClientCredentials {
            client_id: "client id&x".into(),
            client_secret: "s/+=".into(),
            scope: Some("read write".into()),
        };
        assert_eq!(
            oauth_form_body(&credentials),
            "grant_type=client_credentials&client_id=client+id%26x&client_secret=s%2F%2B%3D&scope=read+write"
        );
        let credentials_no_scope = OAuthGrant::ClientCredentials {
            client_id: "c".into(),
            client_secret: "s".into(),
            scope: None,
        };
        assert_eq!(
            oauth_form_body(&credentials_no_scope),
            "grant_type=client_credentials&client_id=c&client_secret=s"
        );

        let refresh = OAuthGrant::RefreshToken {
            client_id: "client id&x".into(),
            client_secret: Some("sec+r=t".into()),
            refresh_token: "refresh tok&en".into(),
            scope: Some("read write".into()),
        };
        assert_eq!(
            oauth_form_body(&refresh),
            "grant_type=refresh_token&client_id=client+id%26x&refresh_token=refresh+tok%26en&client_secret=sec%2Br%3Dt&scope=read+write"
        );
        let refresh_required_only = OAuthGrant::RefreshToken {
            client_id: "c".into(),
            client_secret: None,
            refresh_token: "r".into(),
            scope: None,
        };
        assert_eq!(
            oauth_form_body(&refresh_required_only),
            "grant_type=refresh_token&client_id=c&refresh_token=r"
        );

        let code = OAuthGrant::AuthorizationCode {
            client_id: "c&1".into(),
            client_secret: Some("s 2".into()),
            code: "a+b/c=".into(),
            redirect_uri: "https://app.example/cb?x=1&y=2".into(),
            code_verifier: Some("v~._-".into()),
            scope: Some("openid profile".into()),
        };
        assert_eq!(
            oauth_form_body(&code),
            "grant_type=authorization_code&client_id=c%261&code=a%2Bb%2Fc%3D&redirect_uri=https%3A%2F%2Fapp.example%2Fcb%3Fx%3D1%26y%3D2&client_secret=s+2&code_verifier=v~._-&scope=openid+profile"
        );
        let code_required_only = OAuthGrant::AuthorizationCode {
            client_id: "c".into(),
            client_secret: None,
            code: "x".into(),
            redirect_uri: "u".into(),
            code_verifier: None,
            scope: None,
        };
        assert_eq!(
            oauth_form_body(&code_required_only),
            "grant_type=authorization_code&client_id=c&code=x&redirect_uri=u"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn browser_spawn_reaps_child_process() {
        let pid_file =
            std::env::temp_dir().join(format!("suzi-browser-reaper-{}.pid", std::process::id()));
        let _ = fs::remove_file(&pid_file);
        let script = format!("echo $$ > '{}'; sleep 0.05", pid_file.display());
        let mut command = Command::new("sh");
        command.args(["-c", &script]);
        spawn_browser_command(command);
        let mut pid = None;
        for _ in 0..100 {
            if let Ok(text) = fs::read_to_string(&pid_file)
                && let Ok(value) = text.trim().parse::<u32>()
            {
                pid = Some(value);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid = pid.expect("browser helper did not start");
        let proc_path = PathBuf::from(format!("/proc/{pid}"));
        let mut reaped = false;
        for _ in 0..300 {
            if !proc_path.exists() {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = fs::remove_file(&pid_file);
        assert!(reaped, "browser helper process {pid} was not reaped");
    }
}

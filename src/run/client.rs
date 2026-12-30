//! HTTP client construction, CA certificates, and client identity.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::discovery::normalize_display_path;
use super::options::RunOptions;
use super::redirect::{redirect_carries_cookies, same_origin};
use super::results::RunFailure;
use super::timing::HttpClient;

pub(super) const DEFAULT_REDIRECTS: u8 = 10;

pub(super) fn load_cacerts(path: &Path) -> Result<Vec<reqwest::Certificate>, RunFailure> {
    let display = normalize_display_path(path);
    let pem = fs::read(path).map_err(|e| {
        RunFailure::Config(format!(
            "failed to read CA certificate bundle `{display}`: {e}"
        ))
    })?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
        RunFailure::Config(format!("invalid CA certificate bundle `{display}`: {e}"))
    })?;
    if certs.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid CA certificate bundle `{display}`: no certificates found"
        )));
    }
    Ok(certs)
}

pub(super) struct ClientIdentity {
    cert_path: PathBuf,
    key_path: PathBuf,
    identity: reqwest::Identity,
}

pub(crate) fn resolve_client_identity_paths(
    options: &RunOptions,
    config: &crate::config::ConfigSettings,
) -> Result<Option<(PathBuf, PathBuf)>, RunFailure> {
    if options.client_cert_override.is_some() || options.client_key_override.is_some() {
        return match (&options.client_cert_override, &options.client_key_override) {
            (Some(cert), Some(key)) => Ok(Some((cert.clone(), key.clone()))),
            (Some(cert), None) => Err(RunFailure::Config(format!(
                "--client-cert and --client-key must be provided together: missing --client-key for `{}`",
                normalize_display_path(cert)
            ))),
            (None, Some(key)) => Err(RunFailure::Config(format!(
                "--client-cert and --client-key must be provided together: missing --client-cert for `{}`",
                normalize_display_path(key)
            ))),
            (None, None) => unreachable!(),
        };
    }
    match (&config.client_cert, &config.client_key) {
        (Some(cert), Some(key)) => Ok(Some((cert.clone(), key.clone()))),
        (Some(cert), None) => Err(RunFailure::Config(format!(
            "config client_cert and client_key must be set together: missing client_key for `{}`",
            normalize_display_path(cert)
        ))),
        (None, Some(key)) => Err(RunFailure::Config(format!(
            "config client_cert and client_key must be set together: missing client_cert for `{}`",
            normalize_display_path(key)
        ))),
        (None, None) => Ok(None),
    }
}

pub(super) fn load_client_identity(
    cert_path: &Path,
    key_path: &Path,
) -> Result<ClientIdentity, RunFailure> {
    let cert_display = normalize_display_path(cert_path);
    let key_display = normalize_display_path(key_path);
    let cert_pem = fs::read(cert_path).map_err(|e| {
        RunFailure::Config(format!(
            "failed to read client certificate `{cert_display}`: {e}"
        ))
    })?;
    if cert_pem.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid client certificate `{cert_display}`: file is empty"
        )));
    }
    let key_pem = fs::read(key_path).map_err(|e| {
        RunFailure::Config(format!(
            "failed to read client private key `{key_display}`: {e}"
        ))
    })?;
    if key_pem.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid client private key `{key_display}`: file is empty"
        )));
    }
    let certs = reqwest::Certificate::from_pem_bundle(&cert_pem).map_err(|e| {
        RunFailure::Config(format!("invalid client certificate `{cert_display}`: {e}"))
    })?;
    if certs.is_empty() {
        return Err(RunFailure::Config(format!(
            "invalid client certificate `{cert_display}`: no certificates found"
        )));
    }
    let key_text = String::from_utf8_lossy(&key_pem);
    if ![
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
    ]
    .iter()
    .any(|label| key_text.contains(label))
    {
        return Err(RunFailure::Config(format!(
            "invalid client private key `{key_display}`: no supported private key PEM block found"
        )));
    }
    let mut combined = Vec::with_capacity(cert_pem.len() + key_pem.len() + 1);
    combined.extend_from_slice(&cert_pem);
    combined.push(b'\n');
    combined.extend_from_slice(&key_pem);
    let identity = reqwest::Identity::from_pem(&combined).map_err(|e| {
        RunFailure::Config(format!(
            "invalid client certificate/key identity (`{cert_display}` / `{key_display}`): {e}"
        ))
    })?;
    Ok(ClientIdentity {
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        identity,
    })
}

/// The client for WebSocket handshakes. The blocking one cannot upgrade a connection.
pub(super) fn async_client(
    cacerts: &[reqwest::Certificate],
    identity: Option<&ClientIdentity>,
    cookie_jar: &Arc<crate::session::SessionCookieJar>,
) -> Result<reqwest::Client, RunFailure> {
    let builder = reqwest::Client::builder()
        .http1_only()
        .cookie_provider(Arc::clone(cookie_jar));
    finish_async_client(builder, cacerts, identity)
}

/// The client for gRPC calls, which need HTTP/2 without negotiation and response trailers. gRPC
/// has its own compression, and no cookies.
pub(super) fn grpc_client(
    cacerts: &[reqwest::Certificate],
    identity: Option<&ClientIdentity>,
) -> Result<reqwest::Client, RunFailure> {
    let builder = reqwest::Client::builder()
        .http2_prior_knowledge()
        .no_gzip()
        .no_brotli()
        .no_deflate();
    finish_async_client(builder, cacerts, identity)
}

fn finish_async_client(
    builder: reqwest::ClientBuilder,
    cacerts: &[reqwest::Certificate],
    identity: Option<&ClientIdentity>,
) -> Result<reqwest::Client, RunFailure> {
    let mut builder = builder.redirect(reqwest::redirect::Policy::none());
    for cert in cacerts {
        builder = builder.add_root_certificate(cert.clone());
    }
    if let Some(identity) = identity {
        builder = builder.identity(identity.identity.clone());
    }
    builder
        .build()
        .map_err(|e| RunFailure::Config(format!("failed to build HTTP client: {e}")))
}

pub(super) fn build_client(
    timeout_secs: u64,
    cacerts: &[reqwest::Certificate],
    identity: Option<&ClientIdentity>,
    redirect_limit: u8,
    sensitive: bool,
    cookie_jar: &Arc<crate::session::SessionCookieJar>,
) -> Result<HttpClient, RunFailure> {
    let policy = if redirect_limit == 0 {
        reqwest::redirect::Policy::none()
    } else {
        let limited = reqwest::redirect::Policy::limited(redirect_limit as usize);
        let cookie_jar = Arc::clone(cookie_jar);
        reqwest::redirect::Policy::custom(move |attempt| {
            // Reqwest stores Set-Cookie headers before invoking the redirect policy. Check only
            // cookies that match the immediate request or redirect target, not the whole jar.
            if let Some(previous) = attempt.previous().last()
                && !same_origin(previous, attempt.url())
                && (sensitive || redirect_carries_cookies(&cookie_jar, previous, attempt.url()))
            {
                attempt.stop()
            } else {
                limited.redirect(attempt)
            }
        })
    };
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .cookie_provider(Arc::clone(cookie_jar))
        .referer(false)
        .redirect(policy);
    for cert in cacerts {
        builder = builder.add_root_certificate(cert.clone());
    }
    if let Some(identity) = identity {
        builder = builder.identity(identity.identity.clone());
    }
    HttpClient::build(builder).map_err(|e| {
        if let Some(identity) = identity {
            RunFailure::Config(format!(
                "invalid client certificate/key identity (`{}` / `{}`): {e}",
                normalize_display_path(&identity.cert_path),
                normalize_display_path(&identity.key_path)
            ))
        } else {
            RunFailure::Config(format!("failed to build HTTP client: {e}"))
        }
    })
}

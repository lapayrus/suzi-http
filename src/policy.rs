//! Request policy: which hosts may receive bound secrets.

use std::collections::{BTreeMap, BTreeSet};
use std::env;

use url::{Host, Url};

/// Refuse to send `secret_names` to `url` unless every bound secret allows that host and the
/// transport is HTTPS (except on loopback). Unbound secrets are allowed for 2.x.
pub fn check(
    url: &str,
    method: &str,
    secret_names: &BTreeSet<String>,
    secret_hosts: &BTreeMap<String, Vec<String>>,
) -> Result<(), String> {
    let bound: Vec<(&String, Vec<&Vec<String>>)> = secret_names
        .iter()
        .filter_map(|name| {
            let patterns: Vec<&Vec<String>> = secret_hosts
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, patterns)| patterns)
                .collect();
            (!patterns.is_empty()).then_some((name, patterns))
        })
        .collect();
    if bound.is_empty() {
        return Ok(());
    }
    let parsed = Url::parse(url).map_err(|_| {
        format!(
            "refused {method}: secret `{}` was resolved into an invalid URL",
            bound[0].0
        )
    })?;
    let host = host_name(&parsed).unwrap_or_default();
    let loopback = is_loopback(&parsed);
    let secure = matches!(parsed.scheme(), "https" | "wss");
    let origin = origin_label(&parsed);
    for (name, patterns) in bound {
        if !patterns
            .iter()
            .any(|patterns| patterns.iter().any(|pattern| host_matches(pattern, &host)))
        {
            return Err(format!(
                "refused {method} to `{origin}`: secret `{name}` is not bound to this host; add it under [secrets.hosts] {name} in suzi.toml"
            ));
        }
        if !secure && loopback && http_proxy_applies(&parsed) {
            return Err(format!(
                "refused {method} to `{origin}`: secret `{name}` over HTTP on loopback cannot be sent through a proxy; add this host to NO_PROXY or use HTTPS"
            ));
        }
        if !secure && !loopback {
            return Err(format!(
                "refused {method} to `{origin}`: secret `{name}` requires HTTPS outside loopback; use https or wss"
            ));
        }
    }
    Ok(())
}

fn http_proxy_applies(url: &Url) -> bool {
    let proxy_set = ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|key| env::var(key).is_ok_and(|value| !value.trim().is_empty()));
    if !proxy_set {
        return false;
    }
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let port = url.port_or_known_default();
    for key in ["NO_PROXY", "no_proxy"] {
        let Ok(no_proxy) = env::var(key) else {
            continue;
        };
        for pattern in no_proxy.split(',') {
            let pattern = pattern.trim();
            if pattern.is_empty() {
                continue;
            }
            if pattern == "*" {
                return false;
            }
            let (pattern_host, pattern_port) = split_no_proxy_pattern(pattern);
            if let Some(pattern_port) = pattern_port
                && Some(pattern_port) != port
            {
                continue;
            }
            let pattern_host = pattern_host
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_matches(['[', ']'])
                .to_ascii_lowercase();
            if pattern_host.is_empty() {
                continue;
            }
            if host == pattern_host || host.ends_with(&format!(".{pattern_host}")) {
                return false;
            }
        }
    }
    true
}

fn split_no_proxy_pattern(pattern: &str) -> (&str, Option<u16>) {
    if let Some(rest) = pattern.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok());
        return (host, port);
    }
    if pattern.matches(':').count() == 1
        && let Some((host, port)) = pattern.split_once(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return (host, Some(port));
    }
    (pattern, None)
}

/// True when `name` matches a `[secrets.hosts]` key, ignoring case.
pub(crate) fn is_bound(name: &str, secret_hosts: &BTreeMap<String, Vec<String>>) -> bool {
    secret_hosts
        .keys()
        .any(|key| key.eq_ignore_ascii_case(name))
}

/// True when `host` (no scheme or port) matches a configured host pattern.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.len() > suffix.len() && host.ends_with(&format!(".{suffix}"))
    } else {
        host == pattern
    }
}

/// Validate a configured host pattern for `[secrets.hosts]`.
pub fn validate_host_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("host pattern must not be empty".to_string());
    }
    if !pattern.is_ascii() {
        return Err(format!(
            "invalid host pattern `{pattern}`: use an ASCII or punycode (`xn--`) host name for internationalized domains"
        ));
    }
    if pattern
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '/' | '\\' | '@' | '?' | '#' | ','))
        || pattern.contains("://")
    {
        return Err(format!(
            "invalid host pattern `{pattern}`: use a host name such as `api.example.com` or `*.staging.example.com`"
        ));
    }
    if pattern.contains(':') {
        let raw = pattern.trim_start_matches('[').trim_end_matches(']');
        if raw.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!(
                "invalid host pattern `{pattern}`: use only the host name, without a scheme or port"
            ));
        }
    }
    if pattern.contains('*') {
        let Some(rest) = pattern.strip_prefix("*.") else {
            return Err(format!(
                "invalid host pattern `{pattern}`: a wildcard must be a leading `*.` followed by a domain"
            ));
        };
        if rest.is_empty() || rest.contains('*') || rest.starts_with('.') || rest.ends_with('.') {
            return Err(format!(
                "invalid host pattern `{pattern}`: a wildcard must be a leading `*.` followed by a domain"
            ));
        }
    }
    Ok(())
}

fn host_name(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(domain) => Some(domain.to_string()),
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

pub(crate) fn origin_label(url: &Url) -> String {
    let host = match url.host() {
        Some(Host::Domain(host)) => host.to_string(),
        Some(Host::Ipv4(host)) => host.to_string(),
        Some(Host::Ipv6(host)) => format!("[{host}]"),
        None => "unknown host".to_string(),
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    format!("{}://{authority}", url.scheme())
}

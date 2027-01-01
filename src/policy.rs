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

fn first_env(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = env::var(name) {
            return Some(value);
        }
    }
    None
}

fn valid_proxy(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    Url::parse(&normalized).is_ok()
}

fn http_proxy_applies(url: &Url) -> bool {
    if env::var_os("REQUEST_METHOD").is_some() {
        return false;
    }
    let http = first_env(&["HTTP_PROXY", "http_proxy"]).is_some_and(|value| valid_proxy(&value));
    let all = first_env(&["ALL_PROXY", "all_proxy"]).is_some_and(|value| valid_proxy(&value));
    if !http && !all {
        return false;
    }
    let no_proxy = first_env(&["NO_PROXY", "no_proxy"]).unwrap_or_default();
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    !no_proxy_excludes(&no_proxy, host)
}

fn no_proxy_excludes(no_proxy: &str, host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return no_proxy
            .split(',')
            .any(|entry| entry_matches_ip(entry.trim(), host));
    }
    no_proxy
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .any(|entry| entry_matches_domain(entry, host))
}

fn parse_network(entry: &str) -> Option<(std::net::IpAddr, u8)> {
    if let Some((address, prefix)) = entry.split_once('/') {
        let address = address.parse::<std::net::IpAddr>().ok()?;
        let prefix = prefix.parse::<u8>().ok()?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        return Some((address, prefix));
    }
    None
}

fn ip_in_network(address: std::net::IpAddr, network: std::net::IpAddr, prefix: u8) -> bool {
    match (address, network) {
        (std::net::IpAddr::V4(address), std::net::IpAddr::V4(network)) => {
            prefix == 0 || {
                let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
                u32::from(address) & mask == u32::from(network) & mask
            }
        }
        (std::net::IpAddr::V6(address), std::net::IpAddr::V6(network)) => {
            prefix == 0 || {
                let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
                u128::from(address) & mask == u128::from(network) & mask
            }
        }
        _ => false,
    }
}

fn entry_matches_ip(entry: &str, host: &str) -> bool {
    if let Some((network, prefix)) = parse_network(entry) {
        return host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| ip_in_network(address, network, prefix));
    }
    entry.parse::<std::net::IpAddr>().is_ok_and(|address| {
        host.parse::<std::net::IpAddr>()
            .is_ok_and(|host| host == address)
    })
}

fn entry_matches_domain(entry: &str, host: &str) -> bool {
    let host_len = host.len();
    let entry_len = entry.len();
    entry.eq_ignore_ascii_case(host)
        || entry
            .strip_prefix('.')
            .is_some_and(|stripped| stripped.eq_ignore_ascii_case(host))
        || (entry_len <= host_len
            && host[host_len - entry_len..].eq_ignore_ascii_case(entry)
            && (entry.starts_with('.')
                || host.as_bytes().get(host_len - entry_len - 1) == Some(&b'.')))
        || entry == "*"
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

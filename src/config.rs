use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::output::BodyLimit;
use crate::parser::is_valid_ident;
use crate::redact::{RawRedaction, RedactionRules};

pub const CONFIG_FILE: &str = "suzi.toml";

/// Secret storage backend selected by `[secrets] backend` (default: file).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecretBackend {
    #[default]
    File,
    Keyring,
    Command,
}

impl SecretBackend {
    fn parse(value: &toml::Value, display: &str) -> Result<Self, String> {
        match value {
            toml::Value::String(s) if s == "file" => Ok(Self::File),
            toml::Value::String(s) if s == "keyring" => Ok(Self::Keyring),
            toml::Value::String(s) if s == "command" => Ok(Self::Command),
            _ => Err(format!(
                "config `{display}`: [secrets] backend must be \"file\", \"keyring\", or \"command\""
            )),
        }
    }
}

fn secret_backend_name(backend: SecretBackend) -> &'static str {
    match backend {
        SecretBackend::File => "file",
        SecretBackend::Keyring => "keyring",
        SecretBackend::Command => "command",
    }
}

fn raw_secret_backend(raw: &RawConfig, display: &str) -> Result<SecretBackend, String> {
    match raw.secrets.backend.as_ref() {
        Some(value) => SecretBackend::parse(value, display),
        None => Ok(SecretBackend::default()),
    }
}

/// Effective settings resolved from a project config and `--env` selection.
#[derive(Debug, Clone, Default)]
pub struct ConfigSettings {
    pub timeout_secs: Option<u64>,
    pub body_limit: Option<BodyLimit>,
    pub session: Option<String>,
    pub env_file: Option<PathBuf>,
    pub cacert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub env_vars: BTreeMap<String, String>,
    pub secret_backend: SecretBackend,
    pub secret_commands: BTreeMap<String, Vec<String>>,
    pub policy: crate::policy::Policy,
    pub redaction: RedactionRules,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default)]
    environments: BTreeMap<String, RawEnvironment>,
    #[serde(default)]
    secrets: RawSecrets,
    #[serde(default)]
    policy: RawPolicy,
    #[serde(default)]
    redact: RawRedaction,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUserConfig {
    #[serde(default)]
    policy: RawPolicy,
    #[serde(default)]
    redact: RawRedaction,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    allow_hosts: Option<toml::Value>,
    #[serde(default)]
    environments: BTreeMap<String, RawPolicyEnvironment>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyEnvironment {
    read_only: Option<toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecrets {
    backend: Option<toml::Value>,
    #[serde(default)]
    hosts: BTreeMap<String, toml::Value>,
    #[serde(default)]
    commands: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    timeout_secs: Option<u64>,
    body_limit: Option<toml::Value>,
    session: Option<String>,
    env_file: Option<String>,
    cacert: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawEnvironment {
    env_file: Option<String>,
    #[serde(flatten)]
    vars: BTreeMap<String, toml::Value>,
}

fn display_path(path: &Path, root: &Path) -> String {
    let canonical_path;
    let display = if let Ok(rel) = path.strip_prefix(root) {
        rel
    } else if let Ok(canonical) = fs::canonicalize(path) {
        canonical_path = canonical;
        fs::canonicalize(root)
            .ok()
            .and_then(|canonical_root| canonical_path.strip_prefix(&canonical_root).ok())
            .unwrap_or(path)
    } else {
        path
    };
    let s = display.to_string_lossy().into_owned();
    #[cfg(windows)]
    let s = s.replace('\\', "/");
    s
}

fn parse_secret_hosts(
    key: &str,
    value: &toml::Value,
    display: &str,
) -> Result<Vec<String>, String> {
    if !crate::secrets::is_valid_name(key) {
        return Err(format!(
            "config `{display}`: [secrets.hosts] key `{key}` is not a valid secret name (must match [A-Za-z_][A-Za-z0-9_]*)"
        ));
    }
    let toml::Value::Array(items) = value else {
        return Err(format!(
            "config `{display}`: [secrets.hosts] `{key}` must be an array of host names"
        ));
    };
    items
        .iter()
        .map(|item| match item {
            toml::Value::String(host) => crate::policy::validate_host_pattern(host)
                .map(|()| host.clone())
                .map_err(|problem| {
                    format!("config `{display}`: [secrets.hosts] `{key}`: {problem}")
                }),
            _ => Err(format!(
                "config `{display}`: [secrets.hosts] `{key}` must be an array of strings"
            )),
        })
        .collect()
}

fn parse_secret_command(
    key: &str,
    value: &toml::Value,
    display: &str,
) -> Result<Vec<String>, String> {
    if !crate::secrets::is_valid_name(key) {
        return Err(format!(
            "config `{display}`: [secrets.commands] key `{key}` is not a valid secret name (must match [A-Za-z_][A-Za-z0-9_]*)"
        ));
    }
    let toml::Value::Array(items) = value else {
        return Err(format!(
            "config `{display}`: [secrets.commands] `{key}` must be an array of strings (program followed by arguments)"
        ));
    };
    let mut argv = Vec::with_capacity(items.len());
    for item in items {
        let toml::Value::String(text) = item else {
            return Err(format!(
                "config `{display}`: [secrets.commands] `{key}` must be an array of strings (program followed by arguments)"
            ));
        };
        if text.contains('\0') {
            return Err(format!(
                "config `{display}`: [secrets.commands] `{key}` must not contain NUL bytes"
            ));
        }
        argv.push(text.clone());
    }
    match argv.first() {
        Some(program) if !program.is_empty() => Ok(argv),
        _ => Err(format!(
            "config `{display}`: [secrets.commands] `{key}` must start with a non-empty program name"
        )),
    }
}

fn parse_secret_commands(
    commands: &BTreeMap<String, toml::Value>,
    display: &str,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut parsed = BTreeMap::new();
    for (key, value) in commands {
        parsed.insert(key.clone(), parse_secret_command(key, value, display)?);
    }
    Ok(parsed)
}

fn parse_policy_allow_hosts(
    value: Option<&toml::Value>,
    display: &str,
) -> Result<Option<Vec<String>>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let toml::Value::Array(items) = value else {
        return Err(format!(
            "config `{display}`: [policy] allow_hosts must be an array of host names"
        ));
    };
    let mut hosts = Vec::with_capacity(items.len());
    for item in items {
        let toml::Value::String(host) = item else {
            return Err(format!(
                "config `{display}`: [policy] allow_hosts must be an array of strings"
            ));
        };
        crate::policy::validate_host_pattern(host)
            .map_err(|problem| format!("config `{display}`: [policy] allow_hosts: {problem}"))?;
        hosts.push(host.clone());
    }
    Ok(Some(hosts))
}

fn parse_policy_read_only(
    value: Option<&toml::Value>,
    display: &str,
    environment: &str,
) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(toml::Value::Boolean(flag)) => Ok(*flag),
        Some(_) => Err(format!(
            "config `{display}`: [policy.environments.{environment}] read_only must be true or false"
        )),
    }
}

fn policy_problems(raw: &RawPolicy, display: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if let Err(problem) = parse_policy_allow_hosts(raw.allow_hosts.as_ref(), display) {
        problems.push(problem);
    }
    for (name, environment) in &raw.environments {
        if let Err(problem) = parse_policy_read_only(environment.read_only.as_ref(), display, name)
        {
            problems.push(problem);
        }
    }
    problems
}

fn intersect_host_pattern(left: &str, right: &str) -> Option<String> {
    let left_wild = left.strip_prefix("*.");
    let right_wild = right.strip_prefix("*.");
    match (left_wild, right_wild) {
        (None, None) => crate::policy::host_matches(left, right).then(|| left.to_string()),
        (None, Some(_)) => crate::policy::host_matches(right, left).then(|| left.to_string()),
        (Some(_), None) => crate::policy::host_matches(left, right).then(|| right.to_string()),
        (Some(left_suffix), Some(right_suffix)) => {
            let left_lower = left_suffix.to_ascii_lowercase();
            let right_lower = right_suffix.to_ascii_lowercase();
            if left_lower == right_lower || left_lower.ends_with(&format!(".{right_lower}")) {
                Some(left.to_string())
            } else if right_lower.ends_with(&format!(".{left_lower}")) {
                Some(right.to_string())
            } else {
                None
            }
        }
    }
}

fn intersect_allow_hosts(
    project: Option<Vec<String>>,
    user: Option<Vec<String>>,
) -> Option<Vec<String>> {
    match (project, user) {
        (None, None) => None,
        (Some(hosts), None) | (None, Some(hosts)) => Some(hosts),
        (Some(project), Some(user)) => {
            let mut merged = Vec::new();
            for left in &project {
                for right in &user {
                    if let Some(pattern) = intersect_host_pattern(left, right)
                        && !merged
                            .iter()
                            .any(|existing: &String| existing.eq_ignore_ascii_case(&pattern))
                    {
                        merged.push(pattern);
                    }
                }
            }
            Some(merged)
        }
    }
}

fn parse_raw_body_limit(
    value: Option<&toml::Value>,
    display: &str,
) -> Result<Option<BodyLimit>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let limit = match value {
        toml::Value::Integer(n) if *n >= 0 => usize::try_from(*n)
            .map(BodyLimit::Bytes)
            .map_err(|_| "must fit in a byte count".to_string())?,
        toml::Value::String(s) if s == "full" => BodyLimit::Full,
        toml::Value::Integer(_) => {
            return Err(format!(
                "config `{display}`: [defaults] body_limit must be a non-negative integer or \"full\""
            ));
        }
        _ => {
            return Err(format!(
                "config `{display}`: [defaults] body_limit must be a non-negative integer or \"full\""
            ));
        }
    };
    Ok(Some(limit))
}

fn resolve_relative(base_dir: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

#[derive(Debug, Clone)]
struct ConfigLocation {
    path: Option<PathBuf>,
    display: String,
    discovered: bool,
}

fn check_config_confined(path: &Path, root: &Path, display: &str) -> Result<(), String> {
    let canonical_root = fs::canonicalize(root).map_err(|err| {
        format!(
            "failed to resolve server root `{}`: {err}",
            display_path(root, root)
        )
    })?;
    let outside = || format!("config `{display}` is outside the server root");
    match fs::canonicalize(path) {
        Ok(canonical) if canonical.starts_with(&canonical_root) => Ok(()),
        Ok(_) => Err(outside()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut existing = path.to_path_buf();
            loop {
                match fs::canonicalize(&existing) {
                    Ok(canonical) if canonical.starts_with(&canonical_root) => return Ok(()),
                    Ok(_) => return Err(outside()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        if !existing.pop() {
                            return Err(outside());
                        }
                    }
                    Err(err) => {
                        return Err(format!("failed to resolve config `{display}`: {err}"));
                    }
                }
            }
        }
        Err(err) => Err(format!("failed to resolve config `{display}`: {err}")),
    }
}

/// Walk upward from `root` for the closest `suzi.toml`, stopping at `.git` or the filesystem root.
/// With `confine_to_root`, only `root/suzi.toml` is considered and symlinks outside `root` are rejected.
fn discover_upward(root: &Path, confine_to_root: bool) -> Result<(Option<PathBuf>, bool), String> {
    let start = fs::canonicalize(root).map_err(|err| {
        format!(
            "failed to resolve working directory `{}` for config discovery: {err}",
            display_path(root, root)
        )
    })?;
    let boundary = if confine_to_root {
        Some(start.clone())
    } else {
        None
    };
    for dir in start.ancestors() {
        let candidate = dir.join(CONFIG_FILE);
        let display = display_path(&candidate, root);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                if let Some(boundary) = &boundary {
                    let canonical = fs::canonicalize(&candidate)
                        .map_err(|err| format!("failed to resolve config `{display}`: {err}"))?;
                    if !canonical.starts_with(boundary) {
                        return Err(format!("config `{display}` is outside the server root"));
                    }
                }
                return Ok((Some(candidate), dir != start));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("failed to inspect config `{display}`: {err}"));
            }
        }
        if confine_to_root || dir.join(".git").exists() {
            break;
        }
    }
    Ok((None, false))
}

fn resolve_location(
    explicit: Option<&Path>,
    root: &Path,
    discover: bool,
    confine_to_root: bool,
) -> Result<ConfigLocation, String> {
    if let Some(path) = explicit {
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        let display = display_path(&path, root);
        if confine_to_root {
            check_config_confined(&path, root, &display)?;
        }
        return Ok(ConfigLocation {
            path: Some(path),
            display,
            discovered: false,
        });
    }
    if discover {
        let (found, discovered) = discover_upward(root, confine_to_root)?;
        if let Some(path) = found {
            let display = display_path(&path, root);
            return Ok(ConfigLocation {
                path: Some(path),
                display,
                discovered,
            });
        }
        return Ok(ConfigLocation {
            path: None,
            display: CONFIG_FILE.to_string(),
            discovered: false,
        });
    }
    let path = root.join(CONFIG_FILE);
    let display = display_path(&path, root);
    let exists = match fs::symlink_metadata(&path) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!("failed to inspect config `{display}`: {err}"));
        }
    };
    if !exists {
        return Ok(ConfigLocation {
            path: None,
            display,
            discovered: false,
        });
    }
    if confine_to_root {
        check_config_confined(&path, root, &display)?;
    }
    Ok(ConfigLocation {
        path: Some(path),
        display,
        discovered: false,
    })
}

fn config_parse_error(display: &str, content: &str, err: &toml::de::Error) -> String {
    let location = err
        .span()
        .map(|span| {
            let (line, column) = line_column(content, span.start);
            format!(" at line {line}, column {column}")
        })
        .unwrap_or_default();
    // TOML's Display embeds the source line and typed value; keep only location, and the
    // unknown-field name when present (serde's deny_unknown_fields message has no values).
    let detail = if err.message().starts_with("unknown field") {
        format!(": {}", err.message())
    } else {
        ": invalid TOML".to_string()
    };
    format!("failed to parse config `{display}`{location}{detail}")
}

fn line_column(content: &str, byte_index: usize) -> (usize, usize) {
    let mut line = 1;
    let mut column = 1;
    let mut consumed = 0;
    for ch in content.chars() {
        if consumed >= byte_index {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
        consumed += ch.len_utf8();
    }
    (line, column)
}

fn parse_with_options(
    explicit: Option<&Path>,
    root: &Path,
    discover: bool,
    confine_to_root: bool,
) -> Result<(RawConfig, ConfigLocation), String> {
    let location = resolve_location(explicit, root, discover, confine_to_root)?;
    let display = &location.display;
    let content = match location.path.as_deref() {
        Some(path) => Some(
            fs::read_to_string(path)
                .map_err(|err| format!("failed to read config `{display}`: {err}"))?,
        ),
        None => None,
    };
    let raw: RawConfig = match content {
        Some(content) => {
            toml::from_str(&content).map_err(|err| config_parse_error(display, &content, &err))?
        }
        None => RawConfig::default(),
    };
    Ok((raw, location))
}

/// Every invalid value in a config that parsed.
fn invalid_values(raw: &RawConfig, display: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if raw.defaults.timeout_secs == Some(0) {
        problems.push(format!(
            "config `{display}`: [defaults] timeout_secs must be greater than 0 seconds"
        ));
    }
    if let Err(problem) = parse_raw_body_limit(raw.defaults.body_limit.as_ref(), display) {
        problems.push(problem);
    }
    if let Some(backend) = raw.secrets.backend.as_ref()
        && let Err(problem) = SecretBackend::parse(backend, display)
    {
        problems.push(problem);
    }
    for (key, value) in &raw.secrets.hosts {
        if let Err(problem) = parse_secret_hosts(key, value, display) {
            problems.push(problem);
        }
    }
    for (key, value) in &raw.secrets.commands {
        if let Err(problem) = parse_secret_command(key, value, display) {
            problems.push(problem);
        }
    }
    problems.extend(policy_problems(&raw.policy, display));
    for problem in crate::redact::validate_raw(&raw.redact, true) {
        problems.push(format!("config `{display}`: {problem}"));
    }
    if let Some(session) = raw.defaults.session.as_deref()
        && !crate::session::is_valid_name(session)
    {
        problems.push(format!(
            "config `{display}`: [defaults] invalid session name (must match [A-Za-z0-9_.-]+)"
        ));
    }
    for (name, env) in &raw.environments {
        for (key, value) in &env.vars {
            if !is_valid_ident(key) {
                problems.push(format!(
                    "config `{display}`: environment `{name}` key `{key}` is not a valid variable name (must match [A-Za-z_][A-Za-z0-9_]*)"
                ));
            } else if key == "read_only" && !matches!(value, toml::Value::String(_)) {
                problems.push(format!(
                    "config `{display}`: environment `{name}` key `read_only` is a plain variable; put read_only under [policy.environments.{name}]"
                ));
            } else if !matches!(value, toml::Value::String(_)) {
                problems.push(format!(
                    "config `{display}`: environment `{name}` value for `{key}` must be a string"
                ));
            }
        }
    }
    problems
}

fn trust_problem(location: &ConfigLocation, raw: &RawConfig) -> Option<String> {
    let path = location.path.as_deref()?;
    let commands = parse_secret_commands(&raw.secrets.commands, &location.display).ok()?;
    let backend = raw_secret_backend(raw, &location.display).ok()?;
    let allow: Vec<String> = raw
        .redact
        .allow
        .iter()
        .map(|entry| entry.jsonpath.clone())
        .collect();
    crate::trust::check(
        path,
        &location.display,
        secret_backend_name(backend),
        &commands,
        &allow,
    )
    .err()
}

/// Every problem in the implicit project config and the user config; `load` stops at the first one.
pub(crate) fn problems(root: &Path, confine_to_root: bool) -> Vec<String> {
    let mut problems = match parse_with_options(None, root, false, confine_to_root) {
        Ok((raw, location)) => {
            let mut problems = invalid_values(&raw, &location.display);
            if problems.is_empty()
                && let Some(problem) = trust_problem(&location, &raw)
            {
                problems.push(problem);
            }
            problems
        }
        Err(problem) => vec![problem],
    };
    if let Err(problem) = load_user_config() {
        problems.push(problem);
    }
    problems
}

pub(crate) fn user_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(xdg).join("suzi"));
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|value| !value.is_empty())
        .map(|home| PathBuf::from(home).join(".config/suzi"))
}

fn user_config_path() -> Option<PathBuf> {
    user_config_dir().map(|dir| dir.join("config.toml"))
}

/// Load the user-level policy and redaction rules from `~/.config/suzi/config.toml` (or
/// `$XDG_CONFIG_HOME/suzi/config.toml`). A missing file is empty.
fn load_user_config() -> Result<(RawUserConfig, String), String> {
    let Some(path) = user_config_path() else {
        return Ok((RawUserConfig::default(), String::new()));
    };
    let display = path.to_string_lossy().into_owned();
    let content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((RawUserConfig::default(), display));
        }
        Err(err) => return Err(format!("failed to read config `{display}`: {err}")),
    };
    let raw: RawUserConfig =
        toml::from_str(&content).map_err(|err| config_parse_error(&display, &content, &err))?;
    if let Some(problem) = crate::redact::validate_raw(&raw.redact, true)
        .into_iter()
        .next()
    {
        return Err(format!("config `{display}`: {problem}"));
    }
    if let Some(problem) = policy_problems(&raw.policy, &display).into_iter().next() {
        return Err(problem);
    }
    Ok((raw, display))
}

fn read_raw_with_options(
    explicit: Option<&Path>,
    root: &Path,
    discover: bool,
    confine_to_root: bool,
) -> Result<(RawConfig, ConfigLocation), String> {
    let (raw, location) = parse_with_options(explicit, root, discover, confine_to_root)?;
    if let Some(problem) = invalid_values(&raw, &location.display).into_iter().next() {
        return Err(problem);
    }
    if let Some(problem) = trust_problem(&location, &raw) {
        return Err(problem);
    }
    Ok((raw, location))
}

fn load_with_options(
    explicit: Option<&Path>,
    root: &Path,
    env_name: Option<&str>,
    discover: bool,
    confine_to_root: bool,
) -> Result<(ConfigSettings, ConfigLocation), String> {
    let (raw, location) = read_raw_with_options(explicit, root, discover, confine_to_root)?;
    let display = &location.display;
    let secret_backend = raw_secret_backend(&raw, display)?;

    let mut environments = BTreeMap::new();
    for (name, env) in raw.environments {
        let mut vars = BTreeMap::new();
        for (key, value) in env.vars {
            if let toml::Value::String(value) = value {
                vars.insert(key, value);
            }
        }
        environments.insert(name, (env.env_file, vars));
    }

    let base_dir = location
        .path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(root);
    let body_limit = parse_raw_body_limit(raw.defaults.body_limit.as_ref(), display)?;
    let mut secret_commands = parse_secret_commands(&raw.secrets.commands, display)?;
    for argv in secret_commands.values_mut() {
        let Some(program) = argv.first_mut() else {
            continue;
        };
        if (program.contains('/') || program.contains('\\'))
            && !Path::new(program.as_str()).is_absolute()
        {
            *program = base_dir
                .join(program.as_str())
                .to_string_lossy()
                .into_owned();
        }
    }
    let mut secret_hosts = BTreeMap::new();
    for (key, value) in &raw.secrets.hosts {
        secret_hosts.insert(key.clone(), parse_secret_hosts(key, value, display)?);
    }
    let (user, user_display) = load_user_config()?;
    let project_allow_hosts = parse_policy_allow_hosts(raw.policy.allow_hosts.as_ref(), display)?;
    let user_allow_hosts =
        parse_policy_allow_hosts(user.policy.allow_hosts.as_ref(), &user_display)?;
    let allow_hosts = intersect_allow_hosts(project_allow_hosts, user_allow_hosts);
    let mut read_only_environment = None;
    if let Some(name) = env_name {
        let project_read_only = match raw.policy.environments.get(name) {
            Some(environment) => {
                parse_policy_read_only(environment.read_only.as_ref(), display, name)?
            }
            None => false,
        };
        let user_read_only = match user.policy.environments.get(name) {
            Some(environment) => {
                parse_policy_read_only(environment.read_only.as_ref(), &user_display, name)?
            }
            None => false,
        };
        if project_read_only || user_read_only {
            read_only_environment = Some(name.to_string());
        }
    }
    let mut redact_raw = raw.redact;
    redact_raw.merge(user.redact);
    let redaction = RedactionRules::default()
        .with_raw(&redact_raw, true)
        .map_err(|problem| format!("config `{display}`: {problem}"))?;
    let mut settings = ConfigSettings {
        timeout_secs: raw.defaults.timeout_secs,
        body_limit,
        session: raw.defaults.session,
        env_file: raw
            .defaults
            .env_file
            .as_deref()
            .map(|value| resolve_relative(base_dir, value)),
        cacert: raw
            .defaults
            .cacert
            .as_deref()
            .map(|value| resolve_relative(base_dir, value)),
        client_cert: raw
            .defaults
            .client_cert
            .as_deref()
            .map(|value| resolve_relative(base_dir, value)),
        client_key: raw
            .defaults
            .client_key
            .as_deref()
            .map(|value| resolve_relative(base_dir, value)),
        env_vars: BTreeMap::new(),
        secret_backend,
        secret_commands,
        policy: crate::policy::Policy {
            allow_hosts,
            secret_hosts,
            read_only_environment,
        },
        redaction,
    };
    if let Some(name) = env_name {
        let Some((env_file, vars)) = environments.remove(name) else {
            return Err(format!(
                "config `{display}`: unknown environment `{name}` (define [environments.{name}])"
            ));
        };
        if let Some(env_file) = env_file {
            settings.env_file = Some(resolve_relative(base_dir, &env_file));
        }
        settings.env_vars = vars;
    }
    Ok((settings, location))
}

/// Load `<root>/suzi.toml` (or an explicit `--config` path) and select `[environments.<env_name>]`.
/// A missing implicit config is empty; an explicit missing/unreadable/malformed config is an error.
pub fn load(
    explicit: Option<&Path>,
    root: &Path,
    env_name: Option<&str>,
) -> Result<ConfigSettings, String> {
    load_with_options(explicit, root, env_name, false, false).map(|(settings, _)| settings)
}

/// Load config with optional opt-in upward discovery and optional server-root confinement.
pub fn load_with_discovery(
    explicit: Option<&Path>,
    root: &Path,
    env_name: Option<&str>,
    discover: bool,
    confine_to_root: bool,
) -> Result<ConfigSettings, String> {
    load_with_options(explicit, root, env_name, discover, confine_to_root)
        .map(|(settings, _)| settings)
}

/// Sorted `[environments.<name>]` names from the implicit project config; missing config is empty.
pub fn environment_names(root: &Path) -> Result<Vec<String>, String> {
    environment_names_with_options(None, root, false, false)
}

/// Sorted environment names with optional explicit config, discovery, and confinement.
pub fn environment_names_with_options(
    explicit: Option<&Path>,
    root: &Path,
    discover: bool,
    confine_to_root: bool,
) -> Result<Vec<String>, String> {
    let (raw, _) = read_raw_with_options(explicit, root, discover, confine_to_root)?;
    Ok(raw.environments.into_keys().collect())
}

/// Suggestion for a `load` error about an environment the config does not define. A confined caller
/// is only told about the environments that `list_environments` shows.
pub(crate) fn environment_hint(
    message: &str,
    explicit: Option<&Path>,
    root: &Path,
    env_name: Option<&str>,
    discover: bool,
    confine_to_root: bool,
) -> Option<String> {
    let env_name = env_name?;
    if !message.contains("unknown environment `") {
        return None;
    }
    let mut names =
        environment_names_with_options(explicit, root, discover, confine_to_root).ok()?;
    if confine_to_root {
        let listed = environment_names_with_options(None, root, false, true).ok()?;
        let defined = names.len();
        names.retain(|name| listed.contains(name));
        if names.is_empty() && defined > 0 {
            return None;
        }
    }
    let redactor = crate::hints::redactor(root, &BTreeMap::new())?;
    let names = names.iter().map(String::as_str).collect();
    crate::hints::suggest("environment", &[env_name], &names, &redactor)
}

/// Every place project config can define plain variables, whichever environment is selected.
#[derive(Debug, Default)]
pub(crate) struct VariableSources {
    pub names: std::collections::BTreeSet<String>,
    /// `(filesystem path, display path)` of each configured env file.
    pub env_files: Vec<(PathBuf, String)>,
    /// Secret names bound to hosts under `[secrets.hosts]`.
    pub bound_secrets: std::collections::BTreeSet<String>,
}

pub(crate) fn variable_sources(
    root: &Path,
    confine_to_root: bool,
) -> Result<VariableSources, String> {
    let (raw, location) = read_raw_with_options(None, root, false, confine_to_root)?;
    let _ = load_user_config()?;
    let base_dir = location
        .path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(root);
    let mut sources = VariableSources {
        bound_secrets: raw
            .secrets
            .hosts
            .into_keys()
            .map(|name| name.to_ascii_uppercase())
            .collect(),
        ..VariableSources::default()
    };
    let mut env_files: Vec<String> = raw.defaults.env_file.into_iter().collect();
    for environment in raw.environments.into_values() {
        sources.names.extend(environment.vars.into_keys());
        env_files.extend(environment.env_file);
    }
    env_files.sort();
    env_files.dedup();
    sources.env_files = env_files
        .iter()
        .map(|value| {
            let path = resolve_relative(base_dir, value);
            let display = display_path(&path, root);
            (path, display)
        })
        .collect();
    Ok(sources)
}

fn display_option(path: Option<&Path>, root: &Path) -> serde_json::Value {
    match path {
        Some(path) => serde_json::Value::String(display_path(path, root)),
        None => serde_json::Value::Null,
    }
}

/// Record approval of the project config's command secrets and `[[redact.allow]]` entries.
/// Returns the display path of the approved config.
pub fn trust_project(
    explicit: Option<&Path>,
    root: &Path,
    discover: bool,
    confine_to_root: bool,
) -> Result<String, String> {
    let (raw, location) = parse_with_options(explicit, root, discover, confine_to_root)?;
    if let Some(problem) = invalid_values(&raw, &location.display).into_iter().next() {
        return Err(problem);
    }
    let Some(path) = location.path.as_deref() else {
        return Err(format!(
            "nothing to trust: no config file at `{}`",
            location.display
        ));
    };
    let commands = parse_secret_commands(&raw.secrets.commands, &location.display)?;
    let backend = raw_secret_backend(&raw, &location.display)?;
    let allow: Vec<String> = raw
        .redact
        .allow
        .iter()
        .map(|entry| entry.jsonpath.clone())
        .collect();
    crate::trust::approve(
        path,
        &location.display,
        secret_backend_name(backend),
        &commands,
        &allow,
    )?;
    Ok(location.display)
}

/// Redacted effective settings document for `suzi config show --json` and MCP discovery.
pub fn show_value(
    explicit: Option<&Path>,
    root: &Path,
    env_name: Option<&str>,
    discover: bool,
    confine_to_root: bool,
) -> Result<serde_json::Value, String> {
    let (settings, location) =
        load_with_options(explicit, root, env_name, discover, confine_to_root)?;
    let timeout_secs = settings
        .timeout_secs
        .unwrap_or(crate::run::DEFAULT_TIMEOUT_SECS);
    let body_limit = match settings.body_limit.unwrap_or_default() {
        BodyLimit::Bytes(bytes) => serde_json::json!(bytes),
        BodyLimit::Full => serde_json::json!("full"),
    };
    let secret_backend = secret_backend_name(settings.secret_backend);
    let env_vars: BTreeMap<&str, &str> = settings
        .env_vars
        .keys()
        .map(|key| (key.as_str(), "***"))
        .collect();
    let config = match &location.path {
        Some(_) => serde_json::Value::String(location.display),
        None => serde_json::Value::Null,
    };
    Ok(serde_json::json!({
        "config": config,
        "discovered": location.discovered,
        "env": env_name,
        "settings": {
            "timeout_secs": timeout_secs,
            "body_limit": body_limit,
            "session": settings.session,
            "env_file": display_option(settings.env_file.as_deref(), root),
            "cacert": display_option(settings.cacert.as_deref(), root),
            "client_cert": display_option(settings.client_cert.as_deref(), root),
            "client_key": display_option(settings.client_key.as_deref(), root),
            "secret_backend": secret_backend,
            "secret_commands": settings.secret_commands,
            "secret_hosts": settings.policy.secret_hosts,
            "policy": {
                "allow_hosts": settings.policy.allow_hosts,
                "read_only": settings.policy.read_only_environment.is_some(),
            },
            "env_vars": env_vars,
            "redaction": settings.redaction.describe(),
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "suzi-config-test-{}-{label}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn display_path_relativizes_against_canonical_root() {
        use std::os::unix::fs::symlink;

        let root = temp_root("displaypath-root");
        let parent = temp_root("displaypath-parent");
        let path = root.join(CONFIG_FILE);
        fs::write(&path, "").unwrap();
        let link = parent.join("link");
        symlink(&root, &link).unwrap();
        assert_eq!(display_path(&path, &link), CONFIG_FILE);
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn missing_implicit_config_is_empty_but_explicit_missing_errors() {
        let root = temp_root("missing");
        let settings = load(None, &root, None).unwrap();
        assert_eq!(settings.timeout_secs, None);
        assert_eq!(settings.body_limit, None);
        assert_eq!(settings.env_file, None);
        assert_eq!(settings.cacert, None);
        assert!(settings.env_vars.is_empty());

        let explicit = root.join("nope.toml");
        let err = load(Some(&explicit), &root, None).unwrap_err();
        assert!(err.contains("failed to read config"), "{err}");

        let err = load(None, &root, Some("dev")).unwrap_err();
        assert!(err.contains("unknown environment `dev`"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn loads_defaults_selected_environment_and_resolves_relative_paths() {
        let root = temp_root("load");
        let cfg_dir = root.join("cfg");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("suzi.toml"),
            r#"
[defaults]
timeout_secs = 12
env_file = "defaults.env"
cacert = "default-ca.pem"

[environments.dev]
env_file = "dev.env"
base_url = "http://localhost:3000"
api_key = "plain-value"

[environments.prod]
base_url = "https://api.example.com"
"#,
        )
        .unwrap();

        let settings = load(Some(Path::new("cfg/suzi.toml")), &root, Some("dev")).unwrap();
        assert_eq!(settings.timeout_secs, Some(12));
        assert_eq!(settings.body_limit, None);
        assert_eq!(settings.env_file, Some(cfg_dir.join("dev.env")));
        assert_eq!(settings.cacert, Some(cfg_dir.join("default-ca.pem")));
        assert_eq!(
            settings.env_vars,
            BTreeMap::from([
                ("base_url".to_string(), "http://localhost:3000".to_string()),
                ("api_key".to_string(), "plain-value".to_string()),
            ])
        );

        let settings = load(Some(Path::new("cfg/suzi.toml")), &root, None).unwrap();
        assert_eq!(settings.env_file, Some(cfg_dir.join("defaults.env")));
        assert!(settings.env_vars.is_empty());

        let settings = load(Some(&cfg_dir.join("suzi.toml")), &root, Some("prod")).unwrap();
        assert_eq!(settings.env_file, Some(cfg_dir.join("defaults.env")));
        assert_eq!(
            settings.env_vars.get("base_url").map(String::as_str),
            Some("https://api.example.com")
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unknown_keys_malformed_values_and_bad_env_are_errors() {
        let root = temp_root("bad");
        let path = root.join("suzi.toml");
        let cases = [
            ("bogus = true\n", "unknown field"),
            ("[defaults]\nunknown = 1\n", "unknown field"),
            ("[defaults]\ntimeout_secs = 0\n", "timeout_secs"),
            ("[defaults]\nbody_limit = -1\n", "body_limit"),
            ("[defaults]\nbody_limit = \"512\"\n", "body_limit"),
            ("[defaults]\nbody_limit = \"bogus\"\n", "body_limit"),
            ("[defaults]\nbody_limit = true\n", "body_limit"),
            ("[defaults]\nbody_limit = [1]\n", "body_limit"),
            ("[environments.dev]\nbase_url = 5\n", "must be a string"),
            (
                "[environments.dev]\nbad-key = \"x\"\n",
                "not a valid variable name",
            ),
            ("[defaults\n", "failed to parse config"),
        ];
        for (content, expected) in cases {
            fs::write(&path, content).unwrap();
            let err = load(None, &root, None).unwrap_err();
            assert!(err.contains(expected), "{content:?} -> {err}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn loads_body_limit_integer_and_full() {
        let root = temp_root("body-limit");
        let path = root.join("suzi.toml");
        fs::write(&path, "[defaults]\nbody_limit = 10\n").unwrap();
        assert_eq!(
            load(None, &root, None).unwrap().body_limit,
            Some(BodyLimit::Bytes(10))
        );
        fs::write(&path, "[defaults]\nbody_limit = 0\n").unwrap();
        assert_eq!(
            load(None, &root, None).unwrap().body_limit,
            Some(BodyLimit::Bytes(0))
        );
        fs::write(&path, "[defaults]\nbody_limit = \"full\"\n").unwrap();
        assert_eq!(
            load(None, &root, None).unwrap().body_limit,
            Some(BodyLimit::Full)
        );
        fs::write(&path, "[defaults]\nbody_limit = -5\n").unwrap();
        let err = load(None, &root, None).unwrap_err();
        assert!(
            err.contains("suzi.toml") && err.contains("body_limit"),
            "{err}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn secret_backend_defaults_to_file_and_validates_values() {
        let root = temp_root("secret-backend");
        let path = root.join("suzi.toml");
        assert_eq!(
            load(None, &root, None).unwrap().secret_backend,
            SecretBackend::File
        );

        fs::write(&path, "[secrets]\nbackend = \"keyring\"\n").unwrap();
        let settings = load(None, &root, None).unwrap();
        assert_eq!(settings.secret_backend, SecretBackend::Keyring);

        fs::write(&path, "[secrets]\nbackend = \"file\"\n").unwrap();
        assert_eq!(
            load(None, &root, None).unwrap().secret_backend,
            SecretBackend::File
        );

        fs::write(&path, "[secrets]\nbackend = \"command\"\n").unwrap();
        assert_eq!(
            load(None, &root, None).unwrap().secret_backend,
            SecretBackend::Command
        );

        for (content, expected) in [
            (
                "[secrets]\nbackend = \"vault\"\n",
                "must be \"file\", \"keyring\", or \"command\"",
            ),
            (
                "[secrets]\nbackend = 1\n",
                "must be \"file\", \"keyring\", or \"command\"",
            ),
            (
                "[secrets]\nbackend = true\n",
                "must be \"file\", \"keyring\", or \"command\"",
            ),
            ("[secrets]\nunknown = \"x\"\n", "unknown field"),
            ("[secrets\n", "failed to parse config"),
        ] {
            fs::write(&path, content).unwrap();
            let err = load(None, &root, None).unwrap_err();
            assert!(err.contains("suzi.toml"), "{content:?} -> {err}");
            assert!(err.contains(expected), "{content:?} -> {err}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn secret_commands_parse_and_validate_arrays() {
        let display = "suzi.toml";
        let valid = BTreeMap::from([(
            "api_token".to_string(),
            toml::Value::Array(vec![
                toml::Value::String("op".to_string()),
                toml::Value::String("read".to_string()),
                toml::Value::String("op://team/api/token".to_string()),
            ]),
        )]);
        assert_eq!(
            parse_secret_commands(&valid, display).unwrap(),
            BTreeMap::from([(
                "api_token".to_string(),
                vec![
                    "op".to_string(),
                    "read".to_string(),
                    "op://team/api/token".to_string()
                ]
            )])
        );
        for (key, value, expected) in [
            (
                "bad-name",
                toml::Value::Array(vec![toml::Value::String("op".into())]),
                "not a valid secret name",
            ),
            (
                "api_token",
                toml::Value::String("op read".into()),
                "must be an array of strings",
            ),
            (
                "api_token",
                toml::Value::Array(vec![toml::Value::Integer(1)]),
                "must be an array of strings",
            ),
            (
                "api_token",
                toml::Value::Array(vec![]),
                "must start with a non-empty program name",
            ),
            (
                "api_token",
                toml::Value::Array(vec![toml::Value::String(String::new())]),
                "must start with a non-empty program name",
            ),
            (
                "api_token",
                toml::Value::Array(vec![
                    toml::Value::String("op".into()),
                    toml::Value::String("bad\0arg".into()),
                ]),
                "must not contain NUL bytes",
            ),
        ] {
            let map = BTreeMap::from([(key.to_string(), value)]);
            let err = parse_secret_commands(&map, display).unwrap_err();
            assert!(err.contains(expected), "{key}: {err}");
        }
    }

    #[test]
    fn policy_config_parses_allow_hosts_and_read_only_and_validates_values() {
        let root = temp_root("policy");
        let path = root.join("suzi.toml");
        fs::write(
            &path,
            r#"
[environments.dev]
base_url = "https://dev.example.test"

[environments.prod]
base_url = "https://prod.example.test"

[policy]
allow_hosts = ["*.example.test", "localhost"]

[policy.environments.prod]
read_only = true
"#,
        )
        .unwrap();
        let prod = load(None, &root, Some("prod")).unwrap();
        assert_eq!(
            prod.policy.allow_hosts,
            Some(vec!["*.example.test".to_string(), "localhost".to_string()])
        );
        assert_eq!(prod.policy.read_only_environment.as_deref(), Some("prod"));
        let dev = load(None, &root, Some("dev")).unwrap();
        assert_eq!(dev.policy.read_only_environment, None);

        for (content, expected) in [
            (
                "[policy]\nallow_hosts = \"example.test\"\n",
                "must be an array of host names",
            ),
            (
                "[policy]\nallow_hosts = [1]\n",
                "must be an array of strings",
            ),
            ("[policy]\nallow_hosts = [\"*\"]\n", "wildcard"),
            (
                "[policy]\nallow_hosts = [\"https://example.test\"]\n",
                "host pattern",
            ),
            (
                "[policy.environments.prod]\nread_only = \"yes\"\n",
                "must be true or false",
            ),
            ("[policy]\nunknown = true\n", "unknown field"),
            (
                "[environments.prod]\nread_only = true\n",
                "[policy.environments.prod]",
            ),
        ] {
            fs::write(&path, content).unwrap();
            let err = load(None, &root, None).unwrap_err();
            assert!(err.contains("suzi.toml"), "{content:?} -> {err}");
            assert!(err.contains(expected), "{content:?} -> {err}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stricter_allow_hosts_intersection_keeps_only_hosts_allowed_by_both() {
        let project = Some(vec![
            "*.example.test".to_string(),
            "api.example.test".to_string(),
            "only.project.test".to_string(),
        ]);
        let user = Some(vec![
            "*.staging.example.test".to_string(),
            "api.example.test".to_string(),
            "*.project.test".to_string(),
        ]);
        assert_eq!(
            intersect_allow_hosts(project, user),
            Some(vec![
                "*.staging.example.test".to_string(),
                "api.example.test".to_string(),
                "only.project.test".to_string(),
            ])
        );
        assert_eq!(intersect_allow_hosts(None, None), None);
        assert_eq!(
            intersect_allow_hosts(Some(vec!["a.test".into()]), None),
            Some(vec!["a.test".into()])
        );
        assert_eq!(
            intersect_allow_hosts(Some(vec!["a.test".into()]), Some(vec!["b.test".into()])),
            Some(Vec::new())
        );
    }
}

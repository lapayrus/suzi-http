use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::output::BodyLimit;
use crate::parser::is_valid_ident;

pub const CONFIG_FILE: &str = "suzi.toml";

/// Secret storage backend selected by `[secrets] backend` (default: file).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecretBackend {
    #[default]
    File,
    Keyring,
}

impl SecretBackend {
    fn parse(value: &toml::Value, display: &str) -> Result<Self, String> {
        match value {
            toml::Value::String(s) if s == "file" => Ok(Self::File),
            toml::Value::String(s) if s == "keyring" => Ok(Self::Keyring),
            toml::Value::String(s) => Err(format!(
                "config `{display}`: [secrets] backend must be \"file\" or \"keyring\" (got \"{s}\")"
            )),
            _ => Err(format!(
                "config `{display}`: [secrets] backend must be \"file\" or \"keyring\""
            )),
        }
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
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecrets {
    backend: Option<toml::Value>,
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
    let display = if let Ok(rel) = path.strip_prefix(root) {
        rel
    } else {
        path
    };
    let s = display.to_string_lossy().into_owned();
    #[cfg(windows)]
    let s = s.replace('\\', "/");
    s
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

fn load_raw(explicit: Option<&Path>, root: &Path) -> Result<(RawConfig, PathBuf, String), String> {
    let (config_path, implicit) = match explicit {
        Some(path) => {
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                root.join(path)
            };
            (path, false)
        }
        None => (root.join(CONFIG_FILE), true),
    };
    let display = display_path(&config_path, root);
    let content = match fs::read_to_string(&config_path) {
        Ok(content) => Some(content),
        Err(err) if implicit && err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(format!("failed to read config `{display}`: {err}")),
    };
    let raw: RawConfig = match content {
        Some(content) => toml::from_str(&content)
            .map_err(|err| format!("failed to parse config `{display}`: {err}"))?,
        None => RawConfig::default(),
    };
    if raw.defaults.timeout_secs == Some(0) {
        return Err(format!(
            "config `{display}`: [defaults] timeout_secs must be greater than 0 seconds"
        ));
    }
    let _ = parse_raw_body_limit(raw.defaults.body_limit.as_ref(), &display)?;
    if let Some(backend) = raw.secrets.backend.as_ref() {
        SecretBackend::parse(backend, &display)?;
    }
    if let Some(session) = raw.defaults.session.as_deref()
        && !crate::session::is_valid_name(session)
    {
        return Err(format!(
            "config `{display}`: {}",
            crate::session::invalid_name_message(session)
        ));
    }
    for (name, env) in &raw.environments {
        for (key, value) in &env.vars {
            if !is_valid_ident(key) {
                return Err(format!(
                    "config `{display}`: environment `{name}` key `{key}` is not a valid variable name (must match [A-Za-z_][A-Za-z0-9_]*)"
                ));
            }
            if !matches!(value, toml::Value::String(_)) {
                return Err(format!(
                    "config `{display}`: environment `{name}` value for `{key}` must be a string"
                ));
            }
        }
    }
    Ok((raw, config_path, display))
}

/// Load `<root>/suzi.toml` (or an explicit `--config` path) and select `[environments.<env_name>]`.
/// A missing implicit config is empty; an explicit missing/unreadable/malformed config is an error.
pub fn load(
    explicit: Option<&Path>,
    root: &Path,
    env_name: Option<&str>,
) -> Result<ConfigSettings, String> {
    let (raw, config_path, display) = load_raw(explicit, root)?;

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

    let base_dir = config_path.parent().unwrap_or(root);
    let body_limit = parse_raw_body_limit(raw.defaults.body_limit.as_ref(), &display)?;
    let secret_backend = match raw.secrets.backend.as_ref() {
        Some(value) => SecretBackend::parse(value, &display)?,
        None => SecretBackend::default(),
    };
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
    Ok(settings)
}

/// Sorted `[environments.<name>]` names from the implicit project config; missing config is empty.
pub fn environment_names(root: &Path) -> Result<Vec<String>, String> {
    let (raw, _, _) = load_raw(None, root)?;
    Ok(raw.environments.into_keys().collect())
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

        for (content, expected) in [
            (
                "[secrets]\nbackend = \"vault\"\n",
                "must be \"file\" or \"keyring\"",
            ),
            (
                "[secrets]\nbackend = 1\n",
                "must be \"file\" or \"keyring\"",
            ),
            (
                "[secrets]\nbackend = true\n",
                "must be \"file\" or \"keyring\"",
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
}

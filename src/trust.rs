//! Approval hashes for project command secrets and project redaction exceptions.
//! Trust state lives in the user config directory, never in the repository.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TRUST_FILE: &str = "trust.toml";
pub const TRUST_ENV: &str = "SUZI_TRUST";

#[derive(Debug, Default, Serialize, Deserialize)]
struct TrustDoc {
    #[serde(default)]
    approved: BTreeMap<String, String>,
}

fn update_len(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn absolute_lexical(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() && !absolute.is_absolute() {
                    normalized.push(component.as_os_str());
                }
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn project_key(config_path: &Path) -> String {
    let configured = absolute_lexical(config_path);
    let mut hasher = Sha256::new();
    hasher.update(b"suzi-trust-path-v1\0");
    hasher.update(configured.as_os_str().as_encoded_bytes());
    hex(&hasher.finalize())
}

/// SHA-256 over the selected backend, command definitions, and project allow paths.
pub fn config_digest(
    backend: &str,
    commands: &BTreeMap<String, Vec<String>>,
    allow: &[String],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"suzi-trust-config-v1\0");
    update_len(&mut hasher, backend.as_bytes());
    hasher.update((commands.len() as u64).to_le_bytes());
    for (name, args) in commands {
        update_len(&mut hasher, name.as_bytes());
        hasher.update((args.len() as u64).to_le_bytes());
        for arg in args {
            update_len(&mut hasher, arg.as_bytes());
        }
    }
    hasher.update((allow.len() as u64).to_le_bytes());
    for expr in allow {
        update_len(&mut hasher, expr.as_bytes());
    }
    hex(&hasher.finalize())
}

/// True when a config defines command secret programs or project `[[redact.allow]]` entries.
pub fn needs_approval(commands: &BTreeMap<String, Vec<String>>, allow: &[String]) -> bool {
    !commands.is_empty() || !allow.is_empty()
}

fn trust_path() -> Result<PathBuf, String> {
    crate::config::user_config_dir()
        .map(|dir| dir.join(TRUST_FILE))
        .ok_or_else(|| {
            "cannot determine the user config directory for trust hashes; set HOME or XDG_CONFIG_HOME"
                .to_string()
        })
}

fn load_doc(path: &Path) -> Result<TrustDoc, String> {
    let display = path.to_string_lossy();
    match fs::read_to_string(path) {
        Ok(content) => {
            toml::from_str(&content).map_err(|_| format!("failed to parse trust file `{display}`"))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(TrustDoc::default()),
        Err(err) => Err(format!("failed to read trust file `{display}`: {err}")),
    }
}

fn save_doc(path: &Path, doc: &TrustDoc) -> Result<(), String> {
    let display = path.to_string_lossy();
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid trust file path `{display}`"))?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create user config directory for trust: {err}"))?;
    let content = toml::to_string(doc)
        .map_err(|err| format!("failed to serialize trust file `{display}`: {err}"))?;
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|err| format!("failed to name trust file temp: {err}"))?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let tmp = parent.join(format!(".{TRUST_FILE}-tmp-{}-{suffix}", std::process::id()));
    let result = (|| -> Result<(), String> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|err| format!("failed to create trust file temp: {err}"))?;
        file.write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|err| format!("failed to write trust file temp: {err}"))?;
        drop(file);
        fs::rename(&tmp, path)
            .map_err(|err| format!("failed to replace trust file `{display}`: {err}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn ci_trusted() -> bool {
    std::env::var(TRUST_ENV).is_ok_and(|value| value == "1")
}

fn lock_trust_file(path: &Path) -> Result<fs::File, String> {
    let parent = path
        .parent()
        .ok_or_else(|| "invalid trust file path".to_string())?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create user config directory for trust: {err}"))?;
    let lock_path = parent.join("trust.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to follow symlink for trust lock: `{}`",
                lock_path.display()
            ));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!(
                "trust lock `{}` is not a file",
                lock_path.display()
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect trust lock `{}`: {err}",
                lock_path.display()
            ));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&lock_path)
        .map_err(|err| format!("failed to open trust lock `{}`: {err}", lock_path.display()))?;
    file.lock()
        .map_err(|err| format!("failed to lock trust file: {err}"))?;
    Ok(file)
}

/// Check that the current project config's commands and allow paths were approved.
pub fn check(
    config_path: &Path,
    display: &str,
    backend: &str,
    commands: &BTreeMap<String, Vec<String>>,
    allow: &[String],
) -> Result<(), String> {
    if !needs_approval(commands, allow) || ci_trusted() {
        return Ok(());
    }
    let path = trust_path()?;
    let doc = load_doc(&path)?;
    let key = project_key(config_path);
    match doc.approved.get(&key) {
        Some(approved) if *approved == config_digest(backend, commands, allow) => Ok(()),
        Some(_) => Err(format!(
            "config `{display}` changed since it was trusted; run `suzi trust --config {display}` again or set {TRUST_ENV}=1 for CI"
        )),
        None => Err(format!(
            "config `{display}` is not trusted: it defines [secrets.commands] or [[redact.allow]] entries; run `suzi trust --config {display}` or set {TRUST_ENV}=1 for CI"
        )),
    }
}

/// Record approval of the project config's commands and allow paths.
pub fn approve(
    config_path: &Path,
    display: &str,
    backend: &str,
    commands: &BTreeMap<String, Vec<String>>,
    allow: &[String],
) -> Result<(), String> {
    if !needs_approval(commands, allow) {
        return Err(format!(
            "config `{display}` has no [secrets.commands] or project [[redact.allow]] entries to trust"
        ));
    }
    let path = trust_path()?;
    let _lock = lock_trust_file(&path)?;
    let mut doc = load_doc(&path)?;
    doc.approved.insert(
        project_key(config_path),
        config_digest(backend, commands, allow),
    );
    save_doc(&path, &doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commands(entries: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        entries
            .iter()
            .map(|(name, args)| {
                (
                    name.to_string(),
                    args.iter().map(|arg| arg.to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn digest_changes_with_commands_and_allow_paths() {
        let base = commands(&[("api", &["op", "read", "op://team/api"])]);
        let original = config_digest("file", &base, &["$.cursor".to_string()]);
        let reordered = commands(&[("api", &["op", "read", "op://team/api-v2"])]);
        assert_ne!(
            original,
            config_digest("file", &reordered, &["$.cursor".to_string()])
        );
        assert_ne!(original, config_digest("file", &base, &[]));
        assert_ne!(
            original,
            config_digest("file", &base, &["$.next".to_string()])
        );
        assert_ne!(
            original,
            config_digest("command", &base, &["$.cursor".to_string()])
        );
        assert_eq!(
            original,
            config_digest("file", &base, &["$.cursor".to_string()])
        );
        assert!(needs_approval(&base, &[]));
        assert!(!needs_approval(&BTreeMap::new(), &[]));
        assert!(
            config_digest("file", &base, &["$.cursor".to_string()])
                .chars()
                .all(|ch| ch.is_ascii_hexdigit())
        );
    }

    #[test]
    fn project_key_is_stable_for_canonical_paths() {
        let dir = std::env::temp_dir().join(format!("suzi-trust-unit-{}", std::process::id()));
        let nested = dir.join("sub");
        let _ = fs::create_dir_all(&nested);
        let file = nested.join("suzi.toml");
        fs::write(&file, "").unwrap();
        assert_eq!(project_key(&file), project_key(&nested.join("./suzi.toml")));
        assert_eq!(
            project_key(&file),
            project_key(&nested.join("sub/../suzi.toml"))
        );
        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_ne!(project_key(&link), project_key(&file));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

pub const STORE_DIR: &str = ".suzi";
pub const STORE_FILE: &str = "secrets.local.toml";
pub const GITIGNORE_FILE: &str = ".gitignore";

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreDoc {
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

pub fn is_valid_name(name: &str) -> bool {
    crate::parser::is_valid_ident(name)
}

pub fn env_var_name(name: &str) -> String {
    format!("SUZI_SECRET_{}", name.to_ascii_uppercase())
}

fn ensure_gitignore(root: &Path) -> Result<(), String> {
    let dir = root.join(STORE_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    let gitignore = dir.join(GITIGNORE_FILE);
    if !gitignore.exists() {
        fs::write(&gitignore, format!("{STORE_FILE}\n"))
            .map_err(|e| format!("failed to write {}: {e}", gitignore.display()))?;
    }
    Ok(())
}

/// Load the local secret store under `root`. Missing store = empty map.
pub fn load_store(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = root.join(STORE_DIR).join(STORE_FILE);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = ensure_gitignore(root);
            return Ok(BTreeMap::new());
        }
        Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
    };
    let _ = ensure_gitignore(root);
    let doc: StoreDoc = toml::from_str(&content).map_err(|e| {
        let location = e
            .span()
            .map(|span| {
                let (line, column) = line_column(&content, span.start);
                format!(" at line {line}, column {column}")
            })
            .unwrap_or_default();
        format!(
            "failed to parse {}{location}: invalid secret store (check TOML syntax and quote secret values)",
            path.display()
        )
    })?;
    Ok(doc.secrets)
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

pub fn save_store(root: &Path, secrets: &BTreeMap<String, String>) -> Result<(), String> {
    ensure_gitignore(root)?;
    let dir = root.join(STORE_DIR);
    let path = dir.join(STORE_FILE);
    let tmp = dir.join(format!("{STORE_FILE}.tmp"));
    let content = toml::to_string(&StoreDoc {
        secrets: secrets.clone(),
    })
    .map_err(|e| format!("failed to serialize secret store: {e}"))?;
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
    file.write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, &path).map_err(|e| format!("failed to replace {}: {e}", path.display()))?;
    Ok(())
}

pub fn set_secret(root: &Path, name: &str, value: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(format!("invalid secret name: {name:?} (must match [A-Za-z_][A-Za-z0-9_]*)"));
    }
    let mut secrets = load_store(root)?;
    secrets.insert(name.to_string(), value.to_string());
    save_store(root, &secrets)
}

pub fn list_secret_names(root: &Path) -> Result<Vec<String>, String> {
    let secrets = load_store(root)?;
    Ok(secrets.into_keys().collect())
}

pub fn remove_secret(root: &Path, name: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(format!("invalid secret name: {name:?} (must match [A-Za-z_][A-Za-z0-9_]*)"));
    }
    let mut secrets = load_store(root)?;
    if secrets.remove(name).is_some() {
        save_store(root, &secrets)?;
    }
    Ok(())
}

/// Resolve a named secret with precedence env `SUZI_SECRET_<NAME>` > store > missing.
/// Records resolved values in `known` for redaction.
pub fn resolve_secret(
    name: &str,
    store: &BTreeMap<String, String>,
    known: &mut BTreeSet<String>,
) -> Result<String, String> {
    resolve_secret_with_env(name, store, None, known)
}

/// Resolve a named secret with precedence process env `SUZI_SECRET_<NAME>` > env-file
/// `SUZI_SECRET_<NAME>` > store > missing. Records resolved values in `known` for redaction.
pub fn resolve_secret_with_env(
    name: &str,
    store: &BTreeMap<String, String>,
    env_file: Option<&BTreeMap<String, String>>,
    known: &mut BTreeSet<String>,
) -> Result<String, String> {
    if !is_valid_name(name) {
        return Err(format!("invalid secret name: {name:?} (must match [A-Za-z_][A-Za-z0-9_]*)"));
    }
    let env_key = env_var_name(name);
    if let Ok(value) = env::var(&env_key) {
        known.insert(value.clone());
        return Ok(value);
    }
    if let Some(value) = env_file.and_then(|env| env.get(&env_key)) {
        known.insert(value.clone());
        return Ok(value.clone());
    }
    if let Some(value) = store.get(name) {
        known.insert(value.clone());
        return Ok(value.clone());
    }
    Err(format!(
        "missing secret `{name}` (set environment variable `{env_key}` or run `suzi secret set {name}`)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "suzi-secrets-test-{}-{label}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_store_is_empty_and_creates_gitignore() {
        let root = temp_root("missing");
        let store = load_store(&root).unwrap();
        assert!(store.is_empty());
        let gitignore = root.join(".suzi/.gitignore");
        assert_eq!(fs::read_to_string(&gitignore).unwrap(), "secrets.local.toml\n");
        assert!(list_secret_names(&root).unwrap().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn store_roundtrip_sorted_and_permissions() {
        let root = temp_root("roundtrip");
        load_store(&root).unwrap();
        assert_eq!(fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(), "secrets.local.toml\n");
        set_secret(&root, "zeta", "value with \"quotes\"\nand newline").unwrap();
        set_secret(&root, "alpha", "one").unwrap();
        assert_eq!(
            list_secret_names(&root).unwrap(),
            vec!["alpha".to_string(), "zeta".to_string()]
        );
        let store = load_store(&root).unwrap();
        assert_eq!(store.get("alpha").unwrap(), "one");
        assert_eq!(store.get("zeta").unwrap(), "value with \"quotes\"\nand newline");
        let mode = fs::metadata(root.join(".suzi/secrets.local.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!root.join(".suzi/secrets.local.toml.tmp").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn invalid_name_rejected() {
        let root = temp_root("invalid");
        assert!(set_secret(&root, "1bad", "x").is_err());
        assert!(set_secret(&root, "bad-name", "x").is_err());
        assert!(set_secret(&root, "", "x").is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn remove_secret_preserves_other_secrets_and_permissions() {
        let root = temp_root("remove");
        set_secret(&root, "keep_me", "keep-value").unwrap();
        set_secret(&root, "drop_me", "drop-value").unwrap();
        remove_secret(&root, "drop_me").unwrap();
        assert_eq!(list_secret_names(&root).unwrap(), vec!["keep_me".to_string()]);
        let store = load_store(&root).unwrap();
        assert_eq!(store.get("keep_me").unwrap(), "keep-value");
        assert!(!store.contains_key("drop_me"));
        assert_eq!(fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(), "secrets.local.toml\n");
        let mode = fs::metadata(root.join(".suzi/secrets.local.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!root.join(".suzi/secrets.local.toml.tmp").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn remove_last_secret_and_missing_name_are_idempotent() {
        let root = temp_root("removeidem");
        assert!(remove_secret(&root, "never_set").is_ok());
        assert!(!root.join(".suzi/secrets.local.toml").exists());
        set_secret(&root, "only_one", "only-value").unwrap();
        remove_secret(&root, "only_one").unwrap();
        assert!(list_secret_names(&root).unwrap().is_empty());
        assert_eq!(fs::metadata(root.join(".suzi/secrets.local.toml")).unwrap().permissions().mode() & 0o777, 0o600);
        let content = fs::read_to_string(root.join(".suzi/secrets.local.toml")).unwrap();
        remove_secret(&root, "only_one").unwrap();
        assert_eq!(fs::read_to_string(root.join(".suzi/secrets.local.toml")).unwrap(), content);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn remove_secret_invalid_name_errors_without_value() {
        let root = temp_root("removeinvalid");
        set_secret(&root, "real_secret", "super-secret-value").unwrap();
        for bad in ["1bad", "bad-name", ""] {
            let err = remove_secret(&root, bad).unwrap_err();
            assert!(err.contains("invalid secret name"), "{err}");
            assert!(!err.contains("super-secret-value"), "{err}");
        }
        assert_eq!(list_secret_names(&root).unwrap(), vec!["real_secret".to_string()]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn malformed_store_column_counts_characters_not_bytes() {
        let root = temp_root("column");
        let store_path = root.join(".suzi/secrets.local.toml");
        let _ = load_store(&root).unwrap();
        fs::write(&store_path, "[secrets]\napi = \"päss\" x\n").unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(err.contains("line 2, column 14"), "{err}");
        assert!(!err.contains("päss"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn env_precedence_over_store() {
        let root = temp_root("envprec");
        set_secret(&root, "env_prec_token", "store-value").unwrap();
        let store = load_store(&root).unwrap();
        let env_key = env_var_name("env_prec_token");
        // SAFETY: unique test env var name, no concurrent access from other tests.
        unsafe { env::set_var(&env_key, "env-value") };
        let mut known = BTreeSet::new();
        let value = resolve_secret("env_prec_token", &store, &mut known).unwrap();
        assert_eq!(value, "env-value");
        assert!(known.contains("env-value"));
        assert!(!known.contains("store-value"));
        unsafe { env::remove_var(&env_key) };
        let mut known = BTreeSet::new();
        assert_eq!(resolve_secret("env_prec_token", &store, &mut known).unwrap(), "store-value");
        assert!(known.contains("store-value"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn malformed_store_error_hides_source_value() {
        let root = temp_root("malformed");
        fs::create_dir_all(root.join(STORE_DIR)).unwrap();
        fs::write(
            root.join(STORE_DIR).join(STORE_FILE),
            "[secrets]\napi = \"super-secret-value\n",
        )
        .unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(!err.contains("super-secret-value"), "{err}");
        assert!(err.contains("failed to parse"), "{err}");
        assert!(err.contains("line 2, column"), "{err}");
        fs::write(root.join(STORE_DIR).join(STORE_FILE), "[secrets]\napi = 123456789\n").unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(!err.contains("123456789"), "{err}");
        assert!(err.contains("line 2, column"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn missing_secret_error_names_env_and_set() {
        let root = temp_root("missingsec");
        let store = load_store(&root).unwrap();
        let mut known = BTreeSet::new();
        let err = resolve_secret("nosuch_secret_xyz", &store, &mut known).unwrap_err();
        assert!(err.contains("nosuch_secret_xyz"));
        assert!(err.contains("SUZI_SECRET_NOSUCH_SECRET_XYZ"));
        assert!(err.contains("suzi secret set"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn env_file_secret_precedence_and_known_values() {
        // SAFETY: unique test env var name, sequential within this test.
        unsafe { env::remove_var("SUZI_SECRET_FILE_SECRET") };
        let store = BTreeMap::from([("file_secret".to_string(), "store-value".to_string())]);
        let env_file =
            BTreeMap::from([("SUZI_SECRET_FILE_SECRET".to_string(), "file-value".to_string())]);

        let mut known = BTreeSet::new();
        let value =
            resolve_secret_with_env("file_secret", &store, Some(&env_file), &mut known).unwrap();
        assert_eq!(value, "file-value");
        assert!(known.contains("file-value"));
        assert!(!known.contains("store-value"));

        unsafe { env::set_var("SUZI_SECRET_FILE_SECRET", "process-value") };
        let mut known = BTreeSet::new();
        let value =
            resolve_secret_with_env("file_secret", &store, Some(&env_file), &mut known).unwrap();
        assert_eq!(value, "process-value");
        assert!(known.contains("process-value"));
        assert!(!known.contains("file-value"));
        unsafe { env::remove_var("SUZI_SECRET_FILE_SECRET") };

        let empty = BTreeMap::new();
        let mut known = BTreeSet::new();
        let value =
            resolve_secret_with_env("file_secret", &store, Some(&empty), &mut known).unwrap();
        assert_eq!(value, "store-value");
        assert!(known.contains("store-value"));
    }
}

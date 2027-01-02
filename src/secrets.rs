use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::env;
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::SecretBackend;
use crate::redact::Findings;

pub const STORE_DIR: &str = ".suzi";
pub const STORE_FILE: &str = "secrets.local.toml";
pub const GITIGNORE_FILE: &str = ".gitignore";
pub const KEYRING_SERVICE: &str = "suzi-http";
pub const COMMAND_TIMEOUT_SECS: u64 = 30;
const MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;

/// Shared per-run cache for command-backend secret results, one once-cell per secret.
pub type CommandSecretCache = Mutex<BTreeMap<String, Arc<OnceLock<Result<String, String>>>>>;

/// Command backend configuration plus the run-wide cache.
#[derive(Clone, Copy)]
pub struct CommandBackend<'a> {
    pub commands: &'a BTreeMap<String, Vec<String>>,
    pub cache: &'a CommandSecretCache,
}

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

fn symlink_error(path: &Path, what: &str) -> String {
    format!(
        "refusing to follow symlink for {what}: `{}`",
        path.display()
    )
}

#[cfg(unix)]
fn open_store_dir(root: &Path) -> Result<crate::fs_secure::Dir, String> {
    use crate::fs_secure;

    let dir_path = root.join(STORE_DIR);
    let root_dir = fs_secure::Dir::open(root).map_err(|e| {
        format!(
            "failed to inspect secret store directory `{}`: {e}",
            dir_path.display()
        )
    })?;
    let dir = match root_dir.open_child(OsStr::new(STORE_DIR)) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => root_dir
            .create_child(OsStr::new(STORE_DIR), 0o700)
            .map_err(|e| {
                if fs_secure::is_symlink_error(&e) {
                    symlink_error(&dir_path, "secret store directory")
                } else if e.raw_os_error() == Some(libc::ENOTDIR) {
                    format!(
                        "secret store directory `{}` is not a directory",
                        dir_path.display()
                    )
                } else {
                    format!(
                        "failed to create secret store directory `{}`: {e}",
                        dir_path.display()
                    )
                }
            })?,
        Err(e) if fs_secure::is_symlink_error(&e) => {
            return Err(symlink_error(&dir_path, "secret store directory"));
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
            return Err(format!(
                "secret store directory `{}` is not a directory",
                dir_path.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "failed to inspect secret store directory `{}`: {e}",
                dir_path.display()
            ));
        }
    };
    dir.set_mode(0o700).map_err(|e| {
        format!(
            "failed to set permissions on secret store directory `{}`: {e}",
            dir_path.display()
        )
    })?;
    Ok(dir)
}

#[cfg(unix)]
fn write_gitignore_file(
    dir: &crate::fs_secure::Dir,
    gitignore: &Path,
    content: &str,
) -> Result<(), String> {
    let mut file = dir
        .open_file(
            OsStr::new(GITIGNORE_FILE),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            0o600,
        )
        .map_err(|e| {
            if crate::fs_secure::is_symlink_error(&e) {
                symlink_error(gitignore, "secret store gitignore")
            } else {
                format!("failed to write `{}`: {e}", gitignore.display())
            }
        })?;
    file.write_all(content.as_bytes())
        .map_err(|e| format!("failed to write `{}`: {e}", gitignore.display()))
}

#[cfg(unix)]
fn create_gitignore_file(
    dir: &crate::fs_secure::Dir,
    gitignore: &Path,
    content: &str,
) -> Result<(), String> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|e| format!("failed to generate secret store temp name: {e}"))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_name = format!(".{GITIGNORE_FILE}-tmp-{}-{suffix}", std::process::id());
    let result = (|| -> Result<(), String> {
        let mut file = dir
            .open_file(
                OsStr::new(&tmp_name),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
            .map_err(|e| {
                if crate::fs_secure::is_symlink_error(&e) {
                    symlink_error(gitignore, "secret store gitignore")
                } else {
                    format!("failed to write `{}`: {e}", gitignore.display())
                }
            })?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write `{}`: {e}", gitignore.display()))?;
        drop(file);
        dir.rename_child(OsStr::new(&tmp_name), OsStr::new(GITIGNORE_FILE))
            .map_err(|e| {
                if crate::fs_secure::is_symlink_error(&e) {
                    symlink_error(gitignore, "secret store gitignore")
                } else {
                    format!("failed to write `{}`: {e}", gitignore.display())
                }
            })
    })();
    if result.is_err() {
        let _ = dir.unlink_file(OsStr::new(&tmp_name));
    }
    result
}

#[cfg(unix)]
fn ensure_gitignore_dir(root: &Path) -> Result<crate::fs_secure::Dir, String> {
    use crate::fs_secure;

    let dir = open_store_dir(root)?;
    let gitignore = root.join(STORE_DIR).join(GITIGNORE_FILE);
    match dir.open_file(OsStr::new(GITIGNORE_FILE), libc::O_RDONLY, 0) {
        Ok(mut file) => {
            let meta = file
                .metadata()
                .map_err(|e| format!("failed to inspect `{}`: {e}", gitignore.display()))?;
            if !meta.is_file() {
                return Err(format!(
                    "secret store gitignore `{}` is not a file",
                    gitignore.display()
                ));
            }
            let mut content = String::new();
            file.read_to_string(&mut content)
                .map_err(|e| format!("failed to read `{}`: {e}", gitignore.display()))?;
            let last_rule = content
                .lines()
                .map(|line| line.trim_end_matches(' '))
                .rfind(|line| !line.is_empty() && !line.starts_with('#'));
            if last_rule == Some(STORE_FILE) {
                return Ok(dir);
            }
            let mut updated = content;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(STORE_FILE);
            updated.push('\n');
            write_gitignore_file(&dir, &gitignore, &updated)?;
            Ok(dir)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // macOS can return a spurious ENOENT when threads race openat(O_CREAT)
            // for the same absent name; create under a unique name and rename.
            create_gitignore_file(&dir, &gitignore, &format!("{STORE_FILE}\n"))?;
            Ok(dir)
        }
        Err(e) if fs_secure::is_symlink_error(&e) => {
            Err(symlink_error(&gitignore, "secret store gitignore"))
        }
        Err(e) => Err(format!("failed to inspect `{}`: {e}", gitignore.display())),
    }
}

#[cfg(unix)]
fn cleanup_stale_store_temps(dir: &crate::fs_secure::Dir) {
    use std::time::{Duration, SystemTime};

    // Active writes finish in milliseconds; an hour cannot race a concurrent save.
    const STALE_AFTER: Duration = Duration::from_secs(60 * 60);
    let store_prefix = format!(".{STORE_FILE}-tmp-");
    let gitignore_prefix = format!(".{GITIGNORE_FILE}-tmp-");
    let Ok(names) = dir.entries() else { return };
    let now = SystemTime::now();
    for name in names {
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(&gitignore_prefix) {
            let Ok(file) = dir.open_file(&name, libc::O_RDONLY | libc::O_NONBLOCK, 0) else {
                continue;
            };
            let Ok(meta) = file.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let Ok(modified) = meta.modified() else {
                continue;
            };
            let Ok(age) = now.duration_since(modified) else {
                continue;
            };
            if age < STALE_AFTER {
                continue;
            }
            let _ = dir.unlink_file(&name);
            continue;
        }
        if !name_str.starts_with(&store_prefix) {
            continue;
        }
        let Ok(tmp_dir) = dir.open_child(&name) else {
            continue;
        };
        let Ok(modified) = tmp_dir.metadata().and_then(|meta| meta.modified()) else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age < STALE_AFTER {
            continue;
        }
        let _ = tmp_dir.unlink_file(OsStr::new(STORE_FILE));
        let _ = dir.remove_dir(&name);
    }
}

#[cfg(not(unix))]
fn set_mode(path: &Path, mode: u32, what: &str) -> Result<(), String> {
    let _ = (path, mode, what);
    Ok(())
}

#[cfg(not(unix))]
fn ensure_store_dir(root: &Path) -> Result<(), String> {
    let path = root.join(STORE_DIR);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(&path, "secret store directory"));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "secret store directory `{}` is not a directory",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            let mut builder = fs::DirBuilder::new();
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return ensure_store_dir(root);
                }
                Err(e) => {
                    return Err(format!(
                        "failed to create secret store directory `{}`: {e}",
                        path.display()
                    ));
                }
            }
        }
        Err(e) => {
            return Err(format!(
                "failed to inspect secret store directory `{}`: {e}",
                path.display()
            ));
        }
    }
    set_mode(&path, 0o700, "secret store directory")
}

#[cfg(not(unix))]
fn ensure_gitignore(root: &Path) -> Result<(), String> {
    ensure_store_dir(root)?;
    let dir = root.join(STORE_DIR);
    let gitignore = dir.join(GITIGNORE_FILE);
    match fs::symlink_metadata(&gitignore) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(&gitignore, "secret store gitignore"));
            }
            if !meta.is_file() {
                return Err(format!(
                    "secret store gitignore `{}` is not a file",
                    gitignore.display()
                ));
            }
            let content = fs::read_to_string(&gitignore)
                .map_err(|e| format!("failed to read `{}`: {e}", gitignore.display()))?;
            let last_rule = content
                .lines()
                .map(|line| line.trim_end_matches(' '))
                .rfind(|line| !line.is_empty() && !line.starts_with('#'));
            if last_rule == Some(STORE_FILE) {
                return Ok(());
            }
            let mut updated = content;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(STORE_FILE);
            updated.push('\n');
            fs::write(&gitignore, updated)
                .map_err(|e| format!("failed to write `{}`: {e}", gitignore.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::write(&gitignore, format!("{STORE_FILE}\n"))
                .map_err(|e| format!("failed to write `{}`: {e}", gitignore.display()))
        }
        Err(e) => Err(format!("failed to inspect `{}`: {e}", gitignore.display())),
    }
}

fn parse_store(content: &str, path: &Path) -> Result<BTreeMap<String, String>, String> {
    let doc: StoreDoc = toml::from_str(content).map_err(|e| {
        let location = e
            .span()
            .map(|span| {
                let (line, column) = line_column(content, span.start);
                format!(" at line {line}, column {column}")
            })
            .unwrap_or_default();
        format!(
            "failed to parse {}{location}: invalid secret store (check TOML syntax and quote secret values)",
            crate::run::normalize_display_path(path)
        )
    })?;
    Ok(doc.secrets)
}

#[cfg(unix)]
fn open_existing_store_dir(root: &Path) -> Result<Option<crate::fs_secure::Dir>, String> {
    use crate::fs_secure;

    let dir_path = root.join(STORE_DIR);
    let root_dir = fs_secure::Dir::open(root).map_err(|e| {
        format!(
            "failed to inspect secret store directory `{}`: {e}",
            dir_path.display()
        )
    })?;
    match root_dir.open_child(OsStr::new(STORE_DIR)) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if fs_secure::is_symlink_error(&e) => {
            Err(symlink_error(&dir_path, "secret store directory"))
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Err(format!(
            "secret store directory `{}` is not a directory",
            dir_path.display()
        )),
        Err(e) => Err(format!(
            "failed to inspect secret store directory `{}`: {e}",
            dir_path.display()
        )),
    }
}

#[cfg(unix)]
fn read_store_from_dir(
    dir: &crate::fs_secure::Dir,
    root: &Path,
) -> Result<BTreeMap<String, String>, String> {
    use crate::fs_secure;

    let path = root.join(STORE_DIR).join(STORE_FILE);
    let mut file = match dir.open_file(OsStr::new(STORE_FILE), libc::O_RDONLY, 0) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) if fs_secure::is_symlink_error(&e) => {
            return Err(symlink_error(&path, "secret store file"));
        }
        Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("secret store `{}` is not a file", path.display()));
    }
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    parse_store(&content, &path)
}

#[cfg(unix)]
fn load_store_unix(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let dir = ensure_gitignore_dir(root)?;
    read_store_from_dir(&dir, root)
}

#[cfg(not(unix))]
fn read_store_portable_existing(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = root.join(STORE_DIR).join(STORE_FILE);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
    };
    parse_store(&content, &path)
}

#[cfg(not(unix))]
fn load_store_portable(root: &Path) -> Result<BTreeMap<String, String>, String> {
    ensure_gitignore(root)?;
    read_store_portable_existing(root)
}

/// Load the local secret store under `root`. Missing store = empty map.
pub fn load_store(root: &Path) -> Result<BTreeMap<String, String>, String> {
    #[cfg(unix)]
    {
        load_store_unix(root)
    }
    #[cfg(not(unix))]
    {
        load_store_portable(root)
    }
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

#[cfg(unix)]
fn save_store_unix(root: &Path, secrets: &BTreeMap<String, String>) -> Result<(), String> {
    use crate::fs_secure;

    let dir = ensure_gitignore_dir(root)?;
    let dir_path = root.join(STORE_DIR);
    cleanup_stale_store_temps(&dir);
    let path = dir_path.join(STORE_FILE);
    let content = toml::to_string(&StoreDoc {
        secrets: secrets.clone(),
    })
    .map_err(|e| format!("failed to serialize secret store: {e}"))?;
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|e| format!("failed to generate secret store temp name: {e}"))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_name =
        std::ffi::OsString::from(format!(".{STORE_FILE}-tmp-{}-{suffix}", std::process::id()));
    let tmp_dir_path = dir_path.join(&tmp_name);
    let tmp_file_path = tmp_dir_path.join(STORE_FILE);
    let write_result = (|| -> Result<(), String> {
        let tmp_dir = dir
            .create_child_new(&tmp_name, 0o700)
            .map_err(|e| format!("failed to create {}: {e}", tmp_dir_path.display()))?;
        tmp_dir.set_mode(0o700).map_err(|e| {
            format!(
                "failed to set permissions on secret store temp directory `{}`: {e}",
                tmp_dir_path.display()
            )
        })?;
        let mut file = tmp_dir
            .open_file(
                OsStr::new(STORE_FILE),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
            .map_err(|e| format!("failed to create {}: {e}", tmp_file_path.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "failed to set permissions on secret store temp file `{}`: {e}",
                    tmp_file_path.display()
                )
            })?;
        file.write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("failed to write {}: {e}", tmp_file_path.display()))?;
        drop(file);
        fs_secure::rename_child_between(
            &tmp_dir,
            OsStr::new(STORE_FILE),
            &dir,
            OsStr::new(STORE_FILE),
        )
        .map_err(|e| format!("failed to replace {}: {e}", path.display()))
    })();
    if write_result.is_err()
        && let Ok(tmp_dir) = dir.open_child(&tmp_name)
    {
        let _ = tmp_dir.unlink_file(OsStr::new(STORE_FILE));
    }
    let _ = dir.remove_dir(&tmp_name);
    write_result
}

#[cfg(any(test, not(unix)))]
fn cleanup_stale_store_temps_portable(dir: &Path) {
    use std::time::{Duration, SystemTime};

    const STALE_AFTER: Duration = Duration::from_secs(60 * 60);
    let store_prefix = format!(".{STORE_FILE}-tmp-");
    let gitignore_prefix = format!(".{GITIGNORE_FILE}-tmp-");
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if name_str.starts_with(&gitignore_prefix) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Ok(modified) = meta.modified() else {
                continue;
            };
            let Ok(age) = now.duration_since(modified) else {
                continue;
            };
            if age < STALE_AFTER {
                continue;
            }
            let _ = fs::remove_file(&path);
            continue;
        }
        if !name_str.starts_with(&store_prefix) {
            continue;
        }
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age < STALE_AFTER {
            continue;
        }
        let _ = fs::remove_file(path.join(STORE_FILE));
        let _ = fs::remove_dir(&path);
    }
}

// shortcut: non-Unix path-based writes retain the check-to-write symlink race; move to handle-based writes if Windows symlink threat is in scope.
#[cfg(not(unix))]
fn save_store_portable(root: &Path, secrets: &BTreeMap<String, String>) -> Result<(), String> {
    ensure_gitignore(root)?;
    let dir = root.join(STORE_DIR);
    cleanup_stale_store_temps_portable(&dir);
    let path = dir.join(STORE_FILE);
    let content = toml::to_string(&StoreDoc {
        secrets: secrets.clone(),
    })
    .map_err(|e| format!("failed to serialize secret store: {e}"))?;
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|e| format!("failed to generate secret store temp name: {e}"))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_dir = dir.join(format!(".{STORE_FILE}-tmp-{}-{suffix}", std::process::id()));
    let tmp = tmp_dir.join(STORE_FILE);
    let write_result = (|| -> Result<(), String> {
        let builder = fs::DirBuilder::new();
        builder
            .create(&tmp_dir)
            .map_err(|e| format!("failed to create {}: {e}", tmp_dir.display()))?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
        set_mode(&tmp, 0o600, "secret store temp file")?;
        file.write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, &path).map_err(|e| format!("failed to replace {}: {e}", path.display()))
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    let _ = fs::remove_dir(&tmp_dir);
    write_result
}

pub fn save_store(root: &Path, secrets: &BTreeMap<String, String>) -> Result<(), String> {
    #[cfg(unix)]
    {
        save_store_unix(root, secrets)
    }
    #[cfg(not(unix))]
    {
        save_store_portable(root, secrets)
    }
}

pub fn set_secret(root: &Path, name: &str, value: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(format!(
            "invalid secret name: {name:?} (must match [A-Za-z_][A-Za-z0-9_]*)"
        ));
    }
    let mut secrets = load_store(root)?;
    secrets.insert(name.to_string(), value.to_string());
    save_store(root, &secrets)
}

pub fn list_secret_names(root: &Path) -> Result<Vec<String>, String> {
    let secrets = load_store(root)?;
    Ok(secrets.into_keys().collect())
}

/// Load the local secret store without creating its directory or `.gitignore`.
pub(crate) fn load_store_readonly(root: &Path) -> Result<BTreeMap<String, String>, String> {
    #[cfg(unix)]
    {
        match open_existing_store_dir(root)? {
            Some(dir) => read_store_from_dir(&dir, root),
            None => Ok(BTreeMap::new()),
        }
    }
    #[cfg(not(unix))]
    {
        read_store_portable_existing(root)
    }
}

/// List stored secret names without creating the store directory or `.gitignore`.
pub fn list_secret_names_readonly(root: &Path) -> Result<Vec<String>, String> {
    Ok(load_store_readonly(root)?.into_keys().collect())
}

pub fn remove_secret(root: &Path, name: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(format!(
            "invalid secret name: {name:?} (must match [A-Za-z_][A-Za-z0-9_]*)"
        ));
    }
    let mut secrets = load_store(root)?;
    if secrets.remove(name).is_some() {
        save_store(root, &secrets)?;
    }
    Ok(())
}

/// Resolution failure: ordinary request errors (exit 1) versus keyring config errors (exit 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretResolveError {
    Request(String),
    Config(String),
}

impl SecretResolveError {
    pub fn is_config(&self) -> bool {
        matches!(self, Self::Config(_))
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Request(msg) | Self::Config(msg) => msg,
        }
    }

    pub fn into_message(self) -> String {
        match self {
            Self::Request(msg) | Self::Config(msg) => msg,
        }
    }
}

impl std::fmt::Display for SecretResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

fn missing_secret_message(name: &str) -> String {
    let env_key = env_var_name(name);
    format!(
        "missing secret `{name}` (set environment variable `{env_key}` or run `suzi secret set {name}`)"
    )
}

fn missing_command_secret_message(name: &str) -> String {
    let env_key = env_var_name(name);
    format!(
        "missing secret `{name}` (set environment variable `{env_key}`, add it to an env file, or configure [secrets.commands] {name} in suzi.toml)"
    )
}

fn read_bounded(mut reader: impl Read) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if output.len() <= MAX_COMMAND_OUTPUT_BYTES {
            let remaining = MAX_COMMAND_OUTPUT_BYTES + 1 - output.len();
            output.extend_from_slice(&buffer[..remaining.min(read)]);
        }
    }
    Ok(output)
}

fn drain(mut reader: impl Read) {
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn run_command_secret(
    name: &str,
    argv: &[String],
    timeout: Duration,
) -> Result<String, SecretResolveError> {
    let program = argv.first().map(String::as_str).unwrap_or_default();
    let mut child = Command::new(program)
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            SecretResolveError::Request(format!(
                "failed to run command `{program}` for secret `{name}`: {err}"
            ))
        })?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = stdout_tx.send(read_bounded(stdout));
    });
    // Drain stderr so a chatty child cannot block on a full pipe; its content is discarded.
    std::thread::spawn(move || drain(stderr));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    // shortcut: timeout kills only the direct child, not descendants; use process groups if untrusted commands spawn children.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SecretResolveError::Request(format!(
                        "command `{program}` for secret `{name}` timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SecretResolveError::Request(format!(
                    "failed to wait for command `{program}` for secret `{name}`: {err}"
                )));
            }
        }
    };
    if !status.success() {
        let detail = status
            .code()
            .map(|code| format!("exit code {code}"))
            .unwrap_or_else(|| "no exit code".to_string());
        return Err(SecretResolveError::Request(format!(
            "command `{program}` for secret `{name}` failed with {detail}"
        )));
    }
    let output = match stdout_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(output)) => output,
        Ok(Err(_)) => {
            return Err(SecretResolveError::Request(format!(
                "failed to read output of command `{program}` for secret `{name}`"
            )));
        }
        Err(_) => {
            return Err(SecretResolveError::Request(format!(
                "command `{program}` for secret `{name}` timed out after {}s",
                timeout.as_secs()
            )));
        }
    };
    if output.len() > MAX_COMMAND_OUTPUT_BYTES {
        return Err(SecretResolveError::Request(format!(
            "command `{program}` for secret `{name}` returned too much output"
        )));
    }
    let mut value = String::from_utf8(output).map_err(|_| {
        SecretResolveError::Request(format!(
            "command `{program}` for secret `{name}` returned non-UTF-8 output"
        ))
    })?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() {
        return Err(SecretResolveError::Request(format!(
            "command `{program}` for secret `{name}` returned empty output"
        )));
    }
    Ok(value)
}

fn resolve_command_secret(
    name: &str,
    backend: CommandBackend<'_>,
    known: &mut Findings,
) -> Result<String, SecretResolveError> {
    let cell = {
        let mut cache = backend
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(OnceLock::new()))
            .clone()
    };
    let result = cell.get_or_init(|| match backend.commands.get(name) {
        Some(argv) => run_command_secret(name, argv, Duration::from_secs(COMMAND_TIMEOUT_SECS))
            .map_err(SecretResolveError::into_message),
        None => Err(missing_command_secret_message(name)),
    });
    match result {
        Ok(value) => {
            known.insert(value.clone());
            Ok(value.clone())
        }
        Err(message) => Err(SecretResolveError::Request(message.clone())),
    }
}

fn invalid_name_error(name: &str) -> String {
    format!("invalid secret name: {name:?} (must match [A-Za-z_][A-Za-z0-9_]*)")
}

/// Resolve a named secret with precedence env `SUZI_SECRET_<NAME>` > store > missing.
/// Records resolved values in `known` for redaction.
pub fn resolve_secret(
    name: &str,
    store: &BTreeMap<String, String>,
    known: &mut Findings,
) -> Result<String, String> {
    resolve_secret_with_env(name, store, None, known)
}

/// Resolve a named secret with precedence process env `SUZI_SECRET_<NAME>` > env-file
/// `SUZI_SECRET_<NAME>` > store > missing. Records resolved values in `known` for redaction.
pub fn resolve_secret_with_env(
    name: &str,
    store: &BTreeMap<String, String>,
    env_file: Option<&BTreeMap<String, String>>,
    known: &mut Findings,
) -> Result<String, String> {
    resolve_secret_with_backend(name, store, env_file, None, known)
        .map_err(SecretResolveError::into_message)
}

/// Resolve with process env > env-file > configured backend. `keyring_root` selects the
/// keyring backend (scoped to that project root) and ignores `store`; the keyring is only
/// touched when env and env-file do not supply the value.
pub fn resolve_secret_with_backend(
    name: &str,
    store: &BTreeMap<String, String>,
    env_file: Option<&BTreeMap<String, String>>,
    keyring_root: Option<&Path>,
    known: &mut Findings,
) -> Result<String, SecretResolveError> {
    resolve_secret_with_backends(name, store, env_file, keyring_root, None, known)
}

/// Resolve with process env > env-file > the selected backend: command, keyring, or file store.
pub fn resolve_secret_with_backends(
    name: &str,
    store: &BTreeMap<String, String>,
    env_file: Option<&BTreeMap<String, String>>,
    keyring_root: Option<&Path>,
    command: Option<CommandBackend<'_>>,
    known: &mut Findings,
) -> Result<String, SecretResolveError> {
    if !is_valid_name(name) {
        return Err(SecretResolveError::Request(invalid_name_error(name)));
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
    if let Some(command) = command {
        return resolve_command_secret(name, command, known);
    }
    if let Some(root) = keyring_root {
        return match keyring_get_secret(root, name) {
            Ok(Some(value)) => {
                known.insert(value.clone());
                Ok(value)
            }
            Ok(None) => Err(SecretResolveError::Request(missing_secret_message(name))),
            Err(err) => Err(SecretResolveError::Config(err)),
        };
    }
    if let Some(value) = store.get(name) {
        known.insert(value.clone());
        return Ok(value.clone());
    }
    Err(SecretResolveError::Request(missing_secret_message(name)))
}

fn project_root_id(root: &Path) -> String {
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_os_str().as_encoded_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn keyring_account(root: &Path, kind: &str, name: Option<&str>) -> String {
    let project = project_root_id(root);
    match name {
        Some(name) => format!("{project}:{kind}:{name}"),
        None => format!("{project}:{kind}"),
    }
}

/// Point at the alternatives when the store itself is out of reach, as in containers that block the
/// kernel keyring. Callers handle a missing entry first, so `NoEntry` here is a denied access.
fn keyring_access_error(context: &str, err: keyring::Error) -> String {
    use keyring::Error::{NoEntry, NoStorageAccess, PlatformFailure};
    let hint = match err {
        NoEntry | NoStorageAccess(_) | PlatformFailure(_) => {
            ". If the OS keyring is unavailable here, use SUZI_SECRET_<NAME>, --env-file, or \
             `[secrets] backend = \"file\"`"
        }
        _ => "",
    };
    format!("{context}: {err}{hint}")
}

fn keyring_entry(account: &str, context: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, account).map_err(|err| keyring_access_error(context, err))
}

fn keyring_read_index(root: &Path) -> Result<BTreeSet<String>, String> {
    let context = "failed to access keyring secret store for project";
    let entry = keyring_entry(&keyring_account(root, "index", None), context)?;
    match entry.get_password() {
        Ok(content) => Ok(content
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect()),
        Err(keyring::Error::NoEntry) => Ok(BTreeSet::new()),
        Err(err) => Err(keyring_access_error(context, err)),
    }
}

fn keyring_write_index(root: &Path, names: &BTreeSet<String>) -> Result<(), String> {
    let entry = keyring_entry(
        &keyring_account(root, "index", None),
        "failed to access keyring secret store for project",
    )?;
    if names.is_empty() {
        return match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(keyring_access_error(
                "failed to update keyring secret index",
                err,
            )),
        };
    }
    let content = names.iter().cloned().collect::<Vec<_>>().join("\n");
    entry
        .set_password(&content)
        .map_err(|err| keyring_access_error("failed to update keyring secret index", err))
}

fn keyring_get_secret(root: &Path, name: &str) -> Result<Option<String>, String> {
    let context = "failed to access keyring secret store for project";
    let entry = keyring_entry(&keyring_account(root, "secret", Some(name)), context)?;
    match entry.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(err) => Err(keyring_access_error(context, err)),
    }
}

/// Store a secret in the OS keyring under the project-scoped account and update the name index.
pub fn keyring_set_secret(root: &Path, name: &str, value: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(invalid_name_error(name));
    }
    let mut names = keyring_read_index(root)?;
    let entry = keyring_entry(
        &keyring_account(root, "secret", Some(name)),
        "failed to access keyring secret store for project",
    )?;
    entry.set_password(value).map_err(|err| {
        keyring_access_error(&format!("failed to store secret `{name}` in keyring"), err)
    })?;
    names.insert(name.to_string());
    keyring_write_index(root, &names)
}

/// List project-scoped secret names from the keyring index, sorted; never scans other credentials.
pub fn keyring_list_secret_names(root: &Path) -> Result<Vec<String>, String> {
    Ok(keyring_read_index(root)?.into_iter().collect())
}

/// Remove a project-scoped secret from the keyring; missing entries are idempotent.
pub fn keyring_remove_secret(root: &Path, name: &str) -> Result<(), String> {
    if !is_valid_name(name) {
        return Err(invalid_name_error(name));
    }
    let mut names = keyring_read_index(root)?;
    let context = "failed to access keyring secret store for project";
    let entry = keyring_entry(&keyring_account(root, "secret", Some(name)), context)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => {}
        Err(err) => {
            return Err(keyring_access_error(
                &format!("failed to remove secret `{name}` from keyring"),
                err,
            ));
        }
    }
    if names.remove(name) {
        keyring_write_index(root, &names)?;
    }
    Ok(())
}

pub fn set_secret_for_backend(
    root: &Path,
    backend: SecretBackend,
    name: &str,
    value: &str,
) -> Result<(), String> {
    match backend {
        SecretBackend::File => set_secret(root, name, value),
        SecretBackend::Keyring => keyring_set_secret(root, name, value),
        SecretBackend::Command => Err(
            "secret backend `command` is read-only; configure [secrets.commands] in suzi.toml"
                .to_string(),
        ),
    }
}

pub fn list_secret_names_for_backend(
    root: &Path,
    backend: SecretBackend,
) -> Result<Vec<String>, String> {
    match backend {
        SecretBackend::File => list_secret_names(root),
        SecretBackend::Keyring => keyring_list_secret_names(root),
        SecretBackend::Command => {
            Err("secret backend `command` lists names from [secrets.commands] only".to_string())
        }
    }
}

/// Names-only backend listing that never mutates local storage or .gitignore.
pub fn list_secret_names_readonly_for_backend(
    root: &Path,
    backend: SecretBackend,
) -> Result<Vec<String>, String> {
    match backend {
        SecretBackend::File => list_secret_names_readonly(root),
        SecretBackend::Keyring => keyring_list_secret_names(root),
        SecretBackend::Command => {
            Err("secret backend `command` lists names from [secrets.commands] only".to_string())
        }
    }
}

pub fn remove_secret_for_backend(
    root: &Path,
    backend: SecretBackend,
    name: &str,
) -> Result<(), String> {
    match backend {
        SecretBackend::File => remove_secret(root, name),
        SecretBackend::Keyring => keyring_remove_secret(root, name),
        SecretBackend::Command => Err(
            "secret backend `command` is read-only; configure [secrets.commands] in suzi.toml"
                .to_string(),
        ),
    }
}

#[cfg(test)]
pub(crate) mod keyring_test_support {
    use std::any::Any;
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex, MutexGuard};

    use keyring::credential::{
        Credential, CredentialApi, CredentialBuilderApi, CredentialPersistence,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum TestFailure {
        None,
        BuildPlatform,
        GetNoStorageAccess,
        SetPlatform,
        DeletePlatform,
    }

    struct TestCredential {
        service: String,
        user: String,
    }

    type StoreKey = (String, String);
    type StoreMap = HashMap<StoreKey, Vec<u8>>;

    static STORE: LazyLock<Mutex<StoreMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    static FAILURE: LazyLock<Mutex<TestFailure>> = LazyLock::new(|| Mutex::new(TestFailure::None));
    static TEST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

    fn platform_error() -> keyring::Error {
        keyring::Error::PlatformFailure(Box::new(std::io::Error::other("test keyring unavailable")))
    }

    fn no_access_error() -> keyring::Error {
        keyring::Error::NoStorageAccess(Box::new(std::io::Error::other(
            "test keyring inaccessible",
        )))
    }

    pub(crate) fn lock() -> MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Install the isolated in-memory credential builder and clear its state.
    /// Callers hold the returned guard for the duration of the test.
    pub(crate) fn install() -> MutexGuard<'static, ()> {
        let guard = lock();
        STORE.lock().unwrap().clear();
        *FAILURE.lock().unwrap() = TestFailure::None;
        keyring::set_default_credential_builder(Box::new(TestBuilder));
        guard
    }

    pub(crate) fn set_failure(failure: TestFailure) {
        *FAILURE.lock().unwrap() = failure;
    }

    struct TestBuilder;

    impl CredentialBuilderApi for TestBuilder {
        fn build(
            &self,
            _target: Option<&str>,
            service: &str,
            user: &str,
        ) -> keyring::Result<Box<Credential>> {
            if *FAILURE.lock().unwrap() == TestFailure::BuildPlatform {
                return Err(platform_error());
            }
            Ok(Box::new(TestCredential {
                service: service.to_string(),
                user: user.to_string(),
            }))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn persistence(&self) -> CredentialPersistence {
            CredentialPersistence::ProcessOnly
        }
    }

    impl CredentialApi for TestCredential {
        fn set_secret(&self, secret: &[u8]) -> keyring::Result<()> {
            if *FAILURE.lock().unwrap() == TestFailure::SetPlatform {
                return Err(platform_error());
            }
            STORE
                .lock()
                .unwrap()
                .insert((self.service.clone(), self.user.clone()), secret.to_vec());
            Ok(())
        }

        fn get_secret(&self) -> keyring::Result<Vec<u8>> {
            if *FAILURE.lock().unwrap() == TestFailure::GetNoStorageAccess {
                return Err(no_access_error());
            }
            STORE
                .lock()
                .unwrap()
                .get(&(self.service.clone(), self.user.clone()))
                .cloned()
                .ok_or(keyring::Error::NoEntry)
        }

        fn delete_credential(&self) -> keyring::Result<()> {
            if *FAILURE.lock().unwrap() == TestFailure::DeletePlatform {
                return Err(platform_error());
            }
            match STORE
                .lock()
                .unwrap()
                .remove(&(self.service.clone(), self.user.clone()))
            {
                Some(_) => Ok(()),
                None => Err(keyring::Error::NoEntry),
            }
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn debug_fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TestCredential")
                .field("service", &self.service)
                .field("user", &self.user)
                .finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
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
        assert_eq!(
            fs::read_to_string(&gitignore).unwrap(),
            "secrets.local.toml\n"
        );
        assert!(list_secret_names(&root).unwrap().is_empty());
        #[cfg(unix)]
        {
            let mode = fs::metadata(root.join(".suzi"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn existing_gitignore_gets_missing_entry_and_non_file_is_rejected() {
        let root = temp_root("existingignore");
        fs::create_dir_all(root.join(".suzi")).unwrap();
        fs::write(
            root.join(".suzi/.gitignore"),
            "sessions/\n secrets.local.toml\nsecrets.local.toml\t",
        )
        .unwrap();
        assert!(load_store(&root).unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(),
            "sessions/\n secrets.local.toml\nsecrets.local.toml\t\nsecrets.local.toml\n"
        );
        assert!(load_store(&root).unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(),
            "sessions/\n secrets.local.toml\nsecrets.local.toml\t\nsecrets.local.toml\n"
        );
        fs::write(root.join(".suzi/.gitignore"), "secrets.local.toml   ").unwrap();
        assert!(load_store(&root).unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(),
            "secrets.local.toml   "
        );
        for negated in [
            "secrets.local.toml\n!secrets.local.toml",
            "secrets.local.toml\n!/secrets.local.toml",
            "secrets.local.toml\n!*.toml",
            "secrets.local.toml\n# comment\n!*.toml",
        ] {
            fs::write(root.join(".suzi/.gitignore"), negated).unwrap();
            assert!(load_store(&root).unwrap().is_empty());
            assert_eq!(
                fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(),
                format!("{negated}\nsecrets.local.toml\n")
            );
        }

        fs::remove_file(root.join(".suzi/.gitignore")).unwrap();
        fs::create_dir_all(root.join(".suzi/.gitignore")).unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(err.contains("not a file"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_load_store_creates_gitignore_without_errors() {
        let root = temp_root("concurrentignore");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let root = root.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    load_store(&root)
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().unwrap().is_ok());
        }
        assert_eq!(
            fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(),
            "secrets.local.toml\n"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_store_dir_and_gitignore() {
        use std::os::unix::fs::symlink;

        let root = temp_root("symlinkdir");
        let outside = temp_root("symlinkoutside");
        symlink(&outside, root.join(".suzi")).unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(err.contains("refusing to follow symlink"), "{err}");
        assert!(!outside.join(".gitignore").exists());
        assert!(!outside.join("secrets.local.toml").exists());
        fs::remove_file(root.join(".suzi")).unwrap();

        fs::create_dir_all(root.join(".suzi")).unwrap();
        let target = outside.join("gitignore-target");
        fs::write(&target, "outside\n").unwrap();
        symlink(&target, root.join(".suzi/.gitignore")).unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(err.contains("refusing to follow symlink"), "{err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "outside\n");
        fs::remove_file(root.join(".suzi/.gitignore")).unwrap();

        let dangling = outside.join("dangling-ignore");
        symlink(&dangling, root.join(".suzi/.gitignore")).unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(err.contains("refusing to follow symlink"), "{err}");
        assert!(!dangling.exists());
        fs::remove_file(root.join(".suzi/.gitignore")).unwrap();

        fs::remove_dir(root.join(".suzi")).unwrap();
        fs::write(root.join(".suzi"), "not-a-dir").unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn save_store_cleans_stale_temp_dirs_only() {
        use std::time::{Duration, SystemTime};

        let root = temp_root("staletemps");
        load_store(&root).unwrap();
        let store_dir = root.join(".suzi");
        let stale = store_dir.join(".secrets.local.toml-tmp-123-stale");
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join(STORE_FILE), "stale").unwrap();
        let old = SystemTime::now() - Duration::from_secs(2 * 60 * 60);
        fs::File::open(&stale).unwrap().set_modified(old).unwrap();
        let fresh = store_dir.join(".secrets.local.toml-tmp-123-fresh");
        fs::create_dir(&fresh).unwrap();
        fs::write(fresh.join(STORE_FILE), "fresh").unwrap();
        let stale_gitignore = store_dir.join("..gitignore-tmp-123-stale");
        fs::write(&stale_gitignore, "stale").unwrap();
        fs::File::open(&stale_gitignore)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let fresh_gitignore = store_dir.join("..gitignore-tmp-123-fresh");
        fs::write(&fresh_gitignore, "fresh").unwrap();
        let unrelated = store_dir.join("notes.tmp");
        fs::write(&unrelated, "keep").unwrap();
        let stale_dir = store_dir.join("..gitignore-tmp-123-dir");
        fs::create_dir(&stale_dir).unwrap();
        fs::File::open(&stale_dir)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let target = root.join("outside-target");
        fs::write(&target, "keep").unwrap();
        let link = store_dir.join("..gitignore-tmp-123-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let fifo = store_dir.join("..gitignore-tmp-123-fifo");
        let fifo_c =
            std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(fifo.as_os_str()))
                .unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);

        save_store(&root, &BTreeMap::new()).unwrap();
        assert!(!stale.exists());
        assert!(fresh.exists());
        assert!(!stale_gitignore.exists());
        assert!(fresh_gitignore.exists());
        assert!(unrelated.exists());
        assert!(stale_dir.exists());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        assert!(fs::symlink_metadata(&fifo).is_ok());
        fs::remove_file(fresh.join(STORE_FILE)).unwrap();
        fs::remove_dir(&fresh).unwrap();
        fs::remove_file(&fresh_gitignore).unwrap();
        fs::remove_file(&unrelated).unwrap();
        fs::remove_dir(&stale_dir).unwrap();
        fs::remove_file(&link).unwrap();
        fs::remove_file(&target).unwrap();
        fs::remove_file(&fifo).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn portable_cleanup_sweeps_stale_gitignore_temps_and_preserves_others() {
        use std::time::{Duration, SystemTime};

        let root = temp_root("portablecleanup");
        let store_dir = root.join(STORE_DIR);
        fs::create_dir_all(&store_dir).unwrap();
        let old = SystemTime::now() - Duration::from_secs(2 * 60 * 60);
        let stale_gitignore = store_dir.join("..gitignore-tmp-123-stale");
        fs::write(&stale_gitignore, "stale").unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&stale_gitignore)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let fresh_gitignore = store_dir.join("..gitignore-tmp-123-fresh");
        fs::write(&fresh_gitignore, "fresh").unwrap();
        let unrelated = store_dir.join("notes.tmp");
        fs::write(&unrelated, "keep").unwrap();
        let named_dir = store_dir.join("..gitignore-tmp-123-dir");
        fs::create_dir(&named_dir).unwrap();
        #[cfg(unix)]
        let (stale_store, fresh_store, target, link) = {
            let stale_store = store_dir.join(".secrets.local.toml-tmp-123-stale");
            fs::create_dir(&stale_store).unwrap();
            fs::write(stale_store.join(STORE_FILE), "stale").unwrap();
            fs::File::open(&stale_store)
                .unwrap()
                .set_modified(old)
                .unwrap();
            let fresh_store = store_dir.join(".secrets.local.toml-tmp-123-fresh");
            fs::create_dir(&fresh_store).unwrap();
            fs::write(fresh_store.join(STORE_FILE), "fresh").unwrap();
            let target = root.join("outside-target");
            fs::write(&target, "keep").unwrap();
            let link = store_dir.join("..gitignore-tmp-123-link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            (stale_store, fresh_store, target, link)
        };

        cleanup_stale_store_temps_portable(&store_dir);
        assert!(!stale_gitignore.exists());
        assert!(fresh_gitignore.exists());
        assert!(unrelated.exists());
        assert!(named_dir.exists());
        #[cfg(unix)]
        {
            assert!(!stale_store.exists());
            assert!(fresh_store.exists());
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
            fs::remove_file(link).unwrap();
            fs::remove_file(target).unwrap();
            fs::remove_file(fresh_store.join(STORE_FILE)).unwrap();
            fs::remove_dir(&fresh_store).unwrap();
        }
        fs::remove_file(&fresh_gitignore).unwrap();
        fs::remove_file(&unrelated).unwrap();
        fs::remove_dir(&named_dir).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn store_roundtrip_sorted_and_permissions() {
        let root = temp_root("roundtrip");
        load_store(&root).unwrap();
        assert_eq!(
            fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(),
            "secrets.local.toml\n"
        );
        set_secret(&root, "zeta", "value with \"quotes\"\nand newline").unwrap();
        set_secret(&root, "alpha", "one").unwrap();
        assert_eq!(
            list_secret_names(&root).unwrap(),
            vec!["alpha".to_string(), "zeta".to_string()]
        );
        let store = load_store(&root).unwrap();
        assert_eq!(store.get("alpha").unwrap(), "one");
        assert_eq!(
            store.get("zeta").unwrap(),
            "value with \"quotes\"\nand newline"
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(root.join(".suzi/secrets.local.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!root.join(".suzi/secrets.local.toml.tmp").exists());
        let mut entries: Vec<String> = fs::read_dir(root.join(".suzi"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, [".gitignore", "secrets.local.toml"]);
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
        assert_eq!(
            list_secret_names(&root).unwrap(),
            vec!["keep_me".to_string()]
        );
        let store = load_store(&root).unwrap();
        assert_eq!(store.get("keep_me").unwrap(), "keep-value");
        assert!(!store.contains_key("drop_me"));
        assert_eq!(
            fs::read_to_string(root.join(".suzi/.gitignore")).unwrap(),
            "secrets.local.toml\n"
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(root.join(".suzi/secrets.local.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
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
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(root.join(".suzi/secrets.local.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let content = fs::read_to_string(root.join(".suzi/secrets.local.toml")).unwrap();
        remove_secret(&root, "only_one").unwrap();
        assert_eq!(
            fs::read_to_string(root.join(".suzi/secrets.local.toml")).unwrap(),
            content
        );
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
        assert_eq!(
            list_secret_names(&root).unwrap(),
            vec!["real_secret".to_string()]
        );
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
        let mut known = Findings::new();
        let value = resolve_secret("env_prec_token", &store, &mut known).unwrap();
        assert_eq!(value, "env-value");
        assert!(known.contains("env-value"));
        assert!(!known.contains("store-value"));
        unsafe { env::remove_var(&env_key) };
        let mut known = Findings::new();
        assert_eq!(
            resolve_secret("env_prec_token", &store, &mut known).unwrap(),
            "store-value"
        );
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
        fs::write(
            root.join(STORE_DIR).join(STORE_FILE),
            "[secrets]\napi = 123456789\n",
        )
        .unwrap();
        let err = load_store(&root).unwrap_err();
        assert!(!err.contains("123456789"), "{err}");
        assert!(err.contains("line 2, column"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn missing_secret_error_names_env_and_set() {
        let root = temp_root("missingsec");
        let store = load_store(&root).unwrap();
        let mut known = Findings::new();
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
        let env_file = BTreeMap::from([(
            "SUZI_SECRET_FILE_SECRET".to_string(),
            "file-value".to_string(),
        )]);

        let mut known = Findings::new();
        let value =
            resolve_secret_with_env("file_secret", &store, Some(&env_file), &mut known).unwrap();
        assert_eq!(value, "file-value");
        assert!(known.contains("file-value"));
        assert!(!known.contains("store-value"));

        unsafe { env::set_var("SUZI_SECRET_FILE_SECRET", "process-value") };
        let mut known = Findings::new();
        let value =
            resolve_secret_with_env("file_secret", &store, Some(&env_file), &mut known).unwrap();
        assert_eq!(value, "process-value");
        assert!(known.contains("process-value"));
        assert!(!known.contains("file-value"));
        unsafe { env::remove_var("SUZI_SECRET_FILE_SECRET") };

        let empty = BTreeMap::new();
        let mut known = Findings::new();
        let value =
            resolve_secret_with_env("file_secret", &store, Some(&empty), &mut known).unwrap();
        assert_eq!(value, "store-value");
        assert!(known.contains("store-value"));
    }

    #[test]
    fn keyring_roundtrip_sorted_rm_idempotent_and_no_plaintext_files() {
        use super::keyring_test_support::install;
        let _guard = install();
        let root = temp_root("keyring-roundtrip");
        assert!(keyring_list_secret_names(&root).unwrap().is_empty());
        keyring_set_secret(&root, "zeta", "z-secret").unwrap();
        keyring_set_secret(&root, "alpha", "a-secret").unwrap();
        assert_eq!(
            keyring_list_secret_names(&root).unwrap(),
            vec!["alpha".to_string(), "zeta".to_string()]
        );
        let store = BTreeMap::new();
        let mut known = Findings::new();
        let value =
            resolve_secret_with_backend("alpha", &store, None, Some(&root), &mut known).unwrap();
        assert_eq!(value, "a-secret");
        assert!(known.contains("a-secret"));

        keyring_set_secret(&root, "alpha", "a-updated").unwrap();
        assert_eq!(
            resolve_secret_with_backend("alpha", &store, None, Some(&root), &mut known).unwrap(),
            "a-updated"
        );
        keyring_remove_secret(&root, "zeta").unwrap();
        keyring_remove_secret(&root, "zeta").unwrap();
        keyring_remove_secret(&root, "never_set").unwrap();
        assert_eq!(
            keyring_list_secret_names(&root).unwrap(),
            vec!["alpha".to_string()]
        );
        assert!(!root.join(STORE_DIR).exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn keyring_projects_isolated_and_list_ignores_unrelated_entries() {
        use super::keyring_test_support::install;
        let _guard = install();
        let root_a = temp_root("keyring-project-a");
        let root_b = temp_root("keyring-project-b");
        keyring_set_secret(&root_a, "shared", "value-a").unwrap();
        keyring_set_secret(&root_a, "only_a", "secret-a").unwrap();
        keyring_set_secret(&root_b, "shared", "value-b").unwrap();
        let unrelated = keyring::Entry::new(KEYRING_SERVICE, "unrelated-account").unwrap();
        unrelated.set_password("unrelated-value").unwrap();

        assert_eq!(
            keyring_list_secret_names(&root_a).unwrap(),
            vec!["only_a".to_string(), "shared".to_string()]
        );
        assert_eq!(
            keyring_list_secret_names(&root_b).unwrap(),
            vec!["shared".to_string()]
        );
        let store = BTreeMap::new();
        let mut known = Findings::new();
        assert_eq!(
            resolve_secret_with_backend("shared", &store, None, Some(&root_a), &mut known).unwrap(),
            "value-a"
        );
        assert_eq!(
            resolve_secret_with_backend("shared", &store, None, Some(&root_b), &mut known).unwrap(),
            "value-b"
        );
        keyring_remove_secret(&root_a, "shared").unwrap();
        assert_eq!(
            keyring_list_secret_names(&root_a).unwrap(),
            vec!["only_a".to_string()]
        );
        assert_eq!(
            keyring_list_secret_names(&root_b).unwrap(),
            vec!["shared".to_string()]
        );
        assert_eq!(
            resolve_secret_with_backend("shared", &store, None, Some(&root_b), &mut known).unwrap(),
            "value-b"
        );

        fs::remove_dir_all(&root_a).unwrap();
        fs::remove_dir_all(&root_b).unwrap();
    }

    #[test]
    fn keyring_invalid_names_rejected_before_access() {
        use super::keyring_test_support::{TestFailure, install, set_failure};
        let _guard = install();
        let root = temp_root("keyring-invalid");
        set_failure(TestFailure::BuildPlatform);
        let store = BTreeMap::new();
        for bad in ["1bad", "bad-name", ""] {
            let err = keyring_set_secret(&root, bad, "value").unwrap_err();
            assert!(err.contains("invalid secret name"), "{err}");
            let err = keyring_remove_secret(&root, bad).unwrap_err();
            assert!(err.contains("invalid secret name"), "{err}");
            let mut known = Findings::new();
            let err = resolve_secret_with_backend(bad, &store, None, Some(&root), &mut known)
                .unwrap_err();
            assert!(!err.is_config(), "{err}");
            assert!(err.message().contains("invalid secret name"), "{err}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn keyring_unavailable_errors_are_config_errors_and_never_include_values() {
        use super::keyring_test_support::{TestFailure, install, set_failure};
        let _guard = install();
        let root = temp_root("keyring-unavailable");
        let value = "super-secret-value-931";
        set_failure(TestFailure::BuildPlatform);
        let err = keyring_set_secret(&root, "api", value).unwrap_err();
        assert!(
            err.contains("failed to access keyring secret store for project"),
            "{err}"
        );
        assert!(!err.contains(value), "{err}");
        let err = keyring_list_secret_names(&root).unwrap_err();
        assert!(
            err.contains("failed to access keyring secret store for project"),
            "{err}"
        );
        assert!(err.contains("test keyring unavailable"), "{err}");
        assert!(err.contains("SUZI_SECRET_<NAME>"), "{err}");
        assert!(err.contains("backend = \"file\""), "{err}");
        let err = keyring_remove_secret(&root, "api").unwrap_err();
        assert!(
            err.contains("failed to access keyring secret store for project"),
            "{err}"
        );
        assert!(!err.contains(value), "{err}");

        set_failure(TestFailure::None);
        keyring_set_secret(&root, "api", value).unwrap();
        set_failure(TestFailure::SetPlatform);
        let err = keyring_set_secret(&root, "api", "new-secret-value-444").unwrap_err();
        assert!(
            err.contains("failed to store secret `api` in keyring"),
            "{err}"
        );
        assert!(err.contains("SUZI_SECRET_<NAME>"), "{err}");
        assert!(!err.contains("new-secret-value-444"), "{err}");
        assert!(!err.contains(value), "{err}");

        set_failure(TestFailure::DeletePlatform);
        let err = keyring_remove_secret(&root, "api").unwrap_err();
        assert!(
            err.contains("failed to remove secret `api` from keyring"),
            "{err}"
        );
        assert!(!err.contains(value), "{err}");

        set_failure(TestFailure::GetNoStorageAccess);
        let store = BTreeMap::new();
        let mut known = Findings::new();
        let err =
            resolve_secret_with_backend("api", &store, None, Some(&root), &mut known).unwrap_err();
        assert!(err.is_config(), "{err}");
        assert!(
            err.message()
                .contains("failed to access keyring secret store for project"),
            "{err}"
        );
        assert!(!err.message().contains(value), "{err}");

        set_failure(TestFailure::None);
        keyring_remove_secret(&root, "api").unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn keyring_precedence_env_then_env_file_bypass_unavailable_keyring() {
        use super::keyring_test_support::{TestFailure, install, set_failure};
        let _guard = install();
        let root = temp_root("keyring-precedence");
        unsafe { env::remove_var("SUZI_SECRET_KEYRING_PREC") };
        keyring_set_secret(&root, "keyring_prec", "keyring-value").unwrap();
        set_failure(TestFailure::BuildPlatform);
        let store = BTreeMap::new();
        let env_file = BTreeMap::from([(
            "SUZI_SECRET_KEYRING_PREC".to_string(),
            "env-file-value".to_string(),
        )]);
        let mut known = Findings::new();
        let value = resolve_secret_with_backend(
            "keyring_prec",
            &store,
            Some(&env_file),
            Some(&root),
            &mut known,
        )
        .unwrap();
        assert_eq!(value, "env-file-value");
        assert!(known.contains("env-file-value"));
        assert!(!known.contains("keyring-value"));

        unsafe { env::set_var("SUZI_SECRET_KEYRING_PREC", "process-value") };
        let mut known = Findings::new();
        let value = resolve_secret_with_backend(
            "keyring_prec",
            &store,
            Some(&env_file),
            Some(&root),
            &mut known,
        )
        .unwrap();
        assert_eq!(value, "process-value");
        assert!(known.contains("process-value"));
        assert!(!known.contains("env-file-value"));
        unsafe { env::remove_var("SUZI_SECRET_KEYRING_PREC") };

        let mut known = Findings::new();
        let err =
            resolve_secret_with_backend("keyring_prec", &store, None, Some(&root), &mut known)
                .unwrap_err();
        assert!(err.is_config(), "{err}");

        set_failure(TestFailure::None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn command_runner_reports_exit_code_without_output_and_trims_newline() {
        let err = run_command_secret(
            "api_token",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf leaked-stdout; printf leaked-stderr >&2; exit 7".to_string(),
            ],
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.message().contains("/bin/sh"), "{err}");
        assert!(err.message().contains("exit code 7"), "{err}");
        assert!(!err.message().contains("leaked-stdout"), "{err}");
        assert!(!err.message().contains("leaked-stderr"), "{err}");

        let value = run_command_secret(
            "api_token",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf 'command-value\\n'".to_string(),
            ],
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(value, "command-value");

        let err = run_command_secret(
            "api_token",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf '\\n'".to_string(),
            ],
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.message().contains("empty output"), "{err}");

        let err = run_command_secret(
            "api_token",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf '\\377'".to_string(),
            ],
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.message().contains("non-UTF-8"), "{err}");
        assert!(!err.message().contains("377"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn command_runner_times_out_and_kills_process() {
        let started = std::time::Instant::now();
        let err = run_command_secret(
            "api_token",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf leaked-stdout; while :; do :; done".to_string(),
            ],
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(err.message().contains("timed out"), "{err}");
        assert!(err.message().contains("/bin/sh"), "{err}");
        assert!(!err.message().contains("leaked-stdout"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn command_backend_caches_value_once_and_uses_command_missing_message() {
        let root = temp_root("command-cache");
        let script = root.join("fetch.sh");
        let log = root.join("calls.log");
        fs::write(
            &script,
            "#!/bin/sh\nprintf 'x' >> \"$1\"\nprintf 'cached-command-secret\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let commands = BTreeMap::from([(
            "command_unit_secret".to_string(),
            vec![script.display().to_string(), log.display().to_string()],
        )]);
        let cache = CommandSecretCache::new(BTreeMap::new());
        let backend = CommandBackend {
            commands: &commands,
            cache: &cache,
        };
        let store = BTreeMap::new();
        for _ in 0..2 {
            let mut known = Findings::new();
            let value = resolve_secret_with_backends(
                "command_unit_secret",
                &store,
                None,
                None,
                Some(backend),
                &mut known,
            )
            .unwrap();
            assert_eq!(value, "cached-command-secret");
            assert!(known.contains("cached-command-secret"));
        }
        assert_eq!(fs::read_to_string(&log).unwrap(), "x");

        let mut known = Findings::new();
        let err = resolve_secret_with_backends(
            "missing_command_secret",
            &store,
            None,
            None,
            Some(backend),
            &mut known,
        )
        .unwrap_err();
        assert!(err.message().contains("[secrets.commands]"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn command_output_limit_boundaries() {
        use std::io::Cursor;

        let exact = vec![b'a'; MAX_COMMAND_OUTPUT_BYTES];
        let read = read_bounded(Cursor::new(&exact)).unwrap();
        assert_eq!(read.len(), MAX_COMMAND_OUTPUT_BYTES);
        assert_eq!(read, exact);
        let over = vec![b'b'; MAX_COMMAND_OUTPUT_BYTES + 1];
        let read = read_bounded(Cursor::new(&over)).unwrap();
        assert_eq!(read.len(), MAX_COMMAND_OUTPUT_BYTES + 1);
        assert_eq!(read, over);

        #[cfg(unix)]
        {
            let err = run_command_secret(
                "api_token",
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "head -c 1048577 /dev/zero | tr '\\0' a".to_string(),
                ],
                Duration::from_secs(10),
            )
            .unwrap_err();
            assert!(err.message().contains("too much output"), "{err}");
            assert!(err.message().contains("/bin/sh"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn command_cache_does_not_block_other_secrets_or_cache_hits() {
        let root = temp_root("command-cache-isolation");
        let fast_script = root.join("fast.sh");
        let slow_script = root.join("slow.sh");
        let started = root.join("slow-started");
        let release = root.join("release-slow");
        fs::write(&fast_script, "#!/bin/sh\nprintf 'fast-command-secret\\n'\n").unwrap();
        fs::write(
            &slow_script,
            "#!/bin/sh\n: > \"$1\"\nwhile [ ! -e \"$2\" ]; do sleep 0.02; done\nprintf 'slow-command-secret\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&fast_script, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&slow_script, fs::Permissions::from_mode(0o755)).unwrap();
        let commands = BTreeMap::from([
            ("fast".to_string(), vec![fast_script.display().to_string()]),
            (
                "slow".to_string(),
                vec![
                    slow_script.display().to_string(),
                    started.display().to_string(),
                    release.display().to_string(),
                ],
            ),
        ]);
        let cache = CommandSecretCache::new(BTreeMap::new());
        let backend = CommandBackend {
            commands: &commands,
            cache: &cache,
        };
        let store = BTreeMap::new();
        let store_ref = &store;
        let mut known = Findings::new();
        assert_eq!(
            resolve_secret_with_backends("fast", store_ref, None, None, Some(backend), &mut known,)
                .unwrap(),
            "fast-command-secret"
        );

        let (fast_tx, fast_rx) = std::sync::mpsc::channel();
        let (slow_tx, slow_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let mut known = Findings::new();
                let result = resolve_secret_with_backends(
                    "slow",
                    store_ref,
                    None,
                    None,
                    Some(backend),
                    &mut known,
                )
                .map_err(SecretResolveError::into_message);
                let _ = slow_tx.send(result);
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while !started.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(started.exists(), "slow command did not start");
            scope.spawn(move || {
                let mut known = Findings::new();
                let result = resolve_secret_with_backends(
                    "fast",
                    store_ref,
                    None,
                    None,
                    Some(backend),
                    &mut known,
                )
                .map_err(SecretResolveError::into_message);
                let _ = fast_tx.send(result);
            });
            let fast_result = fast_rx.recv_timeout(Duration::from_secs(1));
            let _ = fs::write(&release, "go");
            match fast_result {
                Ok(Ok(value)) => assert_eq!(value, "fast-command-secret"),
                Ok(Err(err)) => panic!("cached secret failed: {err}"),
                Err(_) => panic!("cached secret waited on a different command"),
            }
            let slow_result = slow_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("slow command result");
            assert_eq!(slow_result.unwrap(), "slow-command-secret");
        });
        fs::remove_dir_all(&root).unwrap();
    }
}

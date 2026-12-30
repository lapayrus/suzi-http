use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};

use cookie_store::{Cookie, CookieStore};
use reqwest::cookie::CookieStore as ReqwestCookieStore;
use serde::{Deserialize, Serialize};

use crate::redact::Findings;
use crate::secrets::{GITIGNORE_FILE, STORE_DIR};

pub const SESSIONS_DIR: &str = "sessions";
pub const LOCKS_DIR: &str = "session-locks";
pub const STATE_FILE: &str = "state.json";

/// Session names match `[A-Za-z0-9_.-]+` and must also be safe path components.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn invalid_name_message(name: &str) -> String {
    format!("invalid session name `{name}`: must match [A-Za-z0-9_.-]+")
}

fn validate_name(name: &str) -> Result<(), String> {
    if is_valid_name(name) {
        Ok(())
    } else {
        Err(invalid_name_message(name))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    #[serde(default)]
    pub oauth: BTreeMap<String, SessionOAuthEntry>,
    #[serde(default)]
    pub cookies: Vec<Cookie<'static>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionOAuthEntry {
    pub access_token: String,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    pub token_url: String,
    pub grant: SessionOAuthGrant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionOAuthGrant {
    ClientCredentials {
        client_id: String,
        client_secret: String,
        #[serde(default)]
        scope: Option<String>,
    },
    Refreshable {
        client_id: String,
        #[serde(default)]
        client_secret: Option<String>,
        #[serde(default)]
        scope: Option<String>,
    },
}

fn sessions_root(root: &Path) -> PathBuf {
    root.join(STORE_DIR).join(SESSIONS_DIR)
}

fn session_dir(root: &Path, name: &str) -> PathBuf {
    sessions_root(root).join(name)
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join(STATE_FILE)
}

fn locks_root(root: &Path) -> PathBuf {
    root.join(STORE_DIR).join(LOCKS_DIR)
}

fn lock_path(root: &Path, name: &str) -> PathBuf {
    locks_root(root).join(format!("{name}.lock"))
}

fn symlink_error(path: &Path, what: &str) -> String {
    format!(
        "refusing to follow symlink for {what}: `{}`",
        path.display()
    )
}

/// Inspect an existing directory, rejecting symlinks and non-directories.
fn check_dir(path: &Path, what: &str) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(path, what));
            }
            if !meta.is_dir() {
                return Err(format!("{what} `{}` is not a directory", path.display()));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "failed to inspect {what} `{}`: {e}",
            path.display()
        )),
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32, what: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| {
        format!(
            "failed to set permissions on {what} `{}`: {e}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32, _what: &str) -> Result<(), String> {
    Ok(())
}

fn ensure_private_dir(path: &Path, what: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(path, what));
            }
            if !meta.is_dir() {
                return Err(format!("{what} `{}` is not a directory", path.display()));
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
            match builder.create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return ensure_private_dir(path, what);
                }
                Err(e) => {
                    return Err(format!("failed to create {what} `{}`: {e}", path.display()));
                }
            }
        }
        Err(e) => {
            return Err(format!(
                "failed to inspect {what} `{}`: {e}",
                path.display()
            ));
        }
    }
    set_mode(path, 0o700, what)
}

fn ensure_sessions_gitignore(root: &Path) -> Result<(), String> {
    let dir = root.join(STORE_DIR);
    let path = dir.join(GITIGNORE_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(&path, "session gitignore"));
            }
            if !meta.is_file() {
                return Err(format!(
                    "session gitignore `{}` is not a file",
                    path.display()
                ));
            }
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
            let missing: Vec<&str> = ["sessions/", "session-locks/"]
                .into_iter()
                .filter(|entry| !content.lines().any(|line| line.trim() == *entry))
                .collect();
            if missing.is_empty() {
                return Ok(());
            }
            let mut updated = content;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            for entry in missing {
                updated.push_str(entry);
                updated.push('\n');
            }
            fs::write(&path, updated)
                .map_err(|e| format!("failed to write `{}`: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::write(
            &path,
            format!(
                "{}\nsessions/\nsession-locks/\n",
                crate::secrets::STORE_FILE
            ),
        )
        .map_err(|e| format!("failed to write `{}`: {e}", path.display())),
        Err(e) => Err(format!("failed to inspect `{}`: {e}", path.display())),
    }
}

/// Serialize load-to-save session runs across threads and processes.
#[derive(Debug)]
pub struct SessionLock {
    file: fs::File,
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Acquire the lock for a session path. Blocks until any run on the same session finishes.
pub fn lock(root: &Path, name: &str) -> Result<SessionLock, String> {
    validate_name(name)?;
    ensure_private_dir(&root.join(STORE_DIR), "session storage directory")?;
    ensure_sessions_gitignore(root)?;
    let locks_dir = locks_root(root);
    ensure_private_dir(&locks_dir, "session lock directory")?;
    let path = lock_path(root, name);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(&path, "session lock"));
            }
            if !meta.is_file() {
                return Err(format!(
                    "session lock path `{}` is not a file",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to inspect session lock `{}`: {e}",
                path.display()
            ));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&path)
        .map_err(|e| format!("failed to open session lock `{}`: {e}", path.display()))?;
    file.lock()
        .map_err(|e| format!("failed to lock session `{name}`: {e}"))?;
    Ok(SessionLock { file })
}

/// Load session state. A missing session is empty; corrupt data or symlinks are config errors.
pub fn load(root: &Path, name: &str) -> Result<SessionState, String> {
    validate_name(name)?;
    let suzi_dir = root.join(STORE_DIR);
    if !check_dir(&suzi_dir, "session storage directory")? {
        return Ok(SessionState::default());
    }
    let sessions_dir = sessions_root(root);
    if !check_dir(&sessions_dir, "sessions directory")? {
        return Ok(SessionState::default());
    }
    let dir = session_dir(root, name);
    if !check_dir(&dir, "session directory")? {
        return Ok(SessionState::default());
    }
    let path = state_path(&dir);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(&path, "session state"));
            }
            if !meta.is_file() {
                return Err(format!(
                    "session `{name}` is corrupt: state path `{}` is not a file",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SessionState::default());
        }
        Err(e) => {
            return Err(format!(
                "failed to inspect session state `{}`: {e}",
                path.display()
            ));
        }
    }
    let content = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read session `{name}` state: {e}"))?;
    let state: SessionState = serde_json::from_str(&content).map_err(|e| {
        format!(
            "session `{name}` is corrupt: failed to parse state at line {}, column {}",
            e.line(),
            e.column()
        )
    })?;
    for (key, entry) in &state.oauth {
        if key.is_empty() || entry.access_token.is_empty() || entry.token_url.is_empty() {
            return Err(format!(
                "session `{name}` is corrupt: OAuth entry has missing required fields"
            ));
        }
    }
    Ok(state)
}

/// Save session state atomically with 0700 directories and a 0600 file.
pub fn save(root: &Path, name: &str, state: &SessionState) -> Result<(), String> {
    validate_name(name)?;
    let suzi_dir = root.join(STORE_DIR);
    ensure_private_dir(&suzi_dir, "session storage directory")?;
    let sessions_dir = sessions_root(root);
    ensure_private_dir(&sessions_dir, "sessions directory")?;
    let dir = session_dir(root, name);
    ensure_private_dir(&dir, "session directory")?;
    ensure_sessions_gitignore(root)?;

    let path = state_path(&dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(symlink_error(&path, "session state"));
        }
        if !meta.is_file() {
            return Err(format!(
                "session `{name}` state path `{}` is not a file",
                path.display()
            ));
        }
    }
    let content = serde_json::to_vec(&state)
        .map_err(|e| format!("failed to serialize session `{name}`: {e}"))?;

    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|e| format!("failed to generate session temp name: {e}"))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(
        ".{STATE_FILE}.{}.{}.tmp",
        std::process::id(),
        suffix
    ));

    let write_result = (|| -> Result<(), String> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(|e| {
            format!(
                "failed to create session temp file `{}`: {e}",
                tmp.display()
            )
        })?;
        set_mode(&tmp, 0o600, "session temp file")?;
        file.write_all(&content)
            .map_err(|e| format!("failed to write session `{name}`: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync session `{name}`: {e}"))?;
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return Err(symlink_error(&path, "session state"));
        }
        fs::rename(&tmp, &path).map_err(|e| format!("failed to save session `{name}`: {e}"))
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

/// List session names sorted ascending. Never reads or prints session contents.
pub fn list(root: &Path) -> Result<Vec<String>, String> {
    let suzi_dir = root.join(STORE_DIR);
    if !check_dir(&suzi_dir, "session storage directory")? {
        return Ok(Vec::new());
    }
    let sessions_dir = sessions_root(root);
    if !check_dir(&sessions_dir, "sessions directory")? {
        return Ok(Vec::new());
    }
    let entries = match fs::read_dir(&sessions_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "failed to list sessions `{}`: {e}",
                sessions_dir.display()
            ));
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| format!("failed to list sessions `{}`: {e}", sessions_dir.display()))?;
        let file_type = entry.file_type().map_err(|e| {
            format!(
                "failed to inspect session `{}`: {e}",
                entry.path().display()
            )
        })?;
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if is_valid_name(name) {
            names.push(name.to_string());
        }
    }
    names.sort();
    Ok(names)
}

/// Remove a session. Missing sessions are a no-op; names only, never contents.
pub fn remove(root: &Path, name: &str) -> Result<(), String> {
    validate_name(name)?;
    let suzi_dir = root.join(STORE_DIR);
    if !check_dir(&suzi_dir, "session storage directory")? {
        return Ok(());
    }
    let sessions_dir = sessions_root(root);
    if !check_dir(&sessions_dir, "sessions directory")? {
        return Ok(());
    }
    let dir = session_dir(root, name);
    if !check_dir(&dir, "session directory")? {
        return Ok(());
    }
    fs::remove_dir_all(&dir).map_err(|e| format!("failed to remove session `{name}`: {e}"))
}

/// Cookie jar implementing reqwest's cookie provider on top of cookie_store so cookies can be
/// persisted across runs. Records every cookie value it sees for redaction.
#[derive(Default)]
pub struct SessionCookieJar {
    store: RwLock<CookieStore>,
    seen: Mutex<BTreeSet<String>>,
    received: Mutex<Vec<ReceivedCookie>>,
}

/// A cookie as a server set it, with the URL that set it. Deletions are kept too, as expired cookies.
pub(crate) type ReceivedCookie = (Cookie<'static>, url::Url);

impl SessionCookieJar {
    pub fn new() -> Self {
        Self {
            store: RwLock::new(CookieStore::new()),
            seen: Mutex::new(BTreeSet::new()),
            received: Mutex::new(Vec::new()),
        }
    }

    pub fn from_cookies(cookies: Vec<Cookie<'static>>) -> Self {
        let mut seen = BTreeSet::new();
        for cookie in &cookies {
            let value = cookie.value();
            if !value.is_empty() {
                seen.insert(value.to_string());
            }
        }
        let store =
            CookieStore::from_cookies::<_, std::io::Error>(cookies.into_iter().map(Ok), false)
                .unwrap_or_else(|_| CookieStore::new());
        Self {
            store: RwLock::new(store),
            seen: Mutex::new(seen),
            received: Mutex::new(Vec::new()),
        }
    }

    /// Drop every cookie and recorded value, so clients sharing this jar can serve an unrelated
    /// request.
    pub fn clear(&self) {
        *self.store.write().unwrap_or_else(PoisonError::into_inner) = CookieStore::new();
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.take_received();
    }

    /// Take the cookies servers set through this jar, in order, so another jar can `inherit` them.
    pub(crate) fn take_received(&self) -> Vec<ReceivedCookie> {
        std::mem::take(&mut *self.received.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Apply cookies another jar received, as if the same servers had set them here.
    pub(crate) fn inherit(&self, received: &[ReceivedCookie]) {
        let mut store = self.store.write().unwrap_or_else(PoisonError::into_inner);
        for (cookie, url) in received {
            let _ = store.insert(cookie.clone(), url);
        }
    }

    pub fn add_known_values(&self, known: &mut Findings) {
        if let Ok(seen) = self.seen.lock() {
            for value in seen.iter() {
                crate::redact::insert_cookie_value(value, known);
            }
        }
    }

    pub fn snapshot(&self) -> Vec<Cookie<'static>> {
        self.store
            .read()
            .map(|store| store.iter_unexpired().cloned().collect())
            .unwrap_or_default()
    }

    /// True when at least one unexpired cookie would be sent to `url`.
    pub fn has_cookies_for(&self, url: &url::Url) -> bool {
        self.store
            .read()
            .map(|store| store.get_request_values(url).next().is_some())
            .unwrap_or(false)
    }
}

fn record_set_cookie_value(raw: &str, seen: &Mutex<BTreeSet<String>>) {
    let first = raw.split(';').next().unwrap_or("");
    if let Some((_, value)) = first.split_once('=') {
        let value = value.trim();
        if !value.is_empty()
            && let Ok(mut seen) = seen.lock()
        {
            seen.insert(value.to_string());
        }
    }
}

impl ReqwestCookieStore for SessionCookieJar {
    fn set_cookies(
        &self,
        cookie_headers: &mut dyn Iterator<Item = &reqwest::header::HeaderValue>,
        url: &url::Url,
    ) {
        let mut store = match self.store.write() {
            Ok(store) => store,
            Err(_) => return,
        };
        for header in cookie_headers {
            let Ok(raw) = std::str::from_utf8(header.as_bytes()) else {
                continue;
            };
            record_set_cookie_value(raw, &self.seen);
            if let Ok(cookie) = Cookie::parse(raw, url).map(Cookie::into_owned) {
                if let Ok(mut received) = self.received.lock() {
                    received.push((cookie.clone(), url.clone()));
                }
                let _ = store.insert(cookie, url);
            }
        }
    }

    fn cookies(&self, url: &url::Url) -> Option<reqwest::header::HeaderValue> {
        let store = self.store.read().ok()?;
        let joined = store
            .get_request_values(url)
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        if joined.is_empty() {
            return None;
        }
        joined.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_names_follow_contract() {
        for valid in ["a", "A-1_b.c", "abc.def"] {
            assert!(is_valid_name(valid), "{valid} should be valid");
        }
        for invalid in ["", ".", "..", "a/b", "a b", "a:b", "é"] {
            assert!(!is_valid_name(invalid), "{invalid} should be invalid");
        }
    }

    #[test]
    fn corrupt_session_errors_omit_deserialized_values_and_variants() {
        let root =
            std::env::temp_dir().join(format!("suzi-session-corrupt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sessions = root.join(".suzi/sessions");
        fs::create_dir_all(sessions.join("variant")).unwrap();
        fs::write(
            sessions.join("variant/state.json"),
            r#"{"oauth":{"default":{"access_token":"token-value-secret","token_url":"https://x","grant":{"kind":"secret-variant"}}},"cookies":[]}"#,
        )
        .unwrap();
        let err = load(&root, "variant").unwrap_err();
        assert!(err.contains("corrupt"), "{err}");
        assert!(err.contains("line 1, column"), "{err}");
        assert!(!err.contains("token-value-secret"), "{err}");
        assert!(!err.contains("secret-variant"), "{err}");

        fs::create_dir_all(sessions.join("type")).unwrap();
        fs::write(
            sessions.join("type/state.json"),
            r#"{"oauth":{},"cookies":"cookie-secret-value"}"#,
        )
        .unwrap();
        let err = load(&root, "type").unwrap_err();
        assert!(err.contains("corrupt"), "{err}");
        assert!(!err.contains("cookie-secret-value"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn session_locks_are_outside_sessions_and_reject_symlinks() {
        let root = std::env::temp_dir().join(format!("suzi-session-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let guard = lock(&root, "alpha").unwrap();
        assert!(list(&root).unwrap().is_empty());
        let lock_path = root.join(".suzi/session-locks/alpha.lock");
        assert!(lock_path.is_file());
        let ignore = fs::read_to_string(root.join(".suzi/.gitignore")).unwrap();
        assert!(ignore.lines().any(|line| line.trim() == "session-locks/"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            assert_eq!(
                fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let outside = root.join("outside");
            fs::write(&outside, "x").unwrap();
            symlink(&outside, root.join(".suzi/session-locks/link.lock")).unwrap();
            let err = lock(&root, "link").unwrap_err();
            assert!(err.contains("refusing to follow symlink"), "{err}");
        }
        drop(guard);
        fs::remove_dir_all(&root).unwrap();
    }
}

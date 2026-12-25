//! `suzi update`: replace this binary with the latest release, refresh installed skills, and the
//! daily "update available" notice.

use std::fs;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use semver::Version;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::errors::{ErrorCode, SuziError};
use crate::install::{Refresh, Refreshed};

const REPO: &str = "https://github.com/lapayrus/suzi-http";
const MAX_DOWNLOAD: u64 = 200 * 1024 * 1024;
const NOTICE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const NOTICE_WAIT: Duration = Duration::from_millis(1000);

pub fn current_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("the package version is valid")
}

/// Release target of this build, or `None` when releases have no archive for it.
fn target() -> Option<&'static str> {
    let musl = cfg!(target_env = "musl");
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") if musl => Some("x86_64-unknown-linux-musl"),
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") if musl => Some("aarch64-unknown-linux-musl"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-gnu"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        ("windows", "x86_64") => Some("x86_64-pc-windows-msvc"),
        _ => None,
    }
}

/// Where releases come from. Only tests use anything but [`Source::github`].
pub struct Source {
    repo: String,
}

impl Source {
    pub fn github() -> Self {
        Self {
            repo: REPO.to_string(),
        }
    }

    #[doc(hidden)]
    pub fn for_tests(repo: String) -> Self {
        Self { repo }
    }

    fn client(&self, timeout: Duration) -> Result<reqwest::blocking::Client, String> {
        reqwest::blocking::Client::builder()
            // Redirects included.
            .https_only(self.repo.starts_with("https://"))
            // Says nothing about this machine, not even the installed version.
            .user_agent("suzi")
            .connect_timeout(Duration::from_secs(10))
            .timeout(timeout)
            .build()
            .map_err(|err| format!("failed to build HTTP client: {err}"))
    }

    /// Version of the latest release, read from where `/releases/latest` redirects to.
    pub fn latest(&self, timeout: Duration) -> Result<Version, String> {
        let response = self
            .client(timeout)?
            .head(format!("{}/releases/latest", self.repo))
            .send()
            .and_then(|response| response.error_for_status())
            .map_err(|err| format!("could not find the latest release: {err}"))?;
        response
            .url()
            .path()
            .rsplit_once("/releases/tag/v")
            .and_then(|(_, version)| Version::parse(version).ok())
            .ok_or_else(|| "could not find the latest release: unexpected redirect".to_string())
    }

    fn download(&self, version: &Version, file: &str) -> Result<Vec<u8>, String> {
        let url = format!("{}/releases/download/v{version}/{file}", self.repo);
        let response = self
            .client(Duration::from_secs(300))?
            .get(&url)
            .send()
            .and_then(|response| response.error_for_status())
            .map_err(|err| format!("could not download {file}: {err}"))?;
        let mut bytes = Vec::new();
        response
            .take(MAX_DOWNLOAD + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("could not download {file}: {err}"))?;
        if bytes.len() as u64 > MAX_DOWNLOAD {
            return Err(format!("could not download {file}: it is too large"));
        }
        Ok(bytes)
    }

    /// Download `version`, verify it, and put it in place of `exe`. On any error `exe` is unchanged.
    pub fn install(&self, version: &Version, exe: &Path) -> Result<(), String> {
        let target = target().ok_or_else(|| {
            format!(
                "no prebuilt binary for {} {}; build from source: {REPO}#install",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?;
        let dir = exe
            .parent()
            .ok_or_else(|| format!("{} has no parent directory", exe.display()))?;
        let name = format!("suzi-{version}-{target}");
        let archive = format!("{name}.{}", if cfg!(windows) { "zip" } else { "tar.gz" });
        // Before the download, so a directory that needs other rights fails at once.
        let staged = Staged::create(dir)?;

        let sums = self.download(version, "SHA256SUMS")?;
        let expected = checksum(&String::from_utf8_lossy(&sums), &archive)?;
        let bytes = self.download(version, &archive)?;
        let actual = hex(&Sha256::digest(&bytes));
        if actual != expected {
            return Err(format!(
                "checksum mismatch for {archive} (expected {expected}, got {actual})"
            ));
        }
        staged.fill(&unpack(&bytes, &name)?)?;
        staged.check(version)?;
        staged.replace(exe)
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The one valid checksum of `archive` in a `SHA256SUMS` file.
fn checksum(sums: &str, archive: &str) -> Result<String, String> {
    let mut found = sums.lines().filter_map(|line| {
        let (sum, file) = line.split_once(char::is_whitespace)?;
        (file.trim_start().trim_start_matches('*') == archive).then_some(sum)
    });
    let Some(sum) = found.next() else {
        return Err(format!("the release has no {archive} in its SHA256SUMS"));
    };
    let valid = sum.len() == 64
        && sum
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid || found.next().is_some() {
        return Err(format!("SHA256SUMS has a malformed entry for {archive}"));
    }
    Ok(sum.to_string())
}

#[cfg(not(windows))]
fn unpack(archive: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let wanted = Path::new(name).join("suzi");
    let fail = |err: std::io::Error| format!("could not unpack {name}: {err}");
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    for entry in archive.entries().map_err(fail)? {
        let entry = entry.map_err(fail)?;
        if entry.header().entry_type().is_file() && entry.path().map_err(fail)? == wanted {
            let mut binary = Vec::new();
            entry
                .take(MAX_DOWNLOAD)
                .read_to_end(&mut binary)
                .map_err(fail)?;
            return Ok(binary);
        }
    }
    Err(format!("{name} does not contain suzi"))
}

#[cfg(windows)]
fn unpack(archive: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(archive))
        .map_err(|err| format!("could not unpack {name}: {err}"))?;
    // 7-Zip and Windows tools disagree about the separator.
    let index = (0..archive.len())
        .find(|&index| {
            archive
                .name_for_index(index)
                .and_then(Result::ok)
                .is_some_and(|entry| entry.replace('\\', "/") == format!("{name}/suzi.exe"))
        })
        .ok_or_else(|| format!("{name} does not contain suzi.exe"))?;
    let entry = archive
        .by_index(index)
        .map_err(|err| format!("could not unpack {name}: {err}"))?;
    let mut binary = Vec::new();
    entry
        .take(MAX_DOWNLOAD)
        .read_to_end(&mut binary)
        .map_err(|err| format!("could not unpack {name}: {err}"))?;
    Ok(binary)
}

/// The new binary next to the old one. Removed on drop unless it took the old one's place.
struct Staged(PathBuf);

impl Staged {
    fn create(dir: &Path) -> Result<Self, String> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|err| format!("failed to name a file: {err}"))?;
        let path = dir.join(format!(
            ".suzi-update-{}{}",
            hex(&random),
            std::env::consts::EXE_SUFFIX
        ));
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|err| format!("could not write to {}: {err}", dir.display()))?;
        Ok(Self(path))
    }

    fn fill(&self, binary: &[u8]) -> Result<(), String> {
        let write = || -> std::io::Result<()> {
            fs::write(&self.0, binary)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755))?;
            }
            fs::File::options().write(true).open(&self.0)?.sync_all()
        };
        write().map_err(|err| format!("could not write {}: {err}", self.0.display()))
    }

    fn check(&self, version: &Version) -> Result<(), String> {
        let output = Command::new(&self.0)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .map_err(|err| format!("the new binary does not run on this system: {err}"))?;
        let reported = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || reported.trim_end() != format!("suzi {version}") {
            return Err(format!("the new binary did not report `suzi {version}`"));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    fn replace(self, exe: &Path) -> Result<(), String> {
        fs::rename(&self.0, exe)
            .map_err(|err| format!("could not replace {}: {err}", exe.display()))
    }

    /// Windows cannot overwrite a running program but can rename it.
    #[cfg(windows)]
    fn replace(self, exe: &Path) -> Result<(), String> {
        let fail = |err| format!("could not replace {}: {err}", exe.display());
        let old = self.0.with_extension("old");
        fs::rename(exe, &old).map_err(fail)?;
        if let Err(err) = fs::rename(&self.0, exe) {
            let _ = fs::rename(&old, exe);
            return Err(fail(err));
        }
        // Fails while the old program runs; the next update removes it.
        let _ = fs::remove_file(&old);
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Remove binaries that an earlier update on Windows could not delete while they ran.
#[cfg(windows)]
fn remove_old_binaries(exe: &Path) {
    for entry in exe
        .parent()
        .and_then(|dir| fs::read_dir(dir).ok())
        .into_iter()
        .flatten()
    {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".suzi-update-") && name.ends_with(".old") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// How to update a binary that something else installed, or `None` if suzi may replace it.
fn managed_by(exe: &Path) -> Option<String> {
    let path = exe.to_string_lossy().replace('\\', "/");
    if path.contains("/Cellar/") {
        return Some("run `brew upgrade suzi`".to_string());
    }
    if path.starts_with("/nix/store/") {
        return Some("update it with Nix".to_string());
    }
    if path.starts_with("/usr/bin/") || path.starts_with("/bin/") {
        return Some("update it with your system's package manager".to_string());
    }
    let dir = exe.parent()?;
    if dir.join(".cargo-lock").exists() || dir.join(".fingerprint").exists() {
        return Some("this is a source build: pull the changes and build again".to_string());
    }
    let crates = fs::read_to_string(dir.parent()?.join(".crates.toml")).ok()?;
    let entry = crates
        .lines()
        .find(|line| line.trim_start().starts_with("\"suzi-http "))?;
    Some(if entry.contains("(registry+") {
        "run `cargo install suzi-http --locked`".to_string()
    } else {
        format!("run `cargo install --git {REPO} --locked`")
    })
}

fn current_exe() -> Result<PathBuf, String> {
    std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|err| format!("could not find the running suzi binary: {err}"))
}

/// Run `suzi update`.
pub fn run(check: bool, skills_only: bool, json: bool, root: &Path, error_json: bool) -> i32 {
    let result = if skills_only {
        refresh_skills(root, json)
    } else {
        update(&Source::github(), check, json, root)
    };
    match result {
        Ok((text, code)) => match crate::output::write_stdout(&text) {
            Ok(()) | Err(crate::output::StdoutWriteError::BrokenPipe) => code,
            Err(err) => {
                eprintln!("error: failed to write stdout: {err}");
                2
            }
        },
        Err(error) => {
            let error = error.with_command("update");
            if error_json {
                eprintln!("{}", error.envelope_string());
            } else {
                eprintln!("error: {}", error.message);
                if let Some(hint) = &error.hint {
                    eprintln!("  hint: {hint}");
                }
            }
            2
        }
    }
}

fn update(
    source: &Source,
    check: bool,
    json: bool,
    root: &Path,
) -> Result<(String, i32), SuziError> {
    let transport = |message| SuziError::new(ErrorCode::Transport, message);
    let current = current_version();
    let latest = source.latest(Duration::from_secs(30)).map_err(transport)?;
    let available = latest > current;
    if check {
        let text = if json {
            document(&json!({
                "version": current.to_string(),
                "latest": latest.to_string(),
                "update_available": available,
            }))
        } else if available {
            format!("suzi {latest} is available (this is {current}); run `suzi update`\n")
        } else {
            format!("suzi {current} is the latest release\n")
        };
        return Ok((text, i32::from(available)));
    }

    let exe = current_exe().map_err(SuziError::io)?;
    if available {
        if let Some(how) = managed_by(&exe) {
            return Err(SuziError::usage(format!(
                "suzi {latest} is available, but suzi did not install {} itself",
                exe.display()
            ))
            .with_hint(Some(format!("{how}, then run `suzi update --skills`"))));
        }
        #[cfg(windows)]
        remove_old_binaries(&exe);
        source.install(&latest, &exe).map_err(|message| {
            SuziError::io(format!("{message}; suzi {current} is still installed"))
        })?;
    }

    // Only the new binary has the new skill.
    let skills = if available {
        skills_from(&exe, root)
    } else {
        Ok(skills_json(&crate::install::refresh_skills(root)))
    };
    let failed = match &skills {
        Ok(skills) => has_errors(skills),
        Err(_) => true,
    };
    let text = if json {
        document(&json!({
            "version": latest.max(current.clone()).to_string(),
            "previous": current.to_string(),
            "updated": available,
            "skills": skills.as_ref().ok(),
        }))
    } else {
        let mut text = if available {
            format!("updated suzi {current} -> {latest}: {}\n", exe.display())
        } else {
            format!("suzi {current} is the latest release\n")
        };
        text.push_str(&skills_text(skills.as_deref().unwrap_or_default()));
        if available {
            text.push_str("Restart running coding agents so they load the new version.\n");
        }
        text
    };
    if let Err(message) = skills {
        eprintln!("warning: {message}; run `suzi update --skills`");
    }
    Ok((text, if failed { 2 } else { 0 }))
}

fn refresh_skills(root: &Path, json: bool) -> Result<(String, i32), SuziError> {
    let skills = skills_json(&crate::install::refresh_skills(root));
    let code = if has_errors(&skills) { 2 } else { 0 };
    let text = if json {
        document(&json!({"version": env!("CARGO_PKG_VERSION"), "skills": skills}))
    } else {
        skills_text(&skills)
    };
    Ok((text, code))
}

fn skills_from(exe: &Path, root: &Path) -> Result<Vec<Value>, String> {
    let output = Command::new(exe)
        .args(["update", "--skills", "--json"])
        .current_dir(root)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|err| format!("could not refresh the installed skills: {err}"))?;
    serde_json::from_slice::<Value>(&output.stdout)
        .ok()
        .and_then(|value| value["skills"].as_array().cloned())
        .ok_or_else(|| "could not refresh the installed skills".to_string())
}

fn document(value: &Value) -> String {
    format!("{value:#}\n")
}

fn has_errors(skills: &[Value]) -> bool {
    skills.iter().any(|skill| skill["status"] == "error")
}

fn skills_json(skills: &[Refreshed]) -> Vec<Value> {
    skills
        .iter()
        .map(|skill| {
            let (status, detail) = match &skill.outcome {
                Refresh::UpToDate => ("up_to_date", None),
                Refresh::Updated => ("updated", None),
                Refresh::Edited(file) => (
                    "edited",
                    Some(format!(
                        "{file} was changed; to replace it, run `{}`",
                        skill.command
                    )),
                ),
                Refresh::Newer(version) => (
                    "newer",
                    Some(format!("installed by suzi {version}; left as it is")),
                ),
                Refresh::Failed(message) => ("error", Some(message.clone())),
            };
            let mut value = json!({
                "harness": skill.harness,
                "scope": skill.scope,
                "path": skill.path,
                "status": status,
            });
            if let Some(detail) = detail {
                value["detail"] = detail.into();
            }
            value
        })
        .collect()
}

fn skills_text(skills: &[Value]) -> String {
    if skills.is_empty() {
        return "no installed skills found here or in the home directory\n".to_string();
    }
    let mut text = String::new();
    for skill in skills {
        let field = |name: &str| skill[name].as_str().unwrap_or_default();
        text.push_str(&format!(
            "skill {} for {} ({}): {}",
            field("status").replace('_', " "),
            field("harness"),
            field("scope"),
            field("path")
        ));
        if let Some(detail) = skill["detail"].as_str() {
            text.push_str(&format!("\n  {detail}"));
        }
        text.push('\n');
    }
    text
}

/// A check for a newer release, running next to a command.
pub struct Notice {
    started: std::time::Instant,
    latest: mpsc::Receiver<Version>,
}

impl Notice {
    /// Start a check unless one ran in the last day, output is not for a person, or it is turned off.
    pub fn start() -> Option<Self> {
        if !std::io::stderr().is_terminal()
            || !std::io::stdout().is_terminal()
            || notices_off(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
            || !claim(&stamp_path()?, SystemTime::now())
        {
            return None;
        }
        let (sender, latest) = mpsc::channel();
        std::thread::spawn(move || {
            if let Ok(version) = Source::github().latest(Duration::from_secs(5)) {
                let _ = sender.send(version);
            }
        });
        Some(Self {
            started: std::time::Instant::now(),
            latest,
        })
    }

    /// Print the result. A command that took under a second waits for the rest of it, at most.
    pub fn finish(self) {
        let wait = NOTICE_WAIT.saturating_sub(self.started.elapsed());
        if let Ok(latest) = self.latest.recv_timeout(wait)
            && latest > current_version()
        {
            let how = current_exe()
                .ok()
                .and_then(|exe| managed_by(&exe))
                .unwrap_or_else(|| "run `suzi update`".to_string());
            eprintln!(
                "\nsuzi {latest} is available (this is {}): {how}",
                current_version()
            );
        }
    }
}

fn notices_off(is_set: impl Fn(&str) -> bool) -> bool {
    is_set("SUZI_NO_UPDATE_CHECK") || is_set("CI")
}

fn stamp_path() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
    let cache = if cfg!(windows) {
        PathBuf::from(var("LOCALAPPDATA")?)
    } else if let Some(cache) = var("XDG_CACHE_HOME") {
        PathBuf::from(cache)
    } else if cfg!(target_os = "macos") {
        PathBuf::from(var("HOME")?).join("Library/Caches")
    } else {
        PathBuf::from(var("HOME")?).join(".cache")
    };
    Some(cache.join("suzi").join("last-update-check"))
}

/// Whether a check is due at `now`. Records it first, so failures do not repeat all day.
fn claim(stamp: &Path, now: SystemTime) -> bool {
    let recent = fs::metadata(stamp)
        .and_then(|meta| meta.modified())
        .is_ok_and(|last| {
            now.duration_since(last)
                .is_ok_and(|age| age < NOTICE_INTERVAL)
        });
    !recent
        && stamp
            .parent()
            .is_some_and(|dir| fs::create_dir_all(dir).is_ok())
        && fs::write(stamp, "").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_need_exactly_one_valid_entry() {
        let sum = "a".repeat(64);
        let good = format!("{sum}  a.tar.gz\n{sum} *b.tar.gz\n");
        assert_eq!(checksum(&good, "a.tar.gz").unwrap(), sum);
        assert_eq!(checksum(&good, "b.tar.gz").unwrap(), sum);
        assert!(
            checksum(&good, "c.tar.gz")
                .unwrap_err()
                .contains("no c.tar.gz")
        );
        for bad in [
            format!("{sum}  a\n{sum}  a\n"),
            "abc  a\n".to_string(),
            format!("{}  a\n", "A".repeat(64)),
        ] {
            assert!(checksum(&bad, "a").unwrap_err().contains("malformed"));
        }
    }

    #[test]
    fn package_managers_keep_control_of_their_binaries() {
        let how = |path: &str| managed_by(Path::new(path));
        assert!(
            how("/opt/homebrew/Cellar/suzi/2.3.0/bin/suzi")
                .unwrap()
                .contains("brew")
        );
        assert!(how("/usr/bin/suzi").unwrap().contains("package manager"));
        assert!(how("/nix/store/x-suzi/bin/suzi").unwrap().contains("Nix"));
        assert_eq!(how("/nonexistent/.local/bin/suzi"), None);
        assert_eq!(how("/usr/local/bin/suzi"), None);

        let dir = std::env::temp_dir().join(format!("suzi-managed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        let exe = dir.join("bin/suzi");
        assert_eq!(managed_by(&exe), None);
        for (source, expected) in [
            (
                "registry+https://example.invalid",
                "cargo install suzi-http",
            ),
            ("git+https://example.invalid#1", "cargo install --git"),
        ] {
            let entry = format!("[v1]\n\"suzi-http 2.3.0 ({source})\" = [\"suzi\"]\n");
            fs::write(dir.join(".crates.toml"), entry).unwrap();
            assert!(managed_by(&exe).unwrap().contains(expected));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn notices_run_once_a_day_and_can_be_turned_off() {
        assert!(!notices_off(|_| false));
        assert!(notices_off(|name| name == "CI"));
        assert!(notices_off(|name| name == "SUZI_NO_UPDATE_CHECK"));

        let dir = std::env::temp_dir().join(format!("suzi-notice-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let stamp = dir.join("suzi/last-update-check");
        let now = SystemTime::now();
        assert!(claim(&stamp, now));
        assert!(!claim(&stamp, now + Duration::from_secs(60)));
        assert!(claim(&stamp, now + NOTICE_INTERVAL * 2));
        fs::remove_dir_all(&dir).unwrap();
        // Without a place to record the check there is none.
        fs::write(&dir, "").unwrap();
        assert!(!claim(&stamp, now));
        fs::remove_file(&dir).unwrap();
    }
}

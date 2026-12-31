//! `suzi update`: replacing the binary and refreshing installed skills. Offline.
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("suzi-update-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("home")).unwrap();
        fs::create_dir_all(path.join("project")).unwrap();
        Self(path)
    }

    fn suzi(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_suzi"))
            .args(args)
            .current_dir(self.0.join("project"))
            .env("HOME", self.0.join("home"))
            .env("USERPROFILE", self.0.join("home"))
            .env("XDG_CONFIG_HOME", self.0.join("home"))
            .env_remove("COPILOT_HOME")
            .output()
            .unwrap()
    }

    fn refresh(&self, code: i32) -> Vec<Value> {
        let out = self.suzi(&["update", "--skills", "--json"]);
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
        value["skills"].as_array().unwrap().clone()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SKILL: &str = "project/.claude/skills/suzi";

/// Rewrite the record as if `version` had installed `SKILL.md` with `core`.
fn installed_by(dir: &TestDir, version: &str, core: &str) {
    use sha2::{Digest, Sha256};
    let skill = dir.0.join(SKILL);
    let path = skill.join(".suzi-skill.json");
    let mut record: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let hash: String = Sha256::digest(core.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    record["version"] = version.into();
    record["files"]["SKILL.md"] = hash.into();
    fs::write(&path, record.to_string()).unwrap();
    fs::write(skill.join("SKILL.md"), core).unwrap();
}

#[test]
fn refresh_updates_only_installed_skills_in_both_scopes() {
    let dir = TestDir::new("scopes");
    assert!(dir.refresh(0).is_empty());
    assert_eq!(fs::read_dir(dir.0.join("project")).unwrap().count(), 0);

    assert!(dir.suzi(&["skill"]).status.success());
    let global = ["install", "--harness", "codex", "--global", "--skill"];
    assert!(dir.suzi(&global).status.success());
    installed_by(&dir, "2.3.0", "an older skill\n");
    let skills = dir.refresh(0);
    let summary: Vec<_> = skills
        .iter()
        .map(|s| (&s["harness"], &s["scope"], &s["status"]))
        .map(|(a, b, c)| format!("{a} {b} {c}").replace('"', ""))
        .collect();
    assert_eq!(
        summary,
        ["claude project updated", "codex global up_to_date"]
    );
    assert!(dir.suzi(&["skill", "--check"]).status.success());
    assert_eq!(dir.refresh(0)[0]["status"], "up_to_date");
}

#[test]
fn refresh_keeps_edits_and_newer_skills() {
    let dir = TestDir::new("keep");
    assert!(dir.suzi(&["skill"]).status.success());
    let core = dir.0.join(SKILL).join("SKILL.md");

    installed_by(&dir, "999.0.0", "a newer skill\n");
    let skill = &dir.refresh(0)[0];
    assert_eq!(skill["status"], "newer");
    assert!(skill["detail"].as_str().unwrap().contains("999.0.0"));
    assert_eq!(fs::read_to_string(&core).unwrap(), "a newer skill\n");

    installed_by(&dir, "2.3.0", "an older skill\n");
    fs::write(&core, "my own notes\n").unwrap();
    let skill = &dir.refresh(0)[0];
    assert_eq!(skill["status"], "edited");
    assert!(skill["detail"].as_str().unwrap().contains("`suzi skill`"));
    assert_eq!(fs::read_to_string(&core).unwrap(), "my own notes\n");

    // No record and no known release: suzi cannot tell, so it keeps the file.
    fs::remove_file(dir.0.join(SKILL).join(".suzi-skill.json")).unwrap();
    assert_eq!(dir.refresh(0)[0]["status"], "edited");
    assert_eq!(fs::read_to_string(&core).unwrap(), "my own notes\n");
}

#[test]
fn refresh_repairs_missing_files_and_adds_a_missing_record() {
    let dir = TestDir::new("repair");
    assert!(dir.suzi(&["skill"]).status.success());
    let skill = dir.0.join(SKILL);
    fs::remove_file(skill.join("references/auth.md")).unwrap();
    assert_eq!(dir.refresh(0)[0]["status"], "updated");
    assert!(skill.join("references/auth.md").exists());

    fs::remove_file(skill.join(".suzi-skill.json")).unwrap();
    assert_eq!(dir.refresh(0)[0]["status"], "up_to_date");
    assert!(skill.join(".suzi-skill.json").exists());
}

#[cfg(unix)]
#[test]
fn refresh_refuses_symlinks() {
    let dir = TestDir::new("symlink");
    assert!(dir.suzi(&["skill"]).status.success());
    let core = dir.0.join(SKILL).join("SKILL.md");
    let outside = dir.0.join("outside.md");
    fs::rename(&core, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &core).unwrap();
    let skill = &dir.refresh(2)[0];
    assert_eq!(skill["status"], "error");
    assert!(skill["detail"].as_str().unwrap().contains("symlink"));
}

#[test]
fn doctor_reports_stale_global_skills() {
    let dir = TestDir::new("doctor");
    let global = ["install", "--harness", "claude", "--global", "--skill"];
    assert!(dir.suzi(&global).status.success());
    let core = dir.0.join("home/.claude/skills/suzi/SKILL.md");
    fs::write(&core, "stale").unwrap();
    let out = dir.suzi(&["doctor", "--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "stale_skill")
        .unwrap();
    assert!(finding["fix"].as_str().unwrap().contains("--global"));
}

/// The archives hold a shell script, and Windows releases are zip files.
#[cfg(unix)]
mod binary {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;
    use suzi_http::update::Source;

    fn target() -> String {
        let arch = std::env::consts::ARCH;
        if cfg!(target_os = "macos") {
            format!("{arch}-apple-darwin")
        } else if cfg!(target_env = "musl") {
            format!("{arch}-unknown-linux-musl")
        } else {
            format!("{arch}-unknown-linux-gnu")
        }
    }

    fn archive(version: &str, reports: &str) -> Vec<u8> {
        let script = format!("#!/bin/sh\necho 'suzi {reports}'\n");
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (file, content) in [("README.md", "readme"), ("suzi", script.as_str())] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            let path = format!("suzi-{version}-{}/{file}", target());
            tar.append_data(&mut header, path, content.as_bytes())
                .unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    /// Serve a release 9.9.9 with this archive and `SHA256SUMS`.
    fn serve(archive: Vec<u8>, sums: String) -> Source {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let request = lines.next().unwrap().unwrap();
                while lines.next().is_some_and(|line| !line.unwrap().is_empty()) {}
                let path = request.split(' ').nth(1).unwrap();
                let (status, extra, body) = if path == "/releases/latest" {
                    ("302 Found", "Location: /releases/tag/v9.9.9\r\n", &[][..])
                } else if path == "/releases/tag/v9.9.9" {
                    ("200 OK", "", &[][..])
                } else if path.ends_with("/v9.9.9/SHA256SUMS") {
                    ("200 OK", "", sums.as_bytes())
                } else if path.contains("/v9.9.9/suzi-9.9.9-") {
                    ("200 OK", "", &archive[..])
                } else {
                    ("404 Not Found", "", &[][..])
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        Source::for_tests(format!("http://{address}"))
    }

    fn sums(archive: &[u8]) -> String {
        let hash: String = Sha256::digest(archive)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("{hash}  suzi-9.9.9-{}.tar.gz\n", target())
    }

    /// Install 9.9.9 over an old binary; returns the result and what is in its directory after.
    fn install(name: &str, archive: Vec<u8>, sums: String) -> (Result<(), String>, String) {
        let dir = TestDir::new(name);
        let exe = dir.0.join("home/suzi");
        fs::write(&exe, "old").unwrap();
        let source = serve(archive, sums);
        let latest = source.latest(Duration::from_secs(10)).unwrap();
        assert_eq!(latest.to_string(), "9.9.9");
        let result = source.install(&latest, &exe);
        assert_eq!(fs::read_dir(dir.0.join("home")).unwrap().count(), 1);
        if result.is_ok() {
            let mode = fs::metadata(&exe).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        (result, fs::read_to_string(&exe).unwrap())
    }

    #[test]
    fn replaces_the_binary_with_a_verified_release() {
        let good = archive("9.9.9", "9.9.9");
        let (result, content) = install("good", good.clone(), sums(&good));
        result.unwrap();
        assert!(content.contains("suzi 9.9.9"));
    }

    #[test]
    fn keeps_the_old_binary_when_anything_is_wrong() {
        let good = archive("9.9.9", "9.9.9");
        let wrong_version = archive("9.9.9", "9.9.8");
        let no_binary = archive("9.9.7", "9.9.9");
        let cases = [
            ("damaged", good.clone(), sums(b"other"), "checksum mismatch"),
            ("unlisted", good, String::new(), "no suzi-9.9.9"),
            (
                "version",
                wrong_version.clone(),
                sums(&wrong_version),
                "did not report",
            ),
            (
                "empty",
                no_binary.clone(),
                sums(&no_binary),
                "does not contain suzi",
            ),
        ];
        for (name, archive, sums, message) in cases {
            let (result, content) = install(name, archive, sums);
            let err = result.unwrap_err();
            assert!(err.contains(message), "{name}: {err}");
            assert_eq!(content, "old", "{name}");
        }
    }
}

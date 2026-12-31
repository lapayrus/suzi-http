//! `suzi skill` and `suzi install --skill` with the multi-file skill.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HARNESSES: [(&str, &str, &str); 10] = [
    ("claude", ".claude/skills/suzi", ".claude/skills/suzi"),
    ("codex", ".agents/skills/suzi", ".agents/skills/suzi"),
    (
        "opencode",
        ".opencode/skills/suzi",
        ".config/opencode/skills/suzi",
    ),
    ("omp", ".omp/skills/suzi", ".omp/agent/skills/suzi"),
    ("pi", ".pi/skills/suzi", ".pi/agent/skills/suzi"),
    ("cursor", ".cursor/skills/suzi", ".cursor/skills/suzi"),
    ("gemini", ".gemini/skills/suzi", ".gemini/skills/suzi"),
    ("copilot", ".github/skills/suzi", ".copilot/skills/suzi"),
    ("cline", ".cline/skills/suzi", ".cline/skills/suzi"),
    ("devin", ".devin/skills/suzi", ".config/devin/skills/suzi"),
];

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("suzi-skillset-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn suzi(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_suzi"))
            .args(args)
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", &self.0)
            .env_remove("COPILOT_HOME")
            .output()
            .unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// File names under a skill directory, sorted, to prove nothing extra is left behind.
fn listing(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            names.extend(listing(&path));
        } else {
            names.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    names.sort();
    names
}

#[test]
fn every_harness_upgrades_from_the_old_single_file() {
    let dir = TestDir::new("upgrade");
    for (harness, project, global) in HARNESSES {
        for (scope, skill_dir) in [("--project", project), ("--global", global)] {
            let skill_dir = dir.0.join(skill_dir);
            let _ = fs::remove_dir_all(&skill_dir);
            fs::create_dir_all(&skill_dir).unwrap();
            fs::write(skill_dir.join("SKILL.md"), "old single-file skill").unwrap();
            if scope == "--project" {
                let out = dir.suzi(&["skill", "--check", "--harness", harness]);
                assert_eq!(out.status.code(), Some(1), "{harness}");
                let err = text(&out.stderr);
                assert_eq!(err.lines().count(), 1, "{err}");
                assert!(
                    err.contains(&format!("stale at {project}/SKILL.md")),
                    "{err}"
                );
            }

            let out = dir.suzi(&["install", "--harness", harness, "--skill", scope]);
            assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
            assert_eq!(text(&out.stdout).lines().count(), 1);

            let core = fs::read_to_string(skill_dir.join("SKILL.md")).unwrap();
            assert_eq!(core, text(&dir.suzi(&["skill", "--stdout"]).stdout));
            let mut expected = vec![".suzi-skill.json".to_string(), "SKILL.md".to_string()];
            for link in core.split("](references/").skip(1) {
                let file = link.split(')').next().unwrap();
                let name = file.strip_suffix(".md").unwrap();
                let out = dir.suzi(&["skill", "--stdout", "--reference", name]);
                assert_eq!(out.status.code(), Some(0), "{name}");
                let installed = fs::read(skill_dir.join("references").join(file)).unwrap();
                assert_eq!(installed, out.stdout, "{name}");
                if !expected.contains(&file.to_string()) {
                    expected.push(file.to_string());
                }
            }
            expected.sort();
            assert!(expected.len() > 5);
            assert_eq!(listing(&skill_dir), expected, "{harness} {scope}");
        }
        let out = dir.suzi(&["skill", "--check", "--harness", harness]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    }
}

#[test]
fn check_names_the_missing_or_stale_reference() {
    let dir = TestDir::new("reference");
    assert_eq!(dir.suzi(&["skill"]).status.code(), Some(0));
    let reference = dir.0.join(".claude/skills/suzi/references/auth.md");
    fs::write(&reference, "stale").unwrap();
    let out = dir.suzi(&["skill", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    let err = text(&out.stderr);
    assert!(
        err.contains("stale at .claude/skills/suzi/references/auth.md")
            && err.contains("suzi skill"),
        "{err}"
    );
    fs::remove_file(&reference).unwrap();
    let out = dir.suzi(&["--error-json", "skill", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(
        json["error"]["context"]["file"],
        ".claude/skills/suzi/references/auth.md"
    );
    assert_eq!(dir.suzi(&["skill"]).status.code(), Some(0));
    assert_eq!(dir.suzi(&["skill", "--check"]).status.code(), Some(0));
}

#[test]
fn unknown_reference_is_a_usage_error_listing_names() {
    let dir = TestDir::new("unknown");
    let out = dir.suzi(&["skill", "--stdout", "--reference", "nope"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(text(&out.stderr).contains("redaction"));
    let out = dir.suzi(&["skill", "--reference", "run"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!dir.0.join(".claude").exists());
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused_before_anything_is_written() {
    use std::os::unix::fs::symlink;
    for link in ["references", "references/run.md", "SKILL.md"] {
        for args in [
            &["skill"][..],
            &["install", "--harness", "claude", "--skill"][..],
        ] {
            let dir = TestDir::new(&format!(
                "symlink-{}-{}",
                link.replace('/', "-"),
                args.len()
            ));
            let outside = TestDir::new(&format!("out-{}-{}", link.replace('/', "-"), args.len()));
            let skill_dir = dir.0.join(".claude/skills/suzi");
            let path = skill_dir.join(link);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let target = if link == "references" {
                outside.0.clone()
            } else {
                let file = outside.0.join("target");
                fs::write(&file, "keep").unwrap();
                file
            };
            symlink(&target, &path).unwrap();

            let out = dir.suzi(args);
            assert_eq!(out.status.code(), Some(2), "{link}");
            assert!(text(&out.stderr).contains("symlink"), "{link}");
            let left = fs::read_dir(&outside.0).unwrap().count();
            assert_eq!(left, usize::from(link != "references"), "{link}");
            if link != "references" {
                assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
            }
            if link != "SKILL.md" {
                assert!(!skill_dir.join("SKILL.md").exists(), "{link}");
            }
            assert!(!skill_dir.join("references/auth.md").exists(), "{link}");
        }
    }
}

#[cfg(unix)]
#[test]
fn check_does_not_follow_a_symlinked_reference() {
    let dir = TestDir::new("check-symlink");
    assert_eq!(dir.suzi(&["skill"]).status.code(), Some(0));
    let reference = dir.0.join(".claude/skills/suzi/references/auth.md");
    let moved = dir.0.join("auth-copy.md");
    fs::rename(&reference, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &reference).unwrap();
    let out = dir.suzi(&["skill", "--check"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("symlink"));
}

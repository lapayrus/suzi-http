//! `suzi init` and `suzi doctor`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

const FIXTURE: &str = "example-fixtures/example.http-health-2bf7e8d4389bd201.json";

/// A project folder next to an empty home folder, so no personal git excludes apply.
struct Project {
    base: PathBuf,
    root: PathBuf,
}

impl Project {
    fn new(files: &[(&str, &str)]) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("suzi-setup-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("project");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        let project = Self { base, root };
        for (name, content) in files {
            project.write(name, content);
        }
        project
    }

    fn git(files: &[(&str, &str)]) -> Self {
        let project = Self::new(files);
        fs::create_dir_all(project.root.join(".git/info")).unwrap();
        project
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.root.join(name)).unwrap()
    }

    fn suzi(&self, args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
        let home = self.base.join("home");
        let output = Command::new(env!("CARGO_BIN_EXE_suzi"))
            .current_dir(&self.root)
            .args(args)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env_remove("SUZI_TRUST")
            .envs(envs.iter().copied())
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    fn json(&self, command: &str) -> (i32, Value) {
        let (code, out, err) = self.suzi(&[command, "--json"], &[]);
        let document = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}{err}"));
        (code, document)
    }

    /// Exit code of `doctor` and each finding as `severity code file:line`.
    fn doctor(&self) -> (i32, Vec<String>) {
        let (code, document) = self.json("doctor");
        assert_eq!(document["ok"], json!(code == 0));
        let findings = document["findings"].as_array().unwrap();
        for finding in findings {
            assert!(!finding["message"].as_str().unwrap().is_empty());
            assert!(!finding["fix"].as_str().unwrap().is_empty(), "{finding}");
        }
        let shown = findings
            .iter()
            .map(|finding| {
                let mut shown = format!(
                    "{} {}",
                    finding["severity"].as_str().unwrap(),
                    finding["code"].as_str().unwrap()
                );
                if let Some(file) = finding["file"].as_str() {
                    shown.push_str(&format!(" {file}"));
                }
                if let Some(line) = finding["line"].as_u64() {
                    shown.push_str(&format!(":{line}"));
                }
                shown
            })
            .collect();
        (code, shown)
    }

    /// Every path with its content.
    fn snapshot(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn walk(dir: &Path, found: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    found.insert(path.clone(), None);
                    walk(&path, found);
                } else {
                    found.insert(path.clone(), fs::read(&path).ok());
                }
            }
        }
        let mut found = BTreeMap::new();
        walk(&self.base, &mut found);
        found
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

const OK_REQUEST: &str = "# @name a\n# @assert status == 200\nGET http://127.0.0.1:9/\n";

#[test]
fn two_commands_reach_a_passing_request() {
    let project = Project::git(&[]);
    let (code, report) = project.json("init");
    assert_eq!(code, 0);
    assert_eq!(
        report,
        json!({
            "ok": true,
            "created": ["suzi.toml", "example.http", FIXTURE, ".gitignore"],
            "updated": [],
            "skipped": [],
            "errors": [],
            "next": "suzi run example.http --replay example-fixtures",
        })
    );
    assert_eq!(project.read(".gitignore"), ".suzi/\n");

    // The second command, exactly as printed.
    let next: Vec<&str> = report["next"]
        .as_str()
        .unwrap()
        .split(' ')
        .skip(1)
        .collect();
    let (code, out, err) = project.suzi(&next, &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("PASS"), "{out}");
    assert!(!out.contains("unasserted"), "{out}");

    let (code, out, _) = project.suzi(&["run", "--env", "local", "--dry-run"], &[]);
    assert_eq!(code, 0);
    assert!(out.contains("http://127.0.0.1:4000/health"), "{out}");
    assert_eq!(
        project.doctor(),
        (0, vec!["info skill_not_installed".to_string()])
    );
}

#[test]
fn init_again_changes_nothing() {
    let project = Project::git(&[]);
    let (_, first, _) = project.suzi(&["init"], &[]);
    assert!(first.starts_with("created  suzi.toml\n"), "{first}");
    assert!(
        first.ends_with("next: suzi run example.http --replay example-fixtures\n"),
        "{first}"
    );
    let before = project.snapshot();
    let (code, second, _) = project.suzi(&["init"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        second,
        format!(
            "skipped  suzi.toml (already exists)\n\
             skipped  example.http (already exists)\n\
             skipped  {FIXTURE} (already exists)\n\
             skipped  .gitignore (.suzi/ is already ignored)\n\
             next: suzi run example.http --replay example-fixtures\n"
        )
    );
    assert_eq!(project.snapshot(), before);
}

#[test]
fn init_keeps_existing_files() {
    let project = Project::git(&[
        ("suzi.toml", "[broken"),
        ("example.http", OK_REQUEST),
        (".gitignore", "/target\r\n*.log"),
    ]);
    let (code, report) = project.json("init");
    assert_eq!(code, 0);
    assert_eq!(report["created"], json!([]));
    assert_eq!(report["updated"], json!([".gitignore"]));
    assert_eq!(
        report["skipped"],
        json!([
            {"path": "suzi.toml", "reason": "already exists"},
            {"path": "example.http", "reason": "already exists"},
            {"path": FIXTURE, "reason": "example.http is not the suzi example"},
        ])
    );
    assert_eq!(report["next"], "suzi doctor");
    assert_eq!(project.read("suzi.toml"), "[broken");
    assert_eq!(project.read("example.http"), OK_REQUEST);
    assert_eq!(project.read(".gitignore"), "/target\r\n*.log\r\n.suzi/\r\n");
    assert!(!project.root.join("example-fixtures").exists());
}

#[test]
fn init_adds_the_gitignore_entry_only_when_needed() {
    for (content, expected) in [
        ("", ".suzi/\n"),
        ("a\n", "a\n.suzi/\n"),
        ("# .suzi/\n", "# .suzi/\n.suzi/\n"),
        (".suzi/\n!.suzi/\n", ".suzi/\n!.suzi/\n.suzi/\n"),
        ("/.suzi", "/.suzi"),
        (".*\n", ".*\n"),
    ] {
        let project = Project::git(&[(".gitignore", content)]);
        assert_eq!(project.json("init").0, 0);
        assert_eq!(project.read(".gitignore"), expected, "{content:?}");
    }

    // A parent folder of the same repository already covers it.
    let project = Project::new(&[]);
    fs::create_dir(project.base.join(".git")).unwrap();
    fs::write(project.base.join(".gitignore"), ".suzi/\n").unwrap();
    let (_, report) = project.json("init");
    assert_eq!(report["skipped"][0]["path"], ".gitignore");
    assert!(!project.root.join(".gitignore").exists());
}

#[cfg(unix)]
#[test]
fn init_never_follows_symlinks() {
    use std::os::unix::fs::symlink;
    let project = Project::git(&[]);
    let outside = project.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("ignore"), "keep\n").unwrap();
    // One link to an existing file, two dangling links.
    symlink(outside.join("ignore"), project.root.join(".gitignore")).unwrap();
    symlink(outside.join("new.toml"), project.root.join("suzi.toml")).unwrap();
    symlink(outside.join("new.http"), project.root.join("example.http")).unwrap();
    let before = project.snapshot();
    let (code, report) = project.json("init");
    assert_eq!(code, 0);
    assert_eq!(report["created"], json!([]));
    assert_eq!(report["updated"], json!([]));
    for skipped in [0, 1, 3] {
        assert_eq!(report["skipped"][skipped]["reason"], "is a symlink");
    }
    assert_eq!(project.snapshot(), before);

    // A linked fixture folder.
    let project = Project::git(&[]);
    let outside = project.base.join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, project.root.join("example-fixtures")).unwrap();
    let (code, report) = project.json("init");
    assert_eq!(code, 0);
    assert_eq!(
        report["skipped"],
        json!([{"path": FIXTURE, "reason": "example-fixtures is not a real directory"}])
    );
    assert_eq!(report["next"], "suzi doctor");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn init_reports_write_failures() {
    use std::os::unix::fs::PermissionsExt;
    let project = Project::git(&[]);
    let mode = |mode| fs::set_permissions(&project.root, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    // Root ignores directory permissions.
    if fs::write(project.root.join("probe"), "").is_ok() {
        mode(0o700);
        return;
    }
    let (code, out, err) = project.suzi(&["init", "--json", "--error-json"], &[]);
    mode(0o700);
    assert_eq!(code, 2);
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["errors"][0]["path"], "suzi.toml");
    let envelope: Value = serde_json::from_str(err.lines().next().unwrap()).unwrap();
    assert_eq!(envelope["error"]["code"], "io");
    assert_eq!(
        envelope["error"]["context"],
        json!({"command": "init", "file": "suzi.toml"})
    );
}

#[test]
fn doctor_on_an_empty_project() {
    let project = Project::git(&[]);
    let before = project.snapshot();
    assert_eq!(
        project.doctor(),
        (
            0,
            vec![
                "warning no_requests".to_string(),
                "warning gitignore_entry_missing .gitignore".to_string(),
                "info skill_not_installed".to_string(),
            ]
        )
    );
    assert_eq!(project.snapshot(), before, "doctor must not write");
}

#[test]
fn doctor_outside_git() {
    let project = Project::new(&[
        ("a.http", OK_REQUEST),
        (
            ".suzi/secrets.local.toml",
            "[secrets]\ntoken = \"dummy-stored\"\n",
        ),
    ]);
    // The temporary folder could itself be inside a repository.
    if project
        .base
        .ancestors()
        .any(|dir| dir.join(".git").exists())
    {
        return;
    }
    let before = project.snapshot();
    assert_eq!(
        project.doctor(),
        (
            0,
            vec![
                "info not_a_git_repository".to_string(),
                "info skill_not_installed".to_string(),
            ]
        )
    );
    assert_eq!(project.snapshot(), before);
}

#[test]
fn doctor_lists_every_problem_at_once() {
    let project = Project::git(&[
        (
            "suzi.toml",
            "[defaults]\nenv_file = \".env\"\ncacert = \"ca.pem\"\nclient_key = \"key.pem\"\n\
             [environments.dev]\nbase = \"http://127.0.0.1:9\"\n\
             [environments.prod]\nenv_file = \".env.prod\"\n\
             [environments.test]\nenv_file = \".env.test\"\n",
        ),
        (".env.test", "SUZI_SECRET_FROM_FILE=dummy-from-file\n"),
        (
            "a.http",
            "# @name a\n# @assert status == 200\n# @auth basic user=me password={{secret:absent}}\nGET {{base}}/{{secret:stored}}/{{secret:from_file}}\n\
             ###\n# @timeout soon\nGET {{base}}/{{secret:bad-name}}\n",
        ),
        (
            ".suzi/secrets.local.toml",
            "[secrets]\nstored = \"dummy-stored\"\n",
        ),
        (".suzi/sessions/dev/cookies.json", "[]"),
    ]);
    project.suzi(&["skill"], &[]);
    project.write(".claude/skills/suzi/SKILL.md", "old");
    let before = project.snapshot();
    let (code, findings) = project.doctor();
    assert_eq!(code, 2);
    assert_eq!(
        findings,
        [
            "error parse_error a.http:6",
            "error unreadable_default_env_file .env",
            "error missing_secret a.http:3",
            "error invalid_secret_name a.http:7",
            "error missing_tls_file suzi.toml",
            "error missing_tls_file suzi.toml",
            "error invalid_config suzi.toml",
            "error secret_store_not_ignored .suzi/secrets.local.toml",
            "error secret_store_not_ignored .suzi/sessions",
            "warning unbound_secret a.http:3",
            "warning unbound_secret a.http:4",
            "warning unbound_secret a.http:4",
            "warning unasserted_request a.http:7",
            "warning unbound_secret a.http:7",
            "warning unreadable_env_file .env.prod",
            "warning environment_missing_variable suzi.toml",
            "warning env_file_not_ignored .env.test",
            "warning stale_skill .claude/skills/suzi/SKILL.md",
        ]
    );
    assert_eq!(project.snapshot(), before, "doctor must not write");

    let (_, document) = project.json("doctor");
    assert_eq!(document["environments"], json!(["dev", "prod", "test"]));
    assert_eq!(
        document["findings"][2]["message"],
        "secret `absent` is not set"
    );
    assert_eq!(
        document["findings"][2]["fix"],
        "run `suzi secret set absent`, or set `SUZI_SECRET_ABSENT` in the environment or an env file"
    );

    // `suzi init` and `suzi skill` fix what their findings say they fix.
    project.suzi(&["init"], &[]);
    project.suzi(&["skill"], &[]);
    let (_, findings) = project.doctor();
    for fixed in ["secret_store_not_ignored", "stale_skill"] {
        assert!(!findings.iter().any(|f| f.contains(fixed)), "{findings:?}");
    }
}

#[test]
fn doctor_reports_broken_config() {
    let request = "# @assert status == 200\nGET http://127.0.0.1:9/{{secret:absent}}\n";
    let project = Project::git(&[("a.http", request), (".gitignore", ".suzi/\n")]);
    // Where secrets come from is unknown, so none is called missing.
    let rest = ["info secrets_not_checked", "info skill_not_installed"];
    for (config, errors) in [
        ("[defaults\n", 1),
        ("[nonsense]\n", 1),
        (
            "[defaults]\ntimeout_secs = 0\nbody_limit = -1\nsession = \"a/b\"\n[secrets]\nbackend = \"vault\"\n[environments.dev]\nport = 1\n",
            5,
        ),
    ] {
        project.write("suzi.toml", config);
        let mut expected = vec!["error invalid_config suzi.toml"; errors];
        expected.extend(rest);
        let (code, findings) = project.doctor();
        assert_eq!(code, 2);
        assert_eq!(findings, expected, "{config}");
    }
}

#[test]
fn doctor_reports_broken_user_config() {
    let project = Project::git(&[("a.http", OK_REQUEST), (".gitignore", ".suzi/\n")]);
    fs::create_dir_all(project.base.join("home/suzi")).unwrap();
    fs::write(
        project.base.join("home/suzi/config.toml"),
        "[[redact.allow]]\njsonpath = \"$.x[\"\n",
    )
    .unwrap();
    let (code, document) = project.json("doctor");
    assert_eq!(code, 2);
    assert_eq!(document["ok"], false);
    let findings = document["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|finding| {
            finding["code"] == "invalid_config"
                && finding["message"]
                    .as_str()
                    .unwrap()
                    .contains("invalid JSONPath")
        }),
        "{document}"
    );
}

#[test]
fn doctor_does_not_open_the_keyring() {
    let project = Project::git(&[
        (
            "suzi.toml",
            "[secrets]\nbackend = \"keyring\"\n[secrets.hosts]\nkept = [\"127.0.0.1\"]\ngiven = [\"127.0.0.1\"]\n",
        ),
        (".gitignore", ".suzi/\n"),
        (
            "a.http",
            "# @assert status == 200\nGET http://127.0.0.1:9/{{secret:kept}}/{{secret:given}}\n",
        ),
    ]);
    let (code, out, _) = project.suzi(
        &["doctor", "--json"],
        &[
            ("SUZI_SECRET_GIVEN", "dummy-given"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent"),
        ],
    );
    assert_eq!(code, 0, "{out}");
    let document: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(document["findings"][0]["code"], "secrets_not_checked");
    assert_eq!(
        document["findings"][0]["message"],
        "secrets not checked: `kept` (doctor does not open the OS keyring)"
    );
}

#[test]
fn doctor_understands_gitignore_rules() {
    let store = (".suzi/secrets.local.toml", "[secrets]\na = \"dummy-a\"\n");
    let exposed = |project: &Project| {
        let (code, findings) = project.doctor();
        let found = findings
            .iter()
            .any(|finding| finding.contains("secret_store_not_ignored"));
        assert_eq!(code == 2, found, "{findings:?}");
        found
    };
    for (file, rules, expected) in [
        (".gitignore", ".suzi/\n", false),
        (".gitignore", "secrets.local.toml\n", false),
        (".gitignore", ".suzi/\n!.suzi/secrets.local.toml\n", false),
        (".gitignore", "*.toml\n!secrets.local.toml\n", true),
        (".gitignore", "other\n", true),
        (".suzi/.gitignore", "secrets.local.toml\n", false),
        (".git/info/exclude", ".suzi/\n", false),
    ] {
        let project = Project::git(&[store, ("a.http", OK_REQUEST), (file, rules)]);
        assert_eq!(exposed(&project), expected, "{file}: {rules:?}");
    }
    let project = Project::git(&[store, ("a.http", OK_REQUEST)]);
    assert!(exposed(&project));
    fs::create_dir(project.base.join("home/git")).unwrap();
    fs::write(project.base.join("home/git/ignore"), ".suzi/\n").unwrap();
    assert!(!exposed(&project), "global excludes count");
}

#[test]
fn doctor_checks_the_skill_of_every_harness() {
    let project = Project::git(&[("a.http", OK_REQUEST), (".gitignore", ".suzi/\n")]);
    project.suzi(&["install", "--harness", "codex", "--skill"], &[]);
    assert_eq!(project.doctor(), (0, vec![]));
    fs::remove_file(project.root.join(".agents/skills/suzi/references/run.md")).unwrap();
    let (code, out, _) = project.suzi(&["doctor"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        ".agents/skills/suzi/references/run.md: warning[stale_skill]: the installed suzi skill for codex is incomplete\n  \
         fix: run `suzi install --harness codex --skill`\n\
         checked: 1 files, 1 requests, 0 environments; 0 errors, 1 warnings\n"
    );
}

#[test]
fn doctor_never_prints_secret_values() {
    // Each value also appears where a finding would quote it.
    let project = Project::git(&[
        (
            "suzi.toml",
            "[defaults]\nenv_file = \".env\"\ncacert = \"dummy-stored.pem\"\n\
             [environments.dummy-from-file]\nenv_file = \"dummy-process.env\"\n",
        ),
        (".env", "SUZI_SECRET_B=dummy-from-file\n"),
        (
            ".suzi/secrets.local.toml",
            "[secrets]\na = \"dummy-stored\"\n",
        ),
        (
            "dummy-stored.http",
            "# @name dummy-from-file\n# @bogus dummy-process\nGET http://127.0.0.1:9/{{secret:a}}{{secret:b}}{{secret:c}}\n",
        ),
        (
            "broken.http",
            "# @auth basic me dummy-stored extra\nGET http://127.0.0.1:9/{{secret:absent}}\n",
        ),
    ]);
    for args in [&["doctor"][..], &["doctor", "--json", "--error-json"][..]] {
        let (code, out, err) = project.suzi(args, &[("SUZI_SECRET_C", "dummy-process")]);
        assert_eq!(code, 2);
        for value in ["dummy-stored", "dummy-from-file", "dummy-process"] {
            assert!(!out.contains(value), "{value} in {out}");
            assert!(!err.contains(value), "{value} in {err}");
        }
        assert!(out.contains("***"), "{out}");
        assert!(out.contains("missing_secret"), "{out}");
    }

    // A store that does not parse is reported by place only.
    project.write(
        ".suzi/secrets.local.toml",
        "[secrets]\na = dummy-unquoted\n",
    );
    let (code, out, _) = project.suzi(&["doctor"], &[]);
    assert_eq!(code, 2);
    assert!(out.contains("error[unreadable_secret_store]"), "{out}");
    assert!(!out.contains("dummy-unquoted"), "{out}");
}

#[test]
fn doctor_error_json_writes_one_envelope_per_error() {
    let project = Project::git(&[
        (".gitignore", ".suzi/\n"),
        (
            "a.http",
            "# @assert status == 200\nGET http://127.0.0.1:9/{{secret:absent}}\n",
        ),
    ]);
    let (code, _, err) = project.suzi(&["doctor", "--error-json"], &[]);
    assert_eq!(code, 2);
    let envelope: Value = serde_json::from_str(err.trim()).unwrap();
    assert_eq!(envelope["error"]["code"], "missing_var");
    assert!(
        envelope["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("suzi secret set absent")
    );
    assert_eq!(
        envelope["error"]["context"],
        json!({"command": "doctor", "file": "a.http", "line": 2})
    );
}

#[cfg(unix)]
#[test]
fn doctor_does_not_run_command_secret_programs() {
    use std::os::unix::fs::PermissionsExt;

    let project = Project::new(&[
        (".gitignore", ".suzi/\n"),
        (
            "a.http",
            "# @assert status == 200\nGET http://127.0.0.1:9/{{secret:cmd_secret}}\n",
        ),
    ]);
    let script = project.root.join("fetch.sh");
    let log = project.root.join("calls.log");
    project.write(
        "fetch.sh",
        "#!/bin/sh\nprintf 'x' >> \"$1\"\nprintf 'doctor-command-secret\\n'\n",
    );
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    project.write(
        "suzi.toml",
        &format!(
            "[secrets]\nbackend = \"command\"\n\n[secrets.hosts]\ncmd_secret = [\"127.0.0.1\"]\n\n[secrets.commands]\ncmd_secret = [\"{}\", \"{}\"]\n",
            script.display(),
            log.display()
        ),
    );
    let (code, out, err) = project.suzi(&["trust"], &[]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, findings) = project.doctor();
    assert_eq!(code, 0, "{findings:?}");
    assert!(!log.exists(), "doctor ran a command secret program");
    assert!(
        findings
            .iter()
            .any(|finding| finding == "info secrets_not_checked"),
        "{findings:?}"
    );
    let (_, document) = project.json("doctor");
    assert!(
        document
            .to_string()
            .contains("doctor does not run command secret programs"),
        "{document}"
    );
    assert!(!document.to_string().contains("doctor-command-secret"));
}

#[test]
fn doctor_points_untrusted_config_at_suzi_trust() {
    let project = Project::new(&[
        (".gitignore", ".suzi/\n"),
        (
            "a.http",
            "# @assert status == 200\nGET http://127.0.0.1:9/{{secret:cmd_secret}}\n",
        ),
        (
            "suzi.toml",
            "[secrets]\nbackend = \"command\"\n\n[secrets.hosts]\ncmd_secret = [\"127.0.0.1\"]\n\n[secrets.commands]\ncmd_secret = [\"/bin/true\"]\n",
        ),
    ]);
    let (code, document) = project.json("doctor");
    assert_eq!(code, 2, "{document}");
    let findings = document["findings"].as_array().unwrap();
    let invalid = findings
        .iter()
        .find(|finding| finding["code"] == "invalid_config")
        .unwrap();
    assert!(
        invalid["fix"].as_str().unwrap().contains("suzi trust"),
        "{invalid}"
    );
    let not_checked = findings
        .iter()
        .find(|finding| finding["code"] == "secrets_not_checked")
        .unwrap();
    assert!(
        not_checked["fix"].as_str().unwrap().contains("suzi trust"),
        "{not_checked}"
    );
    assert!(
        not_checked["message"]
            .as_str()
            .unwrap()
            .contains("did not load"),
        "{not_checked}"
    );
}

#[test]
fn doctor_points_malformed_trust_file_at_the_trust_file() {
    let project = Project::new(&[
        (".gitignore", ".suzi/\n"),
        (
            "a.http",
            "# @assert status == 200\nGET http://127.0.0.1:9/{{secret:cmd_secret}}\n",
        ),
        (
            "suzi.toml",
            "[secrets]\nbackend = \"command\"\n\n[secrets.commands]\ncmd_secret = [\"/bin/true\"]\n",
        ),
    ]);
    fs::create_dir_all(project.base.join("home/suzi")).unwrap();
    fs::write(project.base.join("home/suzi/trust.toml"), "broken [").unwrap();
    let (code, document) = project.json("doctor");
    assert_eq!(code, 2, "{document}");
    let findings = document["findings"].as_array().unwrap();
    let invalid = findings
        .iter()
        .find(|finding| finding["code"] == "invalid_config")
        .unwrap();
    assert!(
        invalid["fix"].as_str().unwrap().contains("trust file"),
        "{invalid}"
    );
    assert!(
        invalid["message"]
            .as_str()
            .unwrap()
            .contains("failed to parse trust file"),
        "{invalid}"
    );
    let not_checked = findings
        .iter()
        .find(|finding| finding["code"] == "secrets_not_checked")
        .unwrap();
    assert!(
        not_checked["fix"].as_str().unwrap().contains("trust file"),
        "{not_checked}"
    );
}

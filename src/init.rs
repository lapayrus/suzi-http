//! `suzi init`: a small example that passes offline, added without touching what is already there.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use serde::Serialize;

use crate::config::CONFIG_FILE;
use crate::doctor::{IgnoreRules, git_root, is_git_ignored};
use crate::secrets::{GITIGNORE_FILE, STORE_DIR};

const EXAMPLE_FILE: &str = "example.http";
const FIXTURE_DIR: &str = "example-fixtures";
/// Named the way `--replay` looks up request `health` of `example.http`.
const FIXTURE_FILE: &str = "example-fixtures/example.http-health-2bf7e8d4389bd201.json";
const REPLAY_COMMAND: &str = "suzi run example.http --replay example-fixtures";

const CONFIG: &str = r#"# Project settings. `suzi schema` lists every option.
# Never put secret values here: use `suzi secret set NAME` and {{secret:NAME}}.

[defaults]
timeout_secs = 30

# Selected with `--env local`. Other keys here become {{variables}}.
[environments.local]
base_url = "http://127.0.0.1:4000"
"#;

const EXAMPLE: &str = r#"# Offline, from the saved response:
#   suzi run example.http --replay example-fixtures
# Against a local mock server, in two terminals:
#   suzi mock example-fixtures --port 4000
#   suzi run example.http --env local

# @name health
# @assert status == 200
# @assert jsonpath $.status == "ok"
GET {{base_url ?? http://127.0.0.1:4000}}/health
"#;

const FIXTURE: &str = r#"{
  "file": "example.http",
  "name": "health",
  "method": "GET",
  "url": "http://127.0.0.1:4000/health",
  "status": 200,
  "headers": {
    "content-type": "application/json"
  },
  "body": "{\"status\":\"ok\"}"
}
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub path: &'static str,
    pub reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InitError {
    pub path: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InitReport {
    /// Nothing failed; skipped files do not count.
    pub ok: bool,
    pub created: Vec<&'static str>,
    /// Existing files that got lines appended.
    pub updated: Vec<&'static str>,
    pub skipped: Vec<Skipped>,
    pub errors: Vec<InitError>,
    /// Command to run next.
    pub next: &'static str,
}

enum Outcome {
    Created,
    Updated,
    Skipped(&'static str),
}

pub fn init(root: &Path) -> InitReport {
    let mut report = InitReport {
        ok: true,
        created: Vec::new(),
        updated: Vec::new(),
        skipped: Vec::new(),
        errors: Vec::new(),
        next: "suzi doctor",
    };
    report.add(CONFIG_FILE, create(root, CONFIG_FILE, CONFIG));
    report.add(EXAMPLE_FILE, create(root, EXAMPLE_FILE, EXAMPLE));
    let example_ready = has_content(root, EXAMPLE_FILE, EXAMPLE);
    let fixture = if example_ready {
        create_fixture(root)
    } else {
        Ok(Outcome::Skipped("example.http is not the suzi example"))
    };
    report.add(FIXTURE_FILE, fixture);
    report.add(GITIGNORE_FILE, ignore_store(root));
    report.ok = report.errors.is_empty();
    if example_ready
        && is_real_dir(&root.join(FIXTURE_DIR))
        && has_content(root, FIXTURE_FILE, FIXTURE)
        && crate::config::load(None, root, None).is_ok()
    {
        report.next = REPLAY_COMMAND;
    }
    report
}

impl InitReport {
    fn add(&mut self, path: &'static str, outcome: io::Result<Outcome>) {
        match outcome {
            Ok(Outcome::Created) => self.created.push(path),
            Ok(Outcome::Updated) => self.updated.push(path),
            Ok(Outcome::Skipped(reason)) => self.skipped.push(Skipped { path, reason }),
            Err(err) => self.errors.push(InitError {
                path,
                message: format!("failed to write `{path}`: {err}"),
            }),
        }
    }
}

/// Create a file that does not exist yet. `create_new` neither overwrites nor follows a symlink,
/// even a dangling one.
fn create(root: &Path, relative: &str, content: &str) -> io::Result<Outcome> {
    let path = root.join(relative);
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            file.write_all(content.as_bytes())?;
            Ok(Outcome::Created)
        }
        Err(err) => match fs::symlink_metadata(&path) {
            Ok(meta) => Ok(Outcome::Skipped(existing_reason(&meta))),
            Err(_) => Err(err),
        },
    }
}

fn existing_reason(meta: &fs::Metadata) -> &'static str {
    if meta.file_type().is_symlink() {
        "is a symlink"
    } else if meta.is_file() {
        "already exists"
    } else {
        "is not a regular file"
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn has_content(root: &Path, relative: &str, expected: &str) -> bool {
    let path = root.join(relative);
    fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file())
        && fs::read(&path).is_ok_and(|content| content == expected.as_bytes())
}

fn create_fixture(root: &Path) -> io::Result<Outcome> {
    let dir = root.join(FIXTURE_DIR);
    match fs::create_dir(&dir) {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => return Err(err),
        _ => {}
    }
    if !is_real_dir(&dir) {
        return Ok(Outcome::Skipped("example-fixtures is not a real directory"));
    }
    create(root, FIXTURE_FILE, FIXTURE)
}

/// Make the project's own `.gitignore` files cover `.suzi/`, appending at most one line.
fn ignore_store(root: &Path) -> io::Result<Outcome> {
    let root = fs::canonicalize(root)?;
    let base = git_root(&root).unwrap_or(&root);
    if is_git_ignored(base, &root.join(STORE_DIR), true, IgnoreRules::Shared) {
        return Ok(Outcome::Skipped(".suzi/ is already ignored"));
    }
    let entry = format!("{STORE_DIR}/\n");
    match create(&root, GITIGNORE_FILE, &entry)? {
        Outcome::Skipped("already exists") => {}
        outcome => return Ok(outcome),
    }
    let path = root.join(GITIGNORE_FILE);
    let content = fs::read(&path)?;
    let newline = if content.windows(2).any(|pair| pair == b"\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut added = String::new();
    if !content.is_empty() && !content.ends_with(b"\n") {
        added.push_str(newline);
    }
    added.push_str(STORE_DIR);
    added.push('/');
    added.push_str(newline);
    let mut options = OpenOptions::new();
    options.append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
    options.open(&path)?.write_all(added.as_bytes())?;
    Ok(Outcome::Updated)
}

pub fn render_human(report: &InitReport) -> String {
    let mut out = String::new();
    for path in &report.created {
        out.push_str(&format!("created  {path}\n"));
    }
    for path in &report.updated {
        out.push_str(&format!("updated  {path}\n"));
    }
    for skipped in &report.skipped {
        out.push_str(&format!("skipped  {} ({})\n", skipped.path, skipped.reason));
    }
    out.push_str(&format!("next: {}\n", report.next));
    out
}

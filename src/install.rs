#[cfg(unix)]
use std::ffi::OsString;
use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::io::{self, IsTerminal, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::errors::SuziError;
use crate::skill;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Project,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    OpenCode,
    CodexToml,
    Cline,
}

#[derive(Debug, Clone, Copy)]
struct Harness {
    id: &'static str,
    name: &'static str,
    skill_project: &'static str,
    skill_global: &'static str,
    mcp_project: Option<&'static str>,
    mcp_global: &'static str,
    mcp_format: Format,
}

const HARNESSES: &[Harness] = &[
    Harness {
        id: "claude",
        name: "Claude Code",
        skill_project: ".claude/skills/suzi/SKILL.md",
        skill_global: ".claude/skills/suzi/SKILL.md",
        mcp_project: Some(".mcp.json"),
        mcp_global: ".claude.json",
        mcp_format: Format::Json,
    },
    Harness {
        id: "codex",
        name: "Codex",
        skill_project: ".agents/skills/suzi/SKILL.md",
        skill_global: ".agents/skills/suzi/SKILL.md",
        mcp_project: Some(".codex/config.toml"),
        mcp_global: ".codex/config.toml",
        mcp_format: Format::CodexToml,
    },
    Harness {
        id: "opencode",
        name: "OpenCode",
        skill_project: ".opencode/skills/suzi/SKILL.md",
        skill_global: ".config/opencode/skills/suzi/SKILL.md",
        mcp_project: Some("opencode.json"),
        mcp_global: ".config/opencode/opencode.json",
        mcp_format: Format::OpenCode,
    },
    Harness {
        id: "omp",
        name: "omp",
        skill_project: ".omp/skills/suzi/SKILL.md",
        skill_global: ".omp/agent/skills/suzi/SKILL.md",
        mcp_project: Some(".omp/mcp.json"),
        mcp_global: ".omp/agent/mcp.json",
        mcp_format: Format::Json,
    },
    Harness {
        id: "pi",
        name: "Pi",
        skill_project: ".pi/skills/suzi/SKILL.md",
        skill_global: ".pi/agent/skills/suzi/SKILL.md",
        mcp_project: Some(".pi/mcp.json"),
        mcp_global: ".pi/agent/mcp.json",
        mcp_format: Format::Json,
    },
    Harness {
        id: "cursor",
        name: "Cursor",
        skill_project: ".cursor/skills/suzi/SKILL.md",
        skill_global: ".cursor/skills/suzi/SKILL.md",
        mcp_project: Some(".cursor/mcp.json"),
        mcp_global: ".cursor/mcp.json",
        mcp_format: Format::Json,
    },
    Harness {
        id: "gemini",
        name: "Gemini CLI",
        skill_project: ".gemini/skills/suzi/SKILL.md",
        skill_global: ".gemini/skills/suzi/SKILL.md",
        mcp_project: Some(".gemini/settings.json"),
        mcp_global: ".gemini/settings.json",
        mcp_format: Format::Json,
    },
    Harness {
        id: "copilot",
        name: "GitHub Copilot CLI",
        skill_project: ".github/skills/suzi/SKILL.md",
        skill_global: ".copilot/skills/suzi/SKILL.md",
        mcp_project: Some(".github/mcp.json"),
        mcp_global: ".copilot/mcp-config.json",
        mcp_format: Format::Json,
    },
    Harness {
        id: "cline",
        name: "Cline",
        skill_project: ".cline/skills/suzi/SKILL.md",
        skill_global: ".cline/skills/suzi/SKILL.md",
        mcp_project: None,
        mcp_global: ".cline/data/settings/cline_mcp_settings.json",
        mcp_format: Format::Cline,
    },
    Harness {
        id: "devin",
        name: "Devin",
        skill_project: ".devin/skills/suzi/SKILL.md",
        skill_global: ".config/devin/skills/suzi/SKILL.md",
        mcp_project: Some(".devin/mcp_config.json"),
        mcp_global: ".config/devin/mcp_config.json",
        mcp_format: Format::Json,
    },
];

#[derive(Debug, PartialEq, Eq)]
pub struct Installed {
    pub harness: &'static str,
    pub component: &'static str,
    pub path: PathBuf,
}

const SKILL_WHAT: &str = "skill install";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub installed: Vec<Installed>,
    pub errors: Vec<String>,
}

struct Selection {
    scope: Scope,
    harnesses: Vec<&'static Harness>,
    skill: bool,
    mcp: bool,
}

pub fn run(
    harness_args: &[String],
    scope_flag: Option<Scope>,
    skill_flag: bool,
    mcp_flag: bool,
    root: &Path,
) -> i32 {
    run_with_error_json(harness_args, scope_flag, skill_flag, mcp_flag, root, false)
}

pub fn run_with_error_json(
    harness_args: &[String],
    scope_flag: Option<Scope>,
    skill_flag: bool,
    mcp_flag: bool,
    root: &Path,
    error_json: bool,
) -> i32 {
    match select_and_install(harness_args, scope_flag, skill_flag, mcp_flag, root) {
        Ok(report) => {
            for item in &report.installed {
                let line = format!(
                    "installed {} for {}: {}\n",
                    item.component,
                    item.harness,
                    item.path.display()
                );
                match crate::output::write_stdout(&line) {
                    Ok(()) => {}
                    Err(crate::output::StdoutWriteError::BrokenPipe) => break,
                    Err(err) => {
                        emit_install_error(error_json, &format!("failed to write stdout: {err}"));
                        return 2;
                    }
                }
            }
            for err in &report.errors {
                emit_install_error(error_json, err);
            }
            if report.errors.is_empty() { 0 } else { 2 }
        }
        Err(err) => {
            emit_install_error(error_json, &err);
            2
        }
    }
}

fn emit_install_error(error_json: bool, message: &str) {
    if error_json {
        let error = SuziError::classify(message).with_command("install");
        eprintln!("{}", error.envelope_string());
    } else {
        eprintln!("error: {message}");
    }
}

fn select_and_install(
    harness_args: &[String],
    scope_flag: Option<Scope>,
    skill_flag: bool,
    mcp_flag: bool,
    root: &Path,
) -> Result<Report, String> {
    let interactive = harness_args.is_empty();
    if interactive && !io::stdin().is_terminal() {
        return Err(format!(
            "no harnesses selected; pass --harness <NAME> (one of: {}) or run in a terminal for interactive setup",
            harness_ids()
        ));
    }

    let scope = match scope_flag {
        Some(scope) => scope,
        None if interactive => prompt_scope()?,
        None => Scope::Project,
    };
    let harnesses = if interactive {
        prompt_harnesses()?
    } else {
        parse_harness_args(harness_args)?
    };
    let (want_skill, want_mcp) = if skill_flag || mcp_flag {
        (skill_flag, mcp_flag)
    } else if interactive {
        prompt_components()?
    } else {
        (true, true)
    };
    let home = match scope {
        Scope::Global => Some(home_dir()?),
        Scope::Project => None,
    };
    install_selected(
        &Selection {
            scope,
            harnesses,
            skill: want_skill,
            mcp: want_mcp,
        },
        root,
        home.as_deref(),
    )
}

fn harness_ids() -> String {
    HARNESSES
        .iter()
        .map(|h| h.id)
        .collect::<Vec<_>>()
        .join(", ")
}

fn alias(input: &str) -> &str {
    match input {
        "claude-code" => "claude",
        "codex-cli" => "codex",
        "open-code" => "opencode",
        "gemini-cli" => "gemini",
        "github-copilot" | "copilot-cli" => "copilot",
        "windsurf" => "devin",
        other => other,
    }
}

pub(crate) fn skill_check_paths(
    harness_args: &[String],
) -> Result<Vec<(&'static str, &'static str)>, String> {
    if harness_args.is_empty() {
        return Ok(vec![("claude", skill::SKILL_REL_PATH)]);
    }
    Ok(parse_harness_args(harness_args)?
        .into_iter()
        .map(|harness| (harness.id, harness.skill_project))
        .collect())
}

/// State of one installed skill, for `suzi doctor`.
pub(crate) struct InstalledSkill {
    pub(crate) harness: &'static str,
    /// Relative to the project, or absolute for a global skill.
    pub(crate) path: String,
    pub(crate) command: String,
    pub(crate) status: Result<skill::SkillStatus, String>,
}

/// Every skill installed in `root` or, for all projects, in the home directory.
pub(crate) fn installed_skills(root: &Path) -> Vec<InstalledSkill> {
    let mut found = Vec::new();
    let mut add = |harness: &Harness, base: &Path, path: String, command: String| {
        let status = skill::check_skill_at(base, &path);
        // No SKILL.md: not installed for this harness.
        if !matches!(&status, Ok(skill::SkillStatus::Missing(missing)) if *missing == path) {
            found.push(InstalledSkill {
                harness: harness.id,
                path,
                command,
                status,
            });
        }
    };
    for harness in HARNESSES {
        let path = harness.skill_project.to_string();
        add(harness, root, path, skill_command(harness.id));
    }
    if let Ok(home) = home_dir().and_then(|home| {
        // The project can be the home directory.
        if home == root {
            Err(String::new())
        } else {
            Ok(home)
        }
    }) {
        for harness in HARNESSES {
            let path = global_harness_path(harness, &home, harness.skill_global);
            let path = path.to_string_lossy().into_owned();
            add(harness, &home, path, global_skill_command(harness.id));
        }
    }
    found
}

/// Command that installs or updates the project skill of `harness`.
pub(crate) fn skill_command(harness: &str) -> String {
    if harness == "claude" {
        "suzi skill".to_string()
    } else {
        format!("suzi install --harness {harness} --skill")
    }
}

/// Command that installs or updates the global skill of `harness`.
pub(crate) fn global_skill_command(harness: &str) -> String {
    format!("suzi install --harness {harness} --global --skill")
}

fn parse_harness_args(args: &[String]) -> Result<Vec<&'static Harness>, String> {
    let mut selected: Vec<&'static Harness> = Vec::new();
    for raw in args {
        for part in raw.split(',') {
            let part = part.trim().to_ascii_lowercase();
            if part.is_empty() {
                continue;
            }
            let id = alias(&part);
            let Some(harness) = HARNESSES.iter().find(|h| h.id == id) else {
                return Err(format!(
                    "unknown harness `{}`; valid harnesses: {}",
                    part,
                    harness_ids()
                ));
            };
            if !selected.iter().any(|h| h.id == harness.id) {
                selected.push(harness);
            }
        }
    }
    if selected.is_empty() {
        return Err(format!(
            "no harnesses selected; valid harnesses: {}",
            harness_ids()
        ));
    }
    Ok(selected)
}

fn parse_selection_numbers(input: &str, total: usize) -> Result<Vec<usize>, String> {
    let input = input.trim().to_ascii_lowercase();
    if input == "all" {
        return Ok((0..total).collect());
    }
    let mut picked = Vec::new();
    for part in input.split(|c: char| c == ',' || c.is_whitespace()) {
        if part.is_empty() {
            continue;
        }
        let n: usize = part.parse().map_err(|_| {
            format!("invalid selection `{part}`; enter numbers 1..={total} or 'all'")
        })?;
        if n == 0 || n > total {
            return Err(format!(
                "selection {n} is out of range; enter numbers 1..={total}"
            ));
        }
        if !picked.contains(&(n - 1)) {
            picked.push(n - 1);
        }
    }
    if picked.is_empty() {
        return Err("no harnesses selected; enter numbers or 'all'".to_string());
    }
    Ok(picked)
}

fn prompt_line(prompt: &str) -> Result<String, String> {
    crate::output::write_stdout(prompt).map_err(|e| format!("failed to write prompt: {e}"))?;
    let mut line = String::new();
    let read = io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read input: {e}"))?;
    if read == 0 {
        return Err("input closed; nothing installed".to_string());
    }
    Ok(line.trim().to_string())
}

fn prompt_scope() -> Result<Scope, String> {
    loop {
        let input = prompt_line(
            "Install scope [1] project (current directory) [2] global (home directory) [1]: ",
        )?;
        match input.as_str() {
            "" | "1" => return Ok(Scope::Project),
            "2" => return Ok(Scope::Global),
            _ => eprintln!("Enter 1 or 2."),
        }
    }
}

fn prompt_harnesses() -> Result<Vec<&'static Harness>, String> {
    let mut text = String::from("\nAgent harnesses:\n");
    for (i, harness) in HARNESSES.iter().enumerate() {
        text.push_str(&format!(
            "  {:>2}. {} ({})\n",
            i + 1,
            harness.name,
            harness.id
        ));
    }
    crate::output::write_stdout(&text).map_err(|e| format!("failed to write prompt: {e}"))?;
    loop {
        let input = prompt_line("Select harnesses (comma-separated numbers, or 'all'): ")?;
        match parse_selection_numbers(&input, HARNESSES.len()) {
            Ok(indices) => return Ok(indices.into_iter().map(|i| &HARNESSES[i]).collect()),
            Err(err) => eprintln!("{err}; try again"),
        }
    }
}

fn prompt_components() -> Result<(bool, bool), String> {
    loop {
        let input = prompt_line("Install [1] skill only [2] MCP only [3] both [3]: ")?;
        match input.as_str() {
            "" | "3" => return Ok((true, true)),
            "1" => return Ok((true, false)),
            "2" => return Ok((false, true)),
            _ => eprintln!("Enter 1, 2, or 3."),
        }
    }
}

fn home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| "cannot determine home directory; set HOME".to_string())
}

fn install_selected(
    selection: &Selection,
    root: &Path,
    home: Option<&Path>,
) -> Result<Report, String> {
    if selection.scope == Scope::Global && home.is_none() {
        return Err("home directory is required for global install".to_string());
    }
    let base = match selection.scope {
        Scope::Project => root,
        Scope::Global => home.expect("checked"),
    };
    let mut report = Report::default();
    for harness in &selection.harnesses {
        if selection.skill {
            let path = match selection.scope {
                Scope::Project => root.join(harness.skill_project),
                Scope::Global => {
                    global_harness_path(harness, home.expect("checked"), harness.skill_global)
                }
            };
            match write_skill_files(base, &path) {
                Ok(()) => report.installed.push(Installed {
                    harness: harness.id,
                    component: "skill",
                    path,
                }),
                Err(err) => report.errors.push(format!("{} skill: {err}", harness.id)),
            }
        }
        if selection.mcp {
            match resolve_mcp_path(harness, selection.scope, root, home) {
                None => report.errors.push(format!(
                    "{} MCP: global-only configuration; rerun with --global or select only the skill",
                    harness.id
                )),
                Some(path) => match AtomicTarget::open(base, &path, "MCP config")
                    .and_then(|target| write_mcp(harness, &target))
                {
                    Ok(()) => report.installed.push(Installed {
                        harness: harness.id,
                        component: "mcp",
                        path,
                    }),
                    Err(err) => report
                        .errors
                        .push(format!("{} MCP: {err}", harness.id)),
                },
            }
        }
    }
    Ok(report)
}

/// Install the core skill at `skill_path` and its references next to it.
///
/// Every target is checked before anything is written, and the core goes last:
/// an interrupted upgrade leaves the previous core in place, and a new core
/// never points at references that are not there yet.
pub(crate) fn write_skill_files(base: &Path, skill_path: &Path) -> Result<(), String> {
    let mut targets = Vec::new();
    for (relative, content) in skill::files().rev() {
        let target = AtomicTarget::open(base, &skill_path.with_file_name(relative), SKILL_WHAT)?;
        target.existing_permissions()?;
        targets.push((target, content));
    }
    let record = AtomicTarget::open(base, &skill_path.with_file_name(skill::RECORD), SKILL_WHAT)?;
    record.existing_permissions()?;
    for (target, content) in targets {
        target.write_atomic(content.as_bytes())?;
    }
    record.write_atomic(skill::Record::current().render().as_bytes())
}

/// What `suzi update` did with one installed skill.
#[derive(Debug, PartialEq, Eq)]
pub enum Refresh {
    UpToDate,
    Updated,
    /// This file differs from what suzi installed, so nothing was written.
    Edited(String),
    /// A later suzi, with this version, installed it.
    Newer(String),
    Failed(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Refreshed {
    pub harness: &'static str,
    pub scope: &'static str,
    pub path: String,
    /// Command that replaces the skill whatever its state.
    pub command: String,
    pub outcome: Refresh,
}

/// Bring every skill already installed in `root` or the home directory up to this version.
pub fn refresh_skills(root: &Path) -> Vec<Refreshed> {
    let home = home_dir().ok();
    let mut seen = Vec::new();
    let mut refreshed = Vec::new();
    let project = HARNESSES
        .iter()
        .map(|harness| (harness, "project", root, root.join(harness.skill_project)));
    let global = home.iter().flat_map(|home| {
        HARNESSES.iter().map(move |harness| {
            let path = global_harness_path(harness, home, harness.skill_global);
            (harness, "global", home.as_path(), path)
        })
    });
    for (harness, scope, base, path) in project.chain(global) {
        // The project can be the home directory.
        if seen.contains(&path) {
            continue;
        }
        if let Some(outcome) = refresh_skill(base, &path).transpose() {
            refreshed.push(Refreshed {
                harness: harness.id,
                scope,
                path: crate::run::normalize_display_path(&path),
                command: if scope == "global" {
                    global_skill_command(harness.id)
                } else {
                    skill_command(harness.id)
                },
                outcome: outcome.unwrap_or_else(Refresh::Failed),
            });
        }
        seen.push(path);
    }
    refreshed
}

/// `None` when no skill is installed at `skill_path`.
fn refresh_skill(base: &Path, skill_path: &Path) -> Result<Option<Refresh>, String> {
    let read = |file: &str| read_skill_file(base, &skill_path.with_file_name(file));
    let Some(core) = read("SKILL.md")? else {
        return Ok(None);
    };
    let recorded =
        read(skill::RECORD)?.and_then(|text| serde_json::from_str::<skill::Record>(&text).ok());
    let installed_by = recorded
        .as_ref()
        .and_then(|record| semver::Version::parse(&record.version).ok());
    if let Some(version) = installed_by.filter(|v| *v > crate::update::current_version()) {
        return Ok(Some(Refresh::Newer(version.to_string())));
    }
    let has_record = recorded.is_some();
    let original = recorded.or_else(|| skill::Record::of_old_release(&core));
    let mut current = true;
    let mut edited = None;
    for (file, content) in skill::files() {
        match read(file)? {
            Some(installed) if installed == content => {}
            Some(installed) => {
                current = false;
                let expected = original.as_ref().and_then(|record| record.files.get(file));
                if expected != Some(&skill::hash(&installed)) {
                    edited.get_or_insert(file);
                }
            }
            None => current = false,
        }
    }
    if let Some(file) = edited {
        return Ok(Some(Refresh::Edited(file.to_string())));
    }
    if !current || !has_record {
        write_skill_files(base, skill_path)?;
    }
    Ok(Some(if current {
        Refresh::UpToDate
    } else {
        Refresh::Updated
    }))
}

/// Read an installed skill file without following symlinks or creating directories.
pub(crate) fn read_skill_file(base: &Path, path: &Path) -> Result<Option<String>, String> {
    match AtomicTarget::open_existing(base, path, SKILL_WHAT)? {
        Some(target) => target.read_to_string(),
        None => Ok(None),
    }
}

fn resolve_mcp_path(
    harness: &Harness,
    scope: Scope,
    root: &Path,
    home: Option<&Path>,
) -> Option<PathBuf> {
    match scope {
        Scope::Project => harness.mcp_project.map(|rel| {
            if harness.mcp_format == Format::OpenCode {
                opencode_project_path(root)
            } else {
                root.join(rel)
            }
        }),
        Scope::Global => {
            let home = home.expect("checked");
            if harness.id == "cline"
                && let Some(path) =
                    std::env::var_os("CLINE_MCP_SETTINGS_PATH").filter(|value| !value.is_empty())
            {
                return Some(PathBuf::from(path));
            }
            if harness.id == "copilot" {
                return Some(global_harness_path(harness, home, harness.mcp_global));
            }
            if harness.mcp_format == Format::OpenCode {
                Some(opencode_global_path(home))
            } else {
                Some(home.join(harness.mcp_global))
            }
        }
    }
}

fn global_harness_path(harness: &Harness, home: &Path, relative: &str) -> PathBuf {
    if harness.id == "copilot" {
        let base = std::env::var_os("COPILOT_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".copilot"));
        let relative = relative.strip_prefix(".copilot/").unwrap_or(relative);
        return base.join(relative);
    }
    home.join(relative)
}

fn first_existing(paths: &[PathBuf], fallback: PathBuf) -> PathBuf {
    paths
        .iter()
        .find(|path| path.exists())
        .cloned()
        .unwrap_or(fallback)
}

fn opencode_project_path(root: &Path) -> PathBuf {
    let candidates = [
        root.join("opencode.json"),
        root.join("opencode.jsonc"),
        root.join(".opencode/opencode.json"),
        root.join(".opencode/opencode.jsonc"),
    ];
    first_existing(&candidates, root.join("opencode.json"))
}

fn opencode_global_path(home: &Path) -> PathBuf {
    let base = home.join(".config/opencode");
    let candidates = [base.join("opencode.json"), base.join("opencode.jsonc")];
    first_existing(&candidates, base.join("opencode.json"))
}

#[cfg(unix)]
struct AtomicTarget {
    path: PathBuf,
    what: String,
    parent: crate::fs_secure::Dir,
    name: OsString,
}

#[cfg(not(unix))]
struct AtomicTarget {
    path: PathBuf,
}

impl AtomicTarget {
    /// Open the target for writing, creating missing parent directories.
    fn open(base: &Path, path: &Path, what: &str) -> Result<Self, String> {
        #[cfg(unix)]
        {
            Self::open_unix(base, path, what, true)?.ok_or_else(|| {
                format!(
                    "failed to create {what} `{}`",
                    crate::run::normalize_display_path(path)
                )
            })
        }
        #[cfg(not(unix))]
        {
            check_install_path(base, path, what)?;
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    /// Open the target for reading. `None` means a parent directory is missing.
    fn open_existing(base: &Path, path: &Path, what: &str) -> Result<Option<Self>, String> {
        #[cfg(unix)]
        {
            Self::open_unix(base, path, what, false)
        }
        #[cfg(not(unix))]
        {
            Self::open(base, path, what).map(Some)
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    fn open_unix(
        base: &Path,
        path: &Path,
        what: &str,
        create: bool,
    ) -> Result<Option<Self>, String> {
        let relative = path.strip_prefix(base).ok().and_then(|rel| {
            let mut values = Vec::new();
            for component in rel.components() {
                match component {
                    std::path::Component::Normal(name) => values.push(name.to_os_string()),
                    std::path::Component::CurDir => {}
                    _ => return None,
                }
            }
            (!values.is_empty()).then_some(values)
        });
        let (anchor_path, mut components) = match relative {
            Some(values) => (base.to_path_buf(), values),
            None => {
                let absolute = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    std::env::current_dir()
                        .map_err(|err| {
                            format!(
                                "failed to resolve {what} `{}`: {err}",
                                crate::run::normalize_display_path(path)
                            )
                        })?
                        .join(path)
                };
                let mut normalized = Vec::new();
                for component in absolute.components() {
                    match component {
                        std::path::Component::RootDir => normalized.clear(),
                        std::path::Component::CurDir => {}
                        std::path::Component::ParentDir => {
                            normalized.pop();
                        }
                        std::path::Component::Normal(name) => {
                            normalized.push(name.to_os_string());
                        }
                        std::path::Component::Prefix(_) => {}
                    }
                }
                (PathBuf::from("/"), normalized)
            }
        };
        let Some(name) = components.pop() else {
            return Err(format!(
                "{what} target `{}` is not a file",
                crate::run::normalize_display_path(path)
            ));
        };
        let mut parent = crate::fs_secure::Dir::open(&anchor_path).map_err(|err| {
            format!(
                "failed to inspect {what} `{}`: {err}",
                crate::run::normalize_display_path(&anchor_path)
            )
        })?;
        let mut display = anchor_path;
        for component in components {
            display.push(&component);
            parent = match parent.open_child(&component) {
                Ok(child) => child,
                Err(err) if err.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    parent.create_child(&component, 0o755).map_err(|err| {
                        if crate::fs_secure::is_symlink_error(&err) {
                            symlink_error(&display, what)
                        } else if err.raw_os_error() == Some(libc::ENOTDIR) {
                            format!(
                                "{what} path component `{}` is not a directory",
                                crate::run::normalize_display_path(&display)
                            )
                        } else {
                            format!(
                                "failed to create {what} `{}`: {err}",
                                crate::run::normalize_display_path(&display)
                            )
                        }
                    })?
                }
                Err(err) => {
                    if crate::fs_secure::is_symlink_error(&err) {
                        return Err(symlink_error(&display, what));
                    }
                    if err.raw_os_error() == Some(libc::ENOTDIR) {
                        return Err(format!(
                            "{what} path component `{}` is not a directory",
                            crate::run::normalize_display_path(&display)
                        ));
                    }
                    return Err(format!(
                        "failed to inspect {what} `{}`: {err}",
                        crate::run::normalize_display_path(&display)
                    ));
                }
            };
        }
        Ok(Some(Self {
            path: path.to_path_buf(),
            what: what.to_string(),
            parent,
            name,
        }))
    }

    #[cfg(unix)]
    fn map_io(&self, err: io::Error) -> String {
        if crate::fs_secure::is_symlink_error(&err) {
            symlink_error(&self.path, &self.what)
        } else {
            err.to_string()
        }
    }

    #[cfg(unix)]
    fn read_to_string(&self) -> Result<Option<String>, String> {
        let mut file = match self.parent.open_file(&self.name, libc::O_RDONLY, 0) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(self.map_io(err)),
        };
        let meta = file.metadata().map_err(|err| self.map_io(err))?;
        if !meta.is_file() {
            return Err(format!(
                "{} target `{}` is not a file",
                self.what,
                crate::run::normalize_display_path(&self.path)
            ));
        }
        let mut content = String::new();
        file.read_to_string(&mut content)
            .map_err(|err| self.map_io(err))?;
        Ok(Some(content))
    }

    #[cfg(not(unix))]
    fn read_to_string(&self) -> Result<Option<String>, String> {
        match fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(text)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.to_string()),
        }
    }

    /// Permissions of the existing file; an error if it is a symlink or not a file.
    #[cfg(unix)]
    fn existing_permissions(&self) -> Result<Option<fs::Permissions>, String> {
        match self.parent.open_file(&self.name, libc::O_RDONLY, 0) {
            Ok(file) => {
                let meta = file.metadata().map_err(|err| self.map_io(err))?;
                if !meta.is_file() {
                    return Err(format!(
                        "{} target `{}` is not a file",
                        self.what,
                        crate::run::normalize_display_path(&self.path)
                    ));
                }
                Ok(Some(meta.permissions()))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(self.map_io(err)),
        }
    }

    /// `open` already rejected symlinks and non-files here.
    #[cfg(not(unix))]
    fn existing_permissions(&self) -> Result<(), String> {
        Ok(())
    }

    #[cfg(unix)]
    fn write_atomic(&self, content: &[u8]) -> Result<(), String> {
        let existing_permissions = self.existing_permissions()?;
        let mut random = [0u8; 8];
        getrandom::fill(&mut random)
            .map_err(|err| format!("failed to generate install temp name: {err}"))?;
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let tmp_name = OsString::from(format!(
            ".{}.suzi-tmp-{}-{suffix}",
            self.name.to_string_lossy(),
            std::process::id()
        ));
        let tmp_display = self.path.with_file_name(&tmp_name);
        let write_result = (|| -> Result<(), String> {
            let mut file = self
                .parent
                .open_file(
                    &tmp_name,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    0o600,
                )
                .map_err(|err| {
                    format!(
                        "failed to create {}: {err}",
                        crate::run::normalize_display_path(&tmp_display)
                    )
                })?;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| {
                    format!(
                        "failed to set permissions on {}: {err}",
                        crate::run::normalize_display_path(&tmp_display)
                    )
                })?;
            file.write_all(content).map_err(|err| {
                format!(
                    "failed to write {}: {err}",
                    crate::run::normalize_display_path(&tmp_display)
                )
            })?;
            file.sync_all().map_err(|err| {
                format!(
                    "failed to sync {}: {err}",
                    crate::run::normalize_display_path(&tmp_display)
                )
            })?;
            if let Some(permissions) = existing_permissions {
                file.set_permissions(permissions).map_err(|err| {
                    format!(
                        "failed to preserve permissions for {}: {err}",
                        crate::run::normalize_display_path(&self.path)
                    )
                })?;
            }
            drop(file);
            self.parent
                .rename_child(&tmp_name, &self.name)
                .map_err(|err| {
                    format!(
                        "failed to replace {}: {err}",
                        crate::run::normalize_display_path(&self.path)
                    )
                })
        })();
        if write_result.is_err() {
            let _ = self.parent.unlink_file(&tmp_name);
        }
        write_result
    }

    #[cfg(not(unix))]
    fn write_atomic(&self, content: &[u8]) -> Result<(), String> {
        write_atomic(&self.path, content)
    }
}

fn write_mcp(harness: &Harness, target: &AtomicTarget) -> Result<(), String> {
    let path = target.path();
    match harness.mcp_format {
        Format::Json | Format::Cline => {
            let entry = mcp_entry(harness);
            let mut root = read_json_object(target)?;
            let servers_value = root
                .entry("mcpServers".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(servers) = servers_value.as_object_mut() else {
                return Err(format!(
                    "{}: `mcpServers` must be a JSON object",
                    path.display()
                ));
            };
            servers.insert("suzi".to_string(), entry);
            write_json(target, &Value::Object(root))
        }
        Format::OpenCode => {
            let mut root = read_json_object(target)?;
            let mcp_value = root
                .entry("mcp".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(mcp) = mcp_value.as_object_mut() else {
                return Err(format!("{}: `mcp` must be a JSON object", path.display()));
            };
            let servers_value = mcp
                .entry("servers".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(servers) = servers_value.as_object_mut() else {
                return Err(format!(
                    "{}: `mcp.servers` must be a JSON object",
                    path.display()
                ));
            };
            servers.insert(
                "suzi".to_string(),
                json!({"type": "local", "command": ["suzi", "mcp"]}),
            );
            write_json(target, &Value::Object(root))
        }
        Format::CodexToml => write_codex_toml(target),
    }
}

fn mcp_entry(harness: &Harness) -> Value {
    match harness.id {
        "claude" | "cursor" => {
            json!({"type": "stdio", "command": "suzi", "args": ["mcp"]})
        }
        "copilot" => json!({"type": "local", "command": "suzi", "args": ["mcp"]}),
        "cline" => json!({
            "command": "suzi",
            "args": ["mcp"],
            "disabled": false,
            "autoApprove": []
        }),
        _ => json!({"command": "suzi", "args": ["mcp"]}),
    }
}

fn read_json_object(target: &AtomicTarget) -> Result<Map<String, Value>, String> {
    let path = target.path();
    let text = match target.read_to_string() {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(Map::new()),
        Err(err) => {
            return Err(format!(
                "failed to read {}: {err}",
                crate::run::normalize_display_path(path)
            ));
        }
    };
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let text = if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonc"))
    {
        strip_jsonc(&text)
    } else {
        text
    };
    let value: Value = serde_json::from_str(&text).map_err(|err| {
        format!(
            "failed to parse {}: {err}",
            crate::run::normalize_display_path(path)
        )
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(format!(
            "{} must contain a JSON object",
            crate::run::normalize_display_path(path)
        )),
    }
}

fn strip_jsonc(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let byte = bytes[i];
        if in_string {
            out.push(byte);
            i += 1;
            if byte == b'\\' {
                if i < bytes.len() {
                    out.push(bytes[i]);
                    i += 1;
                }
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        if byte == b'"' {
            in_string = true;
            out.push(byte);
            i += 1;
        } else if byte == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
        } else if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            loop {
                if i >= bytes.len() {
                    break;
                }
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            out.push(b' ');
        } else {
            out.push(byte);
            i += 1;
        }
    }
    let mut cleaned = Vec::with_capacity(out.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0;
    while i < out.len() {
        let byte = out[i];
        if in_string {
            cleaned.push(byte);
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            cleaned.push(byte);
            i += 1;
        } else if byte == b',' {
            let mut next = i + 1;
            while next < out.len() && out[next].is_ascii_whitespace() {
                next += 1;
            }
            if matches!(out.get(next).copied(), Some(b'}' | b']')) {
                i += 1;
            } else {
                cleaned.push(byte);
                i += 1;
            }
        } else {
            cleaned.push(byte);
            i += 1;
        }
    }
    String::from_utf8(cleaned).unwrap_or_else(|_| text.to_string())
}

fn write_json(target: &AtomicTarget, value: &Value) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to encode JSON config: {err}"))?;
    text.push('\n');
    target.write_atomic(text.as_bytes())
}

fn write_codex_toml(target: &AtomicTarget) -> Result<(), String> {
    let path = target.path();
    let mut table: toml::Table = match target.read_to_string() {
        Ok(Some(text)) if text.trim().is_empty() => toml::Table::new(),
        Ok(Some(text)) => toml::from_str(&text).map_err(|err| {
            format!(
                "failed to parse {}: {}",
                crate::run::normalize_display_path(path),
                err.message()
            )
        })?,
        Ok(None) => toml::Table::new(),
        Err(err) => {
            return Err(format!(
                "failed to read {}: {err}",
                crate::run::normalize_display_path(path)
            ));
        }
    };
    if !table.contains_key("mcp_servers") {
        table.insert(
            "mcp_servers".to_string(),
            toml::Value::Table(toml::Table::new()),
        );
    }
    let Some(toml::Value::Table(servers)) = table.get_mut("mcp_servers") else {
        return Err(format!(
            "{}: `mcp_servers` must be a TOML table",
            crate::run::normalize_display_path(path)
        ));
    };
    let mut suzi = toml::Table::new();
    suzi.insert(
        "command".to_string(),
        toml::Value::String("suzi".to_string()),
    );
    suzi.insert(
        "args".to_string(),
        toml::Value::Array(vec![toml::Value::String("mcp".to_string())]),
    );
    servers.insert("suzi".to_string(), toml::Value::Table(suzi));
    let mut text = toml::to_string_pretty(&table)
        .map_err(|err| format!("failed to encode TOML config: {err}"))?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    target.write_atomic(text.as_bytes())
}

fn symlink_error(path: &Path, what: &str) -> String {
    format!(
        "refusing to follow symlink for {what}: `{}`",
        path.display()
    )
}

#[cfg(not(unix))]
fn check_existing_install_target(path: &Path, what: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(path, what));
            }
            if !meta.is_file() {
                return Err(format!(
                    "{what} target `{}` is not a file",
                    crate::run::normalize_display_path(path)
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to inspect {what} `{}`: {err}",
            crate::run::normalize_display_path(path)
        )),
    }
}

#[cfg(not(unix))]
fn check_absolute_install_path(path: &Path, what: &str) -> Result<(), String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                format!(
                    "failed to resolve {what} `{}`: {err}",
                    crate::run::normalize_display_path(path)
                )
            })?
            .join(path)
    };
    let mut current = absolute.as_path();
    let mut target = true;
    loop {
        match fs::symlink_metadata(current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_error(current, what));
                }
                if target {
                    if !meta.is_file() {
                        return Err(format!(
                            "{what} target `{}` is not a file",
                            crate::run::normalize_display_path(current)
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "{what} path component `{}` is not a directory",
                        crate::run::normalize_display_path(current)
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect {what} `{}`: {err}",
                    crate::run::normalize_display_path(current)
                ));
            }
        }
        target = false;
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != current => {
                current = parent;
            }
            _ => break,
        }
    }
    Ok(())
}

// shortcut: non-Unix path-based validation retains the check-to-write symlink race; use handle-based traversal if Windows symlink threat is in scope.
#[cfg(not(unix))]
fn check_install_path(base: &Path, path: &Path, what: &str) -> Result<(), String> {
    let Ok(relative) = path.strip_prefix(base) else {
        return check_absolute_install_path(path, what);
    };
    let mut components = relative.components().peekable();
    if components.peek().is_none() {
        return check_existing_install_target(path, what);
    }
    let mut current = base.to_path_buf();
    while let Some(component) = components.next() {
        current.push(component.as_os_str());
        let is_last = components.peek().is_none();
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_error(&current, what));
                }
                if is_last {
                    if !meta.is_file() {
                        return Err(format!(
                            "{what} target `{}` is not a file",
                            crate::run::normalize_display_path(&current)
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "{what} path component `{}` is not a directory",
                        crate::run::normalize_display_path(&current)
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(format!(
                    "failed to inspect {what} `{}`: {err}",
                    crate::run::normalize_display_path(&current)
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_atomic(path: &Path, content: &[u8]) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Err(format!(
            "invalid target path {}",
            crate::run::normalize_display_path(path)
        ));
    };
    let existing_permissions = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_error(path, "install target"));
            }
            if !meta.is_file() {
                return Err(format!(
                    "install target `{}` is not a file",
                    crate::run::normalize_display_path(path)
                ));
            }
            Some(meta.permissions())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(format!(
                "failed to inspect {}: {err}",
                crate::run::normalize_display_path(path)
            ));
        }
    };
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create {}: {err}",
            crate::run::normalize_display_path(parent)
        )
    })?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_string());
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|err| format!("failed to generate install temp name: {err}"))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = parent.join(format!(".{name}.suzi-tmp-{}-{suffix}", std::process::id()));
    let write_result = (|| -> Result<(), String> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(|err| {
            format!(
                "failed to create {}: {err}",
                crate::run::normalize_display_path(&tmp)
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|err| {
                format!(
                    "failed to set permissions on {}: {err}",
                    crate::run::normalize_display_path(&tmp)
                )
            })?;
        }
        file.write_all(content).map_err(|err| {
            format!(
                "failed to write {}: {err}",
                crate::run::normalize_display_path(&tmp)
            )
        })?;
        file.sync_all().map_err(|err| {
            format!(
                "failed to sync {}: {err}",
                crate::run::normalize_display_path(&tmp)
            )
        })?;
        drop(file);
        if let Some(permissions) = existing_permissions {
            fs::set_permissions(&tmp, permissions).map_err(|err| {
                format!(
                    "failed to preserve permissions for {}: {err}",
                    crate::run::normalize_display_path(path)
                )
            })?;
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(symlink_error(path, "install target"));
        }
        fs::rename(&tmp, path).map_err(|err| {
            format!(
                "failed to replace {}: {err}",
                crate::run::normalize_display_path(path)
            )
        })
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    static CLINE_ENV_LOCK: Mutex<()> = Mutex::new(());

    fn temp_dir(label: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("suzi-install-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn find(id: &str) -> &'static Harness {
        HARNESSES.iter().find(|h| h.id == id).unwrap()
    }

    #[test]
    fn registry_covers_expected_harnesses() {
        for id in [
            "claude", "codex", "opencode", "omp", "pi", "cursor", "gemini", "copilot", "cline",
            "devin",
        ] {
            assert!(find(id).id == id);
        }
        let mut ids: Vec<&str> = HARNESSES.iter().map(|h| h.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), HARNESSES.len());
    }

    #[test]
    fn parse_harness_args_aliases_commas_and_errors() {
        let parsed = parse_harness_args(&[
            "Claude-Code,codex".to_string(),
            "opencode".to_string(),
            "claude".to_string(),
        ])
        .unwrap();
        assert_eq!(
            parsed.iter().map(|h| h.id).collect::<Vec<_>>(),
            vec!["claude", "codex", "opencode"]
        );
        let err = parse_harness_args(&["unknown".to_string()]).unwrap_err();
        assert!(err.contains("unknown harness `unknown`"));
        assert!(err.contains("claude"));
    }

    #[test]
    fn writes_skill_and_merges_claude_json_without_clobbering() {
        let root = temp_dir("claude");
        fs::write(
            root.join(".mcp.json"),
            r#"{"mcpServers":{"other":{"command":"other"}},"keep":true}"#,
        )
        .unwrap();
        let selection = Selection {
            scope: Scope::Project,
            harnesses: vec![find("claude")],
            skill: true,
            mcp: true,
        };
        let report = install_selected(&selection, &root, None).unwrap();
        assert!(report.errors.is_empty());
        assert_eq!(report.installed.len(), 2);
        assert_eq!(
            fs::read_to_string(root.join(".claude/skills/suzi/SKILL.md")).unwrap(),
            skill::content()
        );
        let config: Value =
            serde_json::from_str(&fs::read_to_string(root.join(".mcp.json")).unwrap()).unwrap();
        assert_eq!(config["keep"], true);
        assert_eq!(config["mcpServers"]["other"]["command"], "other");
        assert_eq!(config["mcpServers"]["suzi"]["type"], "stdio");
        assert_eq!(config["mcpServers"]["suzi"]["command"], "suzi");
        assert_eq!(config["mcpServers"]["suzi"]["args"], json!(["mcp"]));

        let report = install_selected(&selection, &root, None).unwrap();
        assert!(report.errors.is_empty());
        let config: Value =
            serde_json::from_str(&fs::read_to_string(root.join(".mcp.json")).unwrap()).unwrap();
        assert_eq!(config["mcpServers"].as_object().unwrap().len(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn codex_toml_and_opencode_json_preserve_existing_settings() {
        let root = temp_dir("formats");
        fs::create_dir_all(root.join(".codex")).unwrap();
        fs::write(
            root.join(".codex/config.toml"),
            "[model]\nname = \"keep\"\n",
        )
        .unwrap();
        fs::write(root.join("opencode.json"), r#"{"theme":"keep"}"#).unwrap();
        let selection = Selection {
            scope: Scope::Project,
            harnesses: vec![find("codex"), find("opencode")],
            skill: false,
            mcp: true,
        };
        let report = install_selected(&selection, &root, None).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let toml: toml::Table =
            toml::from_str(&fs::read_to_string(root.join(".codex/config.toml")).unwrap()).unwrap();
        assert_eq!(toml["model"]["name"].as_str(), Some("keep"));
        assert_eq!(
            toml["mcp_servers"]["suzi"]["command"].as_str(),
            Some("suzi")
        );
        assert_eq!(
            toml["mcp_servers"]["suzi"]["args"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let config: Value =
            serde_json::from_str(&fs::read_to_string(root.join("opencode.json")).unwrap()).unwrap();
        assert_eq!(config["theme"], "keep");
        assert_eq!(config["mcp"]["servers"]["suzi"]["type"], "local");
        assert_eq!(
            config["mcp"]["servers"]["suzi"]["command"],
            json!(["suzi", "mcp"])
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn opencode_jsonc_comments_trailing_commas_and_string_slashes() {
        let root = temp_dir("jsonc");
        fs::write(
            root.join("opencode.jsonc"),
            r#"{
  // line comment with } and ,
  "theme": "keep",
  /* block comment */
  "url": "https://example.com//path",
  "note": "say \" // hi /* not comment */",
  "glob": "http://x/*y*/z",
  "list": [1, 2,],
  "mcp": {
    "other": {"url": "http://x//y",},
  },
}"#,
        )
        .unwrap();
        let report = install_selected(
            &Selection {
                scope: Scope::Project,
                harnesses: vec![find("opencode")],
                skill: false,
                mcp: true,
            },
            &root,
            None,
        )
        .unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(
            report
                .installed
                .iter()
                .any(|item| item.path.ends_with("opencode.jsonc"))
        );
        assert!(!root.join("opencode.json").exists());
        let config: Value =
            serde_json::from_str(&fs::read_to_string(root.join("opencode.jsonc")).unwrap())
                .unwrap();
        assert_eq!(config["theme"], "keep");
        assert_eq!(config["url"], "https://example.com//path");
        assert_eq!(config["note"], "say \" // hi /* not comment */");
        assert_eq!(config["glob"], "http://x/*y*/z");
        assert_eq!(config["list"], json!([1, 2]));
        assert_eq!(config["mcp"]["other"]["url"], "http://x//y");
        assert_eq!(config["mcp"]["servers"]["suzi"]["type"], "local");
        assert_eq!(
            config["mcp"]["servers"]["suzi"]["command"],
            json!(["suzi", "mcp"])
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn strip_jsonc_preserves_newlines_in_block_comments() {
        let stripped = strip_jsonc("{\n/* one\ntwo\nthree */\n\"x\": }");
        let err = serde_json::from_str::<Value>(&stripped).unwrap_err();
        assert_eq!(err.line(), 5);
    }

    #[test]
    fn copilot_global_paths_honor_copilot_home() {
        let _guard = CLINE_ENV_LOCK.lock().unwrap();
        let root = temp_dir("copilotroot");
        let home = temp_dir("copilothome");
        let copilot_home = home.join("custom-copilot");
        // SAFETY: guarded by CLINE_ENV_LOCK; unique test path.
        unsafe { std::env::set_var("COPILOT_HOME", &copilot_home) };
        let report = install_selected(
            &Selection {
                scope: Scope::Global,
                harnesses: vec![find("copilot")],
                skill: true,
                mcp: true,
            },
            &root,
            Some(&home),
        )
        .unwrap();
        // SAFETY: guarded by CLINE_ENV_LOCK; cleanup.
        unsafe { std::env::remove_var("COPILOT_HOME") };
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(copilot_home.join("skills/suzi/SKILL.md").is_file());
        let config: Value = serde_json::from_str(
            &fs::read_to_string(copilot_home.join("mcp-config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(config["mcpServers"]["suzi"]["type"], "local");
        assert_eq!(config["mcpServers"]["suzi"]["command"], "suzi");
        assert!(!home.join(".copilot").exists());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn global_paths_cline_override_and_project_cline_mcp_error() {
        let _cline_guard = CLINE_ENV_LOCK.lock().unwrap();
        // SAFETY: guarded by CLINE_ENV_LOCK; remove host override so default path is used.
        unsafe { std::env::remove_var("CLINE_MCP_SETTINGS_PATH") };
        let root = temp_dir("globalroot");
        let home = temp_dir("globalhome");
        let selection = Selection {
            scope: Scope::Global,
            harnesses: vec![find("omp"), find("cline")],
            skill: true,
            mcp: true,
        };
        let report = install_selected(&selection, &root, Some(&home)).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(home.join(".omp/agent/skills/suzi/SKILL.md").exists());
        let cline_config = home.join(".cline/data/settings/cline_mcp_settings.json");
        let value: Value =
            serde_json::from_str(&fs::read_to_string(&cline_config).unwrap()).unwrap();
        assert_eq!(value["mcpServers"]["suzi"]["disabled"], false);
        assert_eq!(value["mcpServers"]["suzi"]["autoApprove"], json!([]));

        let report = install_selected(
            &Selection {
                scope: Scope::Project,
                harnesses: vec![find("cline")],
                skill: true,
                mcp: true,
            },
            &root,
            None,
        )
        .unwrap();
        assert!(root.join(".cline/skills/suzi/SKILL.md").exists());
        assert!(report.errors.iter().any(|e| e.contains("global-only")));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn malformed_config_leaves_file_untouched() {
        let root = temp_dir("malformed");
        fs::write(root.join(".mcp.json"), "{bad").unwrap();
        let report = install_selected(
            &Selection {
                scope: Scope::Project,
                harnesses: vec![find("claude")],
                skill: false,
                mcp: true,
            },
            &root,
            None,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(root.join(".mcp.json")).unwrap(), "{bad");
        assert!(report.errors.iter().any(|e| e.contains("failed to parse")));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_install_target_and_component_paths() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("symlinktarget");
        let outside = temp_dir("symlinkoutside");
        let victim = outside.join("victim.json");
        fs::write(&victim, r#"{"outside":true}"#).unwrap();
        symlink(&victim, root.join(".mcp.json")).unwrap();
        let report = install_selected(
            &Selection {
                scope: Scope::Project,
                harnesses: vec![find("claude")],
                skill: false,
                mcp: true,
            },
            &root,
            None,
        )
        .unwrap();
        assert!(report.installed.is_empty());
        assert!(
            report.errors.iter().any(|e| e.contains("symlink")),
            "{:?}",
            report.errors
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), r#"{"outside":true}"#);
        assert!(
            fs::symlink_metadata(root.join(".mcp.json"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        fs::remove_file(root.join(".mcp.json")).unwrap();

        let outside_dir = outside.join("claude-dir");
        fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside_dir, root.join(".claude")).unwrap();
        let report = install_selected(
            &Selection {
                scope: Scope::Project,
                harnesses: vec![find("claude")],
                skill: true,
                mcp: false,
            },
            &root,
            None,
        )
        .unwrap();
        assert!(report.installed.is_empty());
        assert!(
            report.errors.iter().any(|e| e.contains("symlink")),
            "{:?}",
            report.errors
        );
        assert!(!outside_dir.join("skills/suzi/SKILL.md").exists());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn install_atomic_write_avoids_predictable_temp_and_sets_modes() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = temp_dir("atomic");
        let outside = temp_dir("atomicoutside");
        let victim = outside.join("victim");
        fs::write(&victim, "untouched").unwrap();
        let predictable = root.join(format!(".mcp.json.suzi-tmp-{}", std::process::id()));
        symlink(&victim, &predictable).unwrap();
        let selection = Selection {
            scope: Scope::Project,
            harnesses: vec![find("claude")],
            skill: false,
            mcp: true,
        };
        let report = install_selected(&selection, &root, None).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
        let config_path = root.join(".mcp.json");
        let mode = fs::metadata(&config_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let config: Value =
            serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(config["mcpServers"]["suzi"]["command"], "suzi");
        fs::remove_file(&predictable).unwrap();

        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o640)).unwrap();
        let report = install_selected(&selection, &root, None).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let mode = fs::metadata(&config_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let leftover: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".suzi-tmp-"))
            .collect();
        assert!(leftover.is_empty(), "{leftover:?}");
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_parent_for_cline_override() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("clineoverride-root");
        let home = temp_dir("clineoverride-home");
        let outside = temp_dir("clineoverride-outside");
        let real_parent = outside.join("real-parent");
        fs::create_dir_all(&real_parent).unwrap();
        let linked_parent = outside.join("linked-parent");
        symlink(&real_parent, &linked_parent).unwrap();
        let settings = linked_parent.join("settings.json");
        let _cline_guard = CLINE_ENV_LOCK.lock().unwrap();
        // SAFETY: guarded by CLINE_ENV_LOCK; unique test path.
        unsafe { std::env::set_var("CLINE_MCP_SETTINGS_PATH", &settings) };
        let report = install_selected(
            &Selection {
                scope: Scope::Global,
                harnesses: vec![find("cline")],
                skill: false,
                mcp: true,
            },
            &root,
            Some(&home),
        )
        .unwrap();
        // SAFETY: guarded by CLINE_ENV_LOCK; cleanup.
        unsafe { std::env::remove_var("CLINE_MCP_SETTINGS_PATH") };
        assert!(report.installed.is_empty());
        assert!(
            report.errors.iter().any(|e| e.contains("symlink")),
            "{:?}",
            report.errors
        );
        assert!(!real_parent.join("settings.json").exists());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&home).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn selection_numbers_validate_and_dedupe() {
        assert_eq!(parse_selection_numbers("all", 3).unwrap(), vec![0, 1, 2]);
        assert_eq!(parse_selection_numbers("1,3,1", 3).unwrap(), vec![0, 2]);
        assert!(parse_selection_numbers("", 3).is_err());
        assert!(parse_selection_numbers("4", 3).is_err());
        assert!(parse_selection_numbers("x", 3).is_err());
    }
}

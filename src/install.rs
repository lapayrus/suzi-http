use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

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
    match select_and_install(harness_args, scope_flag, skill_flag, mcp_flag, root) {
        Ok(report) => {
            for item in &report.installed {
                println!(
                    "installed {} for {}: {}",
                    item.component,
                    item.harness,
                    item.path.display()
                );
            }
            for err in &report.errors {
                eprintln!("error: {err}");
            }
            if report.errors.is_empty() { 0 } else { 2 }
        }
        Err(err) => {
            eprintln!("error: {err}");
            2
        }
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
    print!("{prompt}");
    io::stdout()
        .flush()
        .map_err(|e| format!("failed to write prompt: {e}"))?;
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
    println!("\nAgent harnesses:");
    for (i, harness) in HARNESSES.iter().enumerate() {
        println!("  {:>2}. {} ({})", i + 1, harness.name, harness.id);
    }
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
    let mut report = Report::default();
    for harness in &selection.harnesses {
        if selection.skill {
            let path = match selection.scope {
                Scope::Project => root.join(harness.skill_project),
                Scope::Global => home.expect("checked").join(harness.skill_global),
            };
            match write_atomic(&path, skill::content().as_bytes()) {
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
                Some(path) => match write_mcp(harness, &path) {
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
            if harness.mcp_format == Format::OpenCode {
                Some(opencode_global_path(home))
            } else {
                Some(home.join(harness.mcp_global))
            }
        }
    }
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

fn write_mcp(harness: &Harness, path: &Path) -> Result<(), String> {
    match harness.mcp_format {
        Format::Json | Format::Cline => {
            let entry = mcp_entry(harness);
            let mut root = read_json_object(path)?;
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
            write_json(path, &Value::Object(root))
        }
        Format::OpenCode => {
            let mut root = read_json_object(path)?;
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
            write_json(path, &Value::Object(root))
        }
        Format::CodexToml => write_codex_toml(path),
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

fn read_json_object(path: &Path) -> Result<Map<String, Value>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Map::new()),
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

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to encode JSON config: {err}"))?;
    text.push('\n');
    write_atomic(path, text.as_bytes())
}

fn write_codex_toml(path: &Path) -> Result<(), String> {
    let mut table: toml::Table = match fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => toml::Table::new(),
        Ok(text) => toml::from_str(&text).map_err(|err| {
            format!(
                "failed to parse {}: {}",
                crate::run::normalize_display_path(path),
                err.message()
            )
        })?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => toml::Table::new(),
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
    write_atomic(path, text.as_bytes())
}

fn write_atomic(path: &Path, content: &[u8]) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Err(format!(
            "invalid target path {}",
            crate::run::normalize_display_path(path)
        ));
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
    let tmp = parent.join(format!(".{name}.suzi-tmp-{}", std::process::id()));
    fs::write(&tmp, content).map_err(|err| {
        format!(
            "failed to write {}: {err}",
            crate::run::normalize_display_path(&tmp)
        )
    })?;
    if let Ok(metadata) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp, metadata.permissions());
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "failed to replace {}: {err}",
            crate::run::normalize_display_path(path)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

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
    fn global_paths_cline_override_and_project_cline_mcp_error() {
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

    #[test]
    fn selection_numbers_validate_and_dedupe() {
        assert_eq!(parse_selection_numbers("all", 3).unwrap(), vec![0, 1, 2]);
        assert_eq!(parse_selection_numbers("1,3,1", 3).unwrap(), vec![0, 2]);
        assert!(parse_selection_numbers("", 3).is_err());
        assert!(parse_selection_numbers("4", 3).is_err());
        assert!(parse_selection_numbers("x", 3).is_err());
    }
}

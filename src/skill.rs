use std::path::{Path, PathBuf};

pub const SKILL: &str = include_str!("skill/skill.md");
pub const SKILL_REL_PATH: &str = ".claude/skills/suzi/SKILL.md";

struct Reference {
    name: &'static str,
    path: &'static str,
    content: &'static str,
}

macro_rules! references {
    ($($name:literal),+ $(,)?) => {
        &[$(Reference {
            name: $name,
            path: concat!("references/", $name, ".md"),
            content: include_str!(concat!("skill/references/", $name, ".md")),
        }),+]
    };
}

/// Topic files installed next to `SKILL.md`, opened by agents only when needed.
const REFERENCES: &[Reference] = references![
    "run",
    "syntax",
    "assertions",
    "auth",
    "config",
    "fixtures",
    "mcp",
    "commands",
    "redaction",
];

/// Installed state of the skill; the path is the first file that differs.
#[derive(Debug, PartialEq, Eq)]
pub enum SkillStatus {
    UpToDate,
    Missing(String),
    Stale(String),
}

pub fn content() -> &'static str {
    SKILL
}

/// Embedded content of the reference called `name`.
pub fn reference(name: &str) -> Option<&'static str> {
    REFERENCES
        .iter()
        .find(|reference| reference.name == name)
        .map(|reference| reference.content)
}

pub(crate) fn reference_names() -> impl Iterator<Item = &'static str> {
    REFERENCES.iter().map(|reference| reference.name)
}

/// Every installed file as (path relative to the skill directory, content), core first.
pub(crate) fn files() -> impl DoubleEndedIterator<Item = (&'static str, &'static str)> {
    std::iter::once(("SKILL.md", SKILL)).chain(
        REFERENCES
            .iter()
            .map(|reference| (reference.path, reference.content)),
    )
}

/// Compare the installed skill under `root` with the embedded content.
pub fn check_skill(root: &Path) -> Result<SkillStatus, String> {
    check_skill_at(root, SKILL_REL_PATH)
}

/// Compare the skill whose `SKILL.md` is at `relative` under `root`, including
/// its references, with the embedded content.
pub fn check_skill_at(root: &Path, relative: &str) -> Result<SkillStatus, String> {
    let dir = relative.strip_suffix("SKILL.md").unwrap_or(relative);
    for (file, expected) in files() {
        let shown = format!("{dir}{file}");
        let path = root.join(&shown);
        let installed = crate::install::read_skill_file(root, &path).map_err(|e| {
            format!(
                "failed to read {}: {e}",
                crate::run::normalize_display_path(&path)
            )
        })?;
        match installed {
            Some(installed) if installed == expected => {}
            Some(_) => return Ok(SkillStatus::Stale(shown)),
            None => return Ok(SkillStatus::Missing(shown)),
        }
    }
    Ok(SkillStatus::UpToDate)
}

/// Write (or overwrite) the embedded skill under `root`, creating directories.
pub fn write_skill(root: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(root).map_err(|e| {
        format!(
            "failed to create {}: {e}",
            crate::run::normalize_display_path(root)
        )
    })?;
    let dest = root.join(SKILL_REL_PATH);
    crate::install::write_skill_files(root, &dest)?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn core_skill_stays_small_and_lines_stay_short() {
        assert!(SKILL.len() < 8 * 1024, "core is {} bytes", SKILL.len());
        for (file, content) in files() {
            for (i, line) in content.lines().enumerate() {
                assert!(line.len() <= 450, "{file}:{} is too long", i + 1);
            }
        }
    }

    #[test]
    fn every_reference_link_resolves() {
        let paths: Vec<_> = files().map(|(path, _)| path).collect();
        for (file, content) in files() {
            for link in content.split("](").skip(1) {
                let link = link.split(')').next().unwrap();
                let (target, anchor) = link.split_once('#').unwrap_or((link, ""));
                let target = match file.rsplit_once('/') {
                    Some((dir, _)) => format!("{dir}/{target}"),
                    None => target.to_string(),
                };
                let (_, text) = files()
                    .find(|(path, _)| *path == target)
                    .unwrap_or_else(|| panic!("{file} links to unknown {target}"));
                let has_anchor = text.lines().any(|line| {
                    line.starts_with('#')
                        && line
                            .trim_start_matches('#')
                            .trim()
                            .to_lowercase()
                            .replace(' ', "-")
                            == anchor
                });
                assert!(anchor.is_empty() || has_anchor, "{file}: bad link {link}");
            }
        }
        for path in &paths[1..] {
            assert!(SKILL.contains(&format!("]({path})")), "{path} is unlinked");
        }
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/skill/references");
        assert_eq!(fs::read_dir(dir).unwrap().count(), REFERENCES.len());
    }

    #[test]
    fn core_skill_covers_common_path_and_safety() {
        for needle in [
            "suzi schema",
            "suzi run -",
            "--json",
            "--fail-on-status",
            "--dry-run",
            "--tag",
            "--request",
            "--with-deps",
            "suzi list",
            "@tag",
            "@capture",
            "@assert",
            ".suzi/secrets.local.toml",
            ".suzi/sessions/",
            "suzi secret set",
            "SUZI_SECRET_",
            "{{secret:",
            "not scanned",
            "suzi skill --stdout --reference",
        ] {
            assert!(SKILL.contains(needle), "core skill is missing `{needle}`");
        }
    }

    #[test]
    fn skill_set_covers_contract() {
        let all: String = files().map(|(_, content)| content).collect();
        for needle in [
            "--check",
            "--junit",
            "suzi secret rm",
            "suzi ui",
            "suzi install",
        ] {
            assert!(all.contains(needle), "skill is missing `{needle}`");
        }
        // Every directive in the schema is documented somewhere in the skill.
        let schema: serde_json::Value =
            serde_json::from_str(&crate::schema::schema_json()).unwrap();
        for directive in schema["http"]["directives"].as_array().unwrap() {
            let name = directive["name"].as_str().unwrap();
            assert!(all.contains(name), "skill is missing `{name}`");
        }
    }

    #[test]
    fn check_skill_reports_match_missing_and_stale() {
        let root = std::env::temp_dir().join(format!("suzi-check-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let core = SKILL_REL_PATH.to_string();
        assert_eq!(
            check_skill(&root).unwrap(),
            SkillStatus::Missing(core.clone())
        );
        assert!(!root.join(".claude").exists(), "check must not write");
        write_skill(&root).unwrap();
        assert_eq!(check_skill(&root).unwrap(), SkillStatus::UpToDate);
        for (file, content) in files() {
            let shown = format!(".claude/skills/suzi/{file}");
            fs::write(root.join(&shown), "stale").unwrap();
            assert_eq!(
                check_skill(&root).unwrap(),
                SkillStatus::Stale(shown.clone())
            );
            fs::remove_file(root.join(&shown)).unwrap();
            assert_eq!(
                check_skill(&root).unwrap(),
                SkillStatus::Missing(shown.clone())
            );
            fs::write(root.join(&shown), content).unwrap();
        }
        assert_eq!(check_skill(&root).unwrap(), SkillStatus::UpToDate);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_skill_creates_dirs_and_overwrites() {
        let root = std::env::temp_dir().join(format!("suzi-skill-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".claude/skills/suzi")).unwrap();
        fs::write(root.join(".claude/skills/suzi/SKILL.md"), "stale").unwrap();
        let dest = write_skill(&root).unwrap();
        assert_eq!(dest, root.join(".claude/skills/suzi/SKILL.md"));
        assert_eq!(fs::read_to_string(&dest).unwrap(), SKILL);
        let _ = fs::remove_dir_all(&root);

        let fresh = root.join("fresh");
        let dest = write_skill(&fresh).unwrap();
        assert_eq!(fs::read_to_string(&dest).unwrap(), SKILL);
        let _ = fs::remove_dir_all(&root);
    }
}

use std::fs;
use std::path::{Path, PathBuf};

pub const SKILL: &str = include_str!("skill/skill.md");
pub const SKILL_REL_PATH: &str = ".claude/skills/suzi/SKILL.md";

#[derive(Debug, PartialEq, Eq)]
pub enum SkillStatus {
    UpToDate,
    Missing,
    Stale,
}

pub fn content() -> &'static str {
    SKILL
}

/// Compare the installed skill under `root` with the embedded content.
pub fn check_skill(root: &Path) -> Result<SkillStatus, String> {
    check_skill_at(&root.join(SKILL_REL_PATH))
}

/// Compare a specific installed skill file with the embedded content.
pub fn check_skill_at(dest: &Path) -> Result<SkillStatus, String> {
    match fs::read_to_string(dest) {
        Ok(installed) if installed == SKILL => Ok(SkillStatus::UpToDate),
        Ok(_) => Ok(SkillStatus::Stale),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SkillStatus::Missing),
        Err(e) => Err(format!(
            "failed to read {}: {e}",
            crate::run::normalize_display_path(dest)
        )),
    }
}

/// Write (or overwrite) the embedded skill under `root`, creating directories.
pub fn write_skill(root: &Path) -> Result<PathBuf, String> {
    let dest = root.join(SKILL_REL_PATH);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create {}: {e}",
                crate::run::normalize_display_path(parent)
            )
        })?;
    }
    fs::write(&dest, SKILL).map_err(|e| {
        format!(
            "failed to write {}: {e}",
            crate::run::normalize_display_path(&dest)
        )
    })?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_content_covers_contract() {
        for needle in [
            "--json",
            "--dry-run",
            "--tag",
            "--request",
            "suzi list",
            "@tag",
            "--check",
            "--junit",
            ".suzi/secrets.local.toml",
            "suzi secret set",
            "suzi secret rm",
            "suzi ui",
            "suzi install",
            "SUZI_SECRET_",
            "{{secret:",
            "@capture",
            "@assert",
            "not scanned",
        ] {
            assert!(SKILL.contains(needle), "skill is missing `{needle}`");
        }
    }

    #[test]
    fn check_skill_reports_match_missing_and_stale() {
        let root = std::env::temp_dir().join(format!("suzi-check-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert_eq!(check_skill(&root).unwrap(), SkillStatus::Missing);
        write_skill(&root).unwrap();
        assert_eq!(check_skill(&root).unwrap(), SkillStatus::UpToDate);
        fs::write(root.join(SKILL_REL_PATH), "stale").unwrap();
        assert_eq!(check_skill(&root).unwrap(), SkillStatus::Stale);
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

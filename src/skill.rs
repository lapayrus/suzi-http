use std::fs;
use std::path::{Path, PathBuf};

pub const SKILL: &str = include_str!("skill/skill.md");
pub const SKILL_REL_PATH: &str = ".claude/skills/suzi/SKILL.md";

pub fn content() -> &'static str {
    SKILL
}

/// Write (or overwrite) the embedded skill under `root`, creating directories.
pub fn write_skill(root: &Path) -> Result<PathBuf, String> {
    let dest = root.join(SKILL_REL_PATH);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    fs::write(&dest, SKILL).map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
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
            ".suzi/secrets.local.toml",
            "suzi secret set",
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

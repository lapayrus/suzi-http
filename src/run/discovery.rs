//! `.http` file discovery and path handling.

use std::fs;
use std::path::{Path, PathBuf};

use super::results::RunFailure;

const NO_FILES_HINT: &str = "`suzi init` adds an example file, and `suzi run -` runs .http source from stdin without a file";

pub fn normalize_display_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    #[cfg(windows)]
    let s = s.replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

/// Resolve the `<path>` argument into the list of `.http` files to run, sorted. Directories are
/// searched with the default skip rules (see [`find_http_files`]).
pub fn collect_http_files(path: &Path) -> Result<Vec<PathBuf>, RunFailure> {
    collect_http_files_with(path, false)
}

/// Like [`collect_http_files`]; `no_ignore` also searches hidden, dependency, and ignored folders.
pub fn collect_http_files_with(path: &Path, no_ignore: bool) -> Result<Vec<PathBuf>, RunFailure> {
    let files = find_http_files(path, no_ignore)?;
    if files.is_empty() {
        let mut message = format!(
            "no .http files found in directory `{}`",
            normalize_display_path(path)
        );
        let skipped =
            !no_ignore && find_http_files(path, true).is_ok_and(|skipped| !skipped.is_empty());
        if !skipped {
            return Err(RunFailure::Hinted {
                message,
                hint: NO_FILES_HINT.to_string(),
            });
        }
        message.push_str(
            "; files in hidden, node_modules, target, or gitignored paths were skipped (name one directly, or pass --no-ignore to `run` or `list`)",
        );
        return Err(RunFailure::Config(message));
    }
    Ok(files)
}

/// `.http` files at or under `path`, sorted and without symlink duplicates; may be empty.
///
/// Below a directory, hidden folders, `node_modules`, `target`, and (inside a git repository)
/// `.gitignore` matches are skipped unless `no_ignore`. The rules never apply to `path` itself, so
/// an explicitly named file or folder is always used. Only `.gitignore` files count, not a user's
/// global or `.git/info/exclude` rules, so every checkout finds the same files.
pub fn find_http_files(path: &Path, no_ignore: bool) -> Result<Vec<PathBuf>, RunFailure> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        return Err(RunFailure::Config(format!(
            "path not found: `{}`",
            normalize_display_path(path)
        )));
    }
    let mut walk = ignore::WalkBuilder::new(path);
    walk.standard_filters(false)
        .follow_links(false)
        .git_ignore(!no_ignore)
        .parents(!no_ignore);
    if !no_ignore {
        walk.filter_entry(|entry| {
            let is_dir = entry.file_type().is_some_and(|kind| kind.is_dir());
            entry.depth() == 0 || !is_dir || !is_skipped_dir_name(entry.file_name())
        });
    }
    let mut files = Vec::new();
    for entry in walk.build() {
        let entry = entry.map_err(|e| {
            let reason = e
                .io_error()
                .map_or_else(|| e.to_string(), |io| io.to_string());
            RunFailure::Config(format!(
                "failed to read directory `{}`: {reason}",
                normalize_display_path(path)
            ))
        })?;
        let candidate = entry.path();
        if candidate.extension().and_then(|e| e.to_str()) == Some("http") && candidate.is_file() {
            files.push(entry.into_path());
        }
    }
    files.sort_by_key(|p| normalize_display_path(p));
    let mut seen = std::collections::HashSet::new();
    files.retain(|p| {
        let key = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        seen.insert(key)
    });
    Ok(files)
}

fn is_skipped_dir_name(name: &std::ffi::OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b".") || name == "node_modules" || name == "target"
}

pub(super) fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

pub(crate) fn confine_path_to_root(
    root: &Path,
    path: &Path,
    label: &str,
) -> Result<PathBuf, String> {
    let display = normalize_display_path(path);
    let outside = || format!("{label} `{display}` is outside the server root");
    let canonical_root = fs::canonicalize(root).map_err(|err| {
        format!(
            "failed to resolve server root `{}`: {err}",
            normalize_display_path(root)
        )
    })?;
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canonical_root.join(path)
    };
    let candidate = lexical_normalize_path(&candidate);
    match fs::canonicalize(&candidate) {
        Ok(canonical) => {
            if canonical.starts_with(&canonical_root) {
                Ok(canonical)
            } else {
                Err(outside())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut existing = candidate;
            let mut missing = Vec::new();
            loop {
                match fs::canonicalize(&existing) {
                    Ok(canonical) => {
                        if !canonical.starts_with(&canonical_root) {
                            return Err(outside());
                        }
                        let mut resolved = canonical;
                        for component in missing.iter().rev() {
                            resolved.push(component);
                        }
                        return Ok(resolved);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        let Some(name) = existing.file_name() else {
                            return Err(outside());
                        };
                        missing.push(name.to_os_string());
                        if !existing.pop() {
                            return Err(outside());
                        }
                    }
                    Err(err) => {
                        return Err(format!("failed to resolve {label} `{display}`: {err}"));
                    }
                }
            }
        }
        Err(err) => Err(format!("failed to resolve {label} `{display}`: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_dirs_and_empty() {
        let base = std::env::temp_dir().join(format!("suzi-run-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("b.http"), "GET https://x/b\n").unwrap();
        fs::write(base.join("a.http"), "GET https://x/a\n").unwrap();
        fs::write(base.join("sub/c.http"), "GET https://x/c\n").unwrap();
        fs::write(base.join("ignored.txt"), "GET https://x/d\n").unwrap();
        let files = collect_http_files(&base).unwrap();
        let displays: Vec<String> = files.iter().map(|p| normalize_display_path(p)).collect();
        let suffix: Vec<String> = displays
            .iter()
            .map(|d| d.rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(suffix, vec!["a.http", "b.http", "c.http"]);
        let empty = base.join("empty");
        fs::create_dir_all(&empty).unwrap();
        let err = collect_http_files(&empty).unwrap_err();
        assert!(err.to_string().contains("no .http files found"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_files_and_empty_dir_error() {
        collect_dirs_and_empty();
    }

    #[test]
    #[cfg(unix)]
    fn collect_dedupes_symlink_aliases_by_canonical_path() {
        use std::os::unix::fs::symlink;

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("suzi-run-dedupe-test-{pid}"));
        let outside = std::env::temp_dir().join(format!("suzi-run-dedupe-outside-{pid}"));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(base.join("a.http"), "GET https://x/a\n").unwrap();
        fs::write(outside.join("target.http"), "GET https://x/ext\n").unwrap();
        symlink(base.join("a.http"), base.join("link.http")).unwrap();

        let suffixes = |files: &[PathBuf]| -> Vec<String> {
            files
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect()
        };

        let files = collect_http_files(&base).unwrap();
        assert_eq!(suffixes(&files), vec!["a.http"]);

        fs::write(base.join("b.http"), "GET https://x/b\n").unwrap();
        symlink(base.join("a.http"), base.join("0-alias.http")).unwrap();
        symlink(outside.join("target.http"), base.join("ext-a.http")).unwrap();
        symlink(outside.join("target.http"), base.join("ext-b.http")).unwrap();
        let files = collect_http_files(&base).unwrap();
        assert_eq!(
            suffixes(&files),
            vec!["0-alias.http", "b.http", "ext-a.http"]
        );

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }
}

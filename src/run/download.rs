//! `@download` destinations and staged writes.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::discovery::{confine_path_to_root, lexical_normalize_path, normalize_display_path};
use super::fixtures::{create_private_file, preserve_restrictive_mode, random_temp_suffix};
use super::results::MAX_IN_MEMORY_BODY_BYTES;
use super::transport::BodyReadError;

#[derive(Clone, Copy)]
pub(super) struct DownloadSpec<'a> {
    pub(super) root: &'a Path,
    pub(super) raw_path: &'a str,
    pub(super) confine: bool,
}

pub(super) enum DownloadOutcome {
    Staged(StagedDownload),
    Failed(String),
}

enum DownloadSink {
    Active(StagedDownload),
    Failed(String),
}

pub(super) fn read_download_body(
    response: &mut reqwest::blocking::Response,
    download: DownloadSpec<'_>,
    record: bool,
) -> Result<(Vec<u8>, usize, DownloadOutcome), BodyReadError> {
    let mut prefix = Vec::new();
    let mut total = 0usize;
    let mut sink = match prepare_download(download.root, download.raw_path, download.confine) {
        Ok(staged) => DownloadSink::Active(staged),
        Err(err) => DownloadSink::Failed(err),
    };
    let mut chunk = [0u8; 8192];
    loop {
        let n = match response.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => return Err(BodyReadError::Io(err)),
        };
        if record && total.saturating_add(n) > MAX_IN_MEMORY_BODY_BYTES {
            return Err(BodyReadError::TooLarge);
        }
        total = total.saturating_add(n);
        let keep = n.min(MAX_IN_MEMORY_BODY_BYTES.saturating_sub(prefix.len()));
        prefix.extend_from_slice(&chunk[..keep]);
        let write_error = match &mut sink {
            DownloadSink::Active(staged) => staged.write_all(&chunk[..n]).err(),
            DownloadSink::Failed(_) => None,
        };
        if let Some(err) = write_error {
            let failed = std::mem::replace(&mut sink, DownloadSink::Failed(err));
            drop(failed);
        }
    }
    let outcome = match sink {
        DownloadSink::Active(staged) => DownloadOutcome::Staged(staged),
        DownloadSink::Failed(err) => DownloadOutcome::Failed(err),
    };
    Ok((prefix, total, outcome))
}

pub(super) struct StagedDownload {
    destination: PathBuf,
    temp: PathBuf,
    display: String,
    file: Option<fs::File>,
    committed: bool,
}

impl StagedDownload {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.file
            .as_mut()
            .expect("staged download file is open")
            .write_all(bytes)
            .map_err(|err| format!("failed to write download `{}`: {err}", self.display))
    }

    pub(super) fn finish(mut self) -> Result<(), String> {
        if let Some(file) = self.file.take() {
            file.sync_all()
                .map_err(|err| format!("failed to write download `{}`: {err}", self.display))?;
        }
        preserve_restrictive_mode(&self.temp, &self.destination)
            .map_err(|err| format!("failed to write download `{}`: {err}", self.display))?;
        if let Err(err) = fs::rename(&self.temp, &self.destination) {
            return Err(format!(
                "failed to replace download `{}`: {err}",
                self.display
            ));
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagedDownload {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.file.take();
            let _ = fs::remove_file(&self.temp);
        }
    }
}

pub(super) fn resolved_path_key(path: &Path) -> std::io::Result<PathBuf> {
    let mut existing = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(mut resolved) => {
                for component in missing.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name() else {
                    return Err(err);
                };
                missing.push(name.to_os_string());
                if !existing.pop() {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

pub(super) fn download_destination(
    root: &Path,
    raw_path: &str,
    confine: bool,
) -> Result<PathBuf, String> {
    let display = normalize_display_path(Path::new(raw_path));
    if confine {
        let confined = confine_path_to_root(root, Path::new(raw_path), "download destination")
            .map_err(|err| format!("failed to download `{display}`: {err}"))?;
        let canonical_root = fs::canonicalize(root).map_err(|err| {
            format!("failed to download `{display}`: failed to resolve server root: {err}")
        })?;
        if confined == canonical_root
            || !confined
                .parent()
                .is_some_and(|parent| parent.starts_with(&canonical_root))
        {
            return Err(format!(
                "failed to download `{display}`: download destination must be inside the server root"
            ));
        }
        Ok(confined)
    } else {
        let path = Path::new(raw_path);
        let destination = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        Ok(lexical_normalize_path(&destination))
    }
}

fn prepare_download(root: &Path, raw_path: &str, confine: bool) -> Result<StagedDownload, String> {
    let display = normalize_display_path(Path::new(raw_path));
    let destination = download_destination(root, raw_path, confine)?;
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&parent)
        .map_err(|err| format!("failed to create directory for download `{display}`: {err}"))?;
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("download");
    let suffix = random_temp_suffix()
        .map_err(|err| format!("failed to name temporary file for download `{display}`: {err}"))?;
    let temp = parent.join(format!(".{file_name}.{}.{suffix}.tmp", std::process::id()));
    let file = match create_private_file(&temp) {
        Ok(file) => file,
        Err(err) => {
            let _ = fs::remove_file(&temp);
            return Err(format!("failed to write download `{display}`: {err}"));
        }
    };
    Ok(StagedDownload {
        destination,
        temp,
        display,
        file: Some(file),
        committed: false,
    })
}

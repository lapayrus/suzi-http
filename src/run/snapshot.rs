//! `# @snapshot`: compare a response with a redacted copy saved next to its `.http` file.
//!
//! Comparison uses the real response and only the saved copy is redacted, so whether it passes does
//! not depend on which values a run knows. Known values matter only for what is written or shown,
//! which happens after the last request, when all of them are known.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use jsonpath_rust::JsonPath;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::discovery::{confine_path_to_root, normalize_display_path};
use super::fixtures::{preserve_restrictive_mode, random_temp_suffix};
use super::options::RunOptions;
use super::results::{AssertionResult, RequestResult, ResponseResult};
use super::stream::sanitize_stream_body;
use crate::parser::{JsonType, Request, RequestFile, SnapshotDirective};
use crate::redact::{
    Findings, Location, PathStep, Redactor, partial_json_contextual, redact_contextual_text,
};

const FORMAT_VERSION: u64 = 1;
/// Largest response body and largest snapshot file.
const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;
const MAX_DIFF_LINES: usize = 20;
const MAX_VALUE_CHARS: usize = 100;
const MAX_KEY_CHARS: usize = 40;
const MAX_SLUG_BYTES: usize = 60;
/// What the redactor writes. In a saved string it matches one or more characters.
const MARK: &str = "***";
const IGNORED: &str = "<ignored>";

/// Whether the response fails its snapshot, for `--fail-fast`. [`finish`] reports the reason.
pub(super) fn fails(
    options: &RunOptions,
    file: &RequestFile,
    request: &Request,
    result: &RequestResult,
) -> bool {
    let (Some(directive), Some(response)) = (&request.directives.snapshot, &result.response) else {
        return false;
    };
    !options.update_snapshots
        && !load(options, file, request, result.row).is_ok_and(|(_, saved)| {
            saved.is_some_and(|text| {
                Saved::parse(&text)
                    .and_then(|saved| Ok(saved.matches(&Actual::new(response)?, directive)))
                    .unwrap_or(false)
            })
        })
}

/// Add the snapshot assertion to every result that has a response, writing files only with
/// `update_snapshots`. Returns a notice for each file written.
pub(super) fn finish(
    options: &RunOptions,
    files: &[RequestFile],
    known_values: &Findings,
    results: &mut [RequestResult],
) -> Vec<String> {
    let mut notices = Vec::new();
    let mut hider = None;
    let requests = files
        .iter()
        .flat_map(|file| file.requests.iter().map(move |request| (file, request)))
        // A `--data` run repeats the selection for every row.
        .cycle();
    for ((file, request), result) in requests.zip(results) {
        let (Some(directive), Some(response)) = (&request.directives.snapshot, &result.response)
        else {
            continue;
        };
        let hider = hider.get_or_insert_with(|| Hider::new(known_values));
        let outcome = if !options.update_snapshots {
            check(
                options, file, request, result.row, response, directive, hider,
            )
        } else if result.passed() {
            update(
                options,
                file,
                request,
                result.row,
                response,
                directive,
                hider,
                &mut notices,
            )
        } else {
            Err("snapshot not updated: the request failed another check".to_string())
        };
        result.assertions.push(AssertionResult {
            expr: "snapshot".to_string(),
            passed: outcome.is_ok(),
            actual: outcome.unwrap_or_else(|reason| reason),
            expected: None,
        });
    }
    notices
}

fn check(
    options: &RunOptions,
    file: &RequestFile,
    request: &Request,
    row: Option<usize>,
    response: &ResponseResult,
    directive: &SnapshotDirective,
    hider: &Hider<'_>,
) -> Result<String, String> {
    let (place, saved) = load(options, file, request, row)?;
    let actual = Actual::new(response)?;
    let Some(saved) = saved else {
        return Err(format!(
            "no snapshot at `{}`; check the response, then create it with --update-snapshots",
            place.display
        ));
    };
    let saved = Saved::parse(&saved).map_err(|reason| {
        format!(
            "invalid snapshot `{}`: {reason}; rewrite it with --update-snapshots",
            place.display
        )
    })?;
    if saved.matches(&actual, directive) {
        return Ok("match".to_string());
    }
    hider.require_hideable(&actual, response)?;
    let (total, mut lines) = saved.diff(&actual, directive, hider);
    if total > lines.len() {
        lines.push(format!("... and {} more", total - lines.len()));
    }
    Err(format!(
        "{total} difference{} from `{}`:\n    {}",
        if total == 1 { "" } else { "s" },
        place.display,
        lines.join("\n    ")
    ))
}

#[allow(clippy::too_many_arguments)]
fn update(
    options: &RunOptions,
    file: &RequestFile,
    request: &Request,
    row: Option<usize>,
    response: &ResponseResult,
    directive: &SnapshotDirective,
    hider: &Hider<'_>,
    notices: &mut Vec<String>,
) -> Result<String, String> {
    let (place, saved) = load(options, file, request, row)?;
    let actual = Actual::new(response)?;
    hider.require_hideable(&actual, response)?;
    let text = render(&actual, directive, hider)?;
    let verb = match saved {
        Some(saved) if saved == text => return Ok("unchanged".to_string()),
        Some(_) => "updated",
        None => "created",
    };
    write(&place, &text)
        .map_err(|err| format!("failed to write snapshot `{}`: {err}", place.display))?;
    notices.push(format!("snapshot {verb}: `{}`", place.display));
    Ok(verb.to_string())
}

struct Place {
    dir: PathBuf,
    path: PathBuf,
    display: String,
}

/// `<file>.http.snapshots/<request>.json`, or `<request>@row-<N>.json` in a `--data` run, next to the `.http` file.
fn place(
    options: &RunOptions,
    file: &RequestFile,
    request: &Request,
    row: Option<usize>,
) -> Result<Place, String> {
    if options.inline_source.is_some() {
        return Err(
            "@snapshot needs a .http file to keep the snapshot next to; inline source has none"
                .to_string(),
        );
    }
    let shown = Path::new(&file.path);
    let file_name = shown
        .file_name()
        .ok_or_else(|| "the .http file has no name".to_string())?;
    let dir_name = format!("{}.snapshots", file_name.to_string_lossy());
    let snapshot_name = snapshot_file_name(&request.name, row);
    let base = if options.confine_paths_to_root {
        confine_path_to_root(&options.root, &file.base_dir, "snapshot directory")?
    } else {
        file.base_dir.clone()
    };
    let dir = base.join(&dir_name);
    Ok(Place {
        path: dir.join(&snapshot_name),
        dir,
        display: normalize_display_path(&shown.with_file_name(dir_name).join(snapshot_name)),
    })
}

/// The request name if it is a plain lowercase file name, else a readable form of it plus a hash,
/// so that different names never share a file, also where file names ignore case.
fn snapshot_file_name(name: &str, row: Option<usize>) -> String {
    // A request name never puts `@` in the file name, so rows cannot collide with other requests.
    let row = row.map_or_else(String::new, |row| format!("@row-{row}"));
    let mut slug = String::new();
    for ch in name.chars() {
        let ch = ch.to_ascii_lowercase();
        let plain = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-');
        if plain {
            slug.push(ch);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= MAX_SLUG_BYTES {
            break;
        }
    }
    let slug = slug.trim_matches(['.', '-']);
    let device = slug.split('.').next().unwrap_or("");
    let reserved = matches!(device, "con" | "prn" | "aux" | "nul")
        || (device.len() == 4 && (device.starts_with("com") || device.starts_with("lpt")));
    if slug == name && !slug.is_empty() && !reserved {
        return format!("{slug}{row}.json");
    }
    let hash: String = Sha256::digest(name.as_bytes())
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let slug = if slug.is_empty() { "request" } else { slug };
    format!("{slug}-{hash}{row}.json")
}

/// Where the snapshot belongs and its text, if there is one. Symlinks are refused.
fn load(
    options: &RunOptions,
    file: &RequestFile,
    request: &Request,
    row: Option<usize>,
) -> Result<(Place, Option<String>), String> {
    let place = place(options, file, request, row)?;
    let text = read(&place)?;
    Ok((place, text))
}

fn read(place: &Place) -> Result<Option<String>, String> {
    let failed = |reason: &dyn std::fmt::Display| {
        format!("cannot use snapshot `{}`: {reason}", place.display)
    };
    for (path, want_dir) in [(&place.dir, true), (&place.path, false)] {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(failed(&err)),
        };
        if meta.file_type().is_symlink() {
            return Err(failed(&"symlinks are not allowed"));
        }
        if want_dir && !meta.is_dir() {
            return Err(failed(&"its parent is not a directory"));
        }
        if !want_dir && !meta.is_file() {
            return Err(failed(&"it is not a regular file"));
        }
        if !want_dir && meta.len() > MAX_SNAPSHOT_BYTES as u64 {
            return Err(failed(&format!("it is over {MAX_SNAPSHOT_BYTES} bytes")));
        }
    }
    // Invalid UTF-8 is reported as an invalid snapshot, which an update can replace.
    let bytes = fs::read(&place.path).map_err(|err| failed(&err))?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// Replace the snapshot atomically. [`load`] has already refused symlinks.
fn write(place: &Place, text: &str) -> std::io::Result<()> {
    match fs::create_dir(&place.dir) {
        Err(err) if err.kind() != ErrorKind::AlreadyExists => return Err(err),
        _ => {}
    }
    let name = place.path.file_name().unwrap_or_default().to_string_lossy();
    let temp = place.dir.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        random_temp_suffix()?
    ));
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        preserve_restrictive_mode(&temp, &place.path)?;
        fs::rename(&temp, &place.path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

enum Body<'a> {
    Json(Value),
    Text(&'a str),
}

struct Actual<'a> {
    status: u16,
    body: Body<'a>,
}

impl<'a> Actual<'a> {
    fn new(response: &'a ResponseResult) -> Result<Self, String> {
        let text = response.body.as_str();
        if text.len() > MAX_SNAPSHOT_BYTES {
            return Err(format!(
                "response body is {} bytes; snapshots hold at most {MAX_SNAPSHOT_BYTES}",
                text.len()
            ));
        }
        let body = match serde_json::from_str(text) {
            Ok(value) => Body::Json(value),
            Err(_) if text.contains(['\0', '\u{fffd}']) => {
                return Err("response body is binary; snapshots hold JSON or text".to_string());
            }
            Err(_) => Body::Text(text),
        };
        Ok(Self {
            status: response.status,
            body,
        })
    }
}

fn render(
    actual: &Actual<'_>,
    directive: &SnapshotDirective,
    hider: &Hider<'_>,
) -> Result<String, String> {
    let (kind, body) = match &actual.body {
        Body::Json(value) => (
            "json",
            hider.hide(value, &ignored_nodes(directive, [value])),
        ),
        // Redacted before splitting, so a value that spans lines is still found.
        Body::Text(text) => (
            "text",
            json!(hider.hide_text(text).split('\n').collect::<Vec<_>>()),
        ),
    };
    let mut text = String::from("{\n");
    // Written by hand to keep the body last whatever order serde_json keeps keys in.
    text.push_str(&format!("  \"suzi_snapshot\": {FORMAT_VERSION},\n"));
    text.push_str(&format!("  \"status\": {},\n", actual.status));
    let body = serde_json::to_string_pretty(&body)
        .map_err(|err| format!("failed to serialize the snapshot: {err}"))?;
    text.push_str(&format!(
        "  \"{kind}\": {}\n}}\n",
        body.replace('\n', "\n  ")
    ));
    if text.len() > MAX_SNAPSHOT_BYTES {
        return Err(format!(
            "snapshot would be {} bytes; the limit is {MAX_SNAPSHOT_BYTES}",
            text.len()
        ));
    }
    Ok(text)
}

struct Saved {
    status: u64,
    body: SavedBody,
}

enum SavedBody {
    Json(Value),
    Text(String),
}

impl Saved {
    fn parse(text: &str) -> Result<Self, String> {
        let mut value: Value =
            serde_json::from_str(text).map_err(|_| "it is not valid JSON".to_string())?;
        if value["suzi_snapshot"] != json!(FORMAT_VERSION) {
            return Err("unknown format version".to_string());
        }
        let status = value["status"]
            .as_u64()
            .ok_or_else(|| "it has no status".to_string())?;
        let body = if let Some(body) = value.get_mut("json") {
            SavedBody::Json(body.take())
        } else {
            let lines: Option<Vec<&str>> = value["text"]
                .as_array()
                .and_then(|lines| lines.iter().map(Value::as_str).collect());
            SavedBody::Text(
                lines
                    .ok_or_else(|| "it has no body".to_string())?
                    .join("\n"),
            )
        };
        Ok(Self { status, body })
    }

    fn matches(&self, actual: &Actual<'_>, directive: &SnapshotDirective) -> bool {
        self.status == u64::from(actual.status)
            && match (&self.body, &actual.body) {
                (SavedBody::Json(saved), Body::Json(actual)) => {
                    let mut same = true;
                    let ignored = ignored_nodes(directive, [saved, actual]);
                    compare(
                        saved,
                        actual,
                        &ignored,
                        &mut Vec::new(),
                        false,
                        &mut |_, _, _| {
                            same = false;
                        },
                    );
                    same
                }
                (SavedBody::Text(saved), Body::Text(actual)) => matches_saved(saved, actual),
                _ => false,
            }
    }

    /// The number of differences and a redacted line for each of the first ones.
    fn diff(
        &self,
        actual: &Actual<'_>,
        directive: &SnapshotDirective,
        hider: &Hider<'_>,
    ) -> (usize, Vec<String>) {
        let mut total = 0;
        let mut lines = Vec::new();
        let mut add = |line: &dyn Fn() -> String| {
            total += 1;
            if total <= MAX_DIFF_LINES {
                lines.push(line());
            }
        };
        if self.status != u64::from(actual.status) {
            add(&|| format!("~ status: {} -> {}", self.status, actual.status));
        }
        match (&self.body, &actual.body) {
            (SavedBody::Json(saved), Body::Json(actual)) => {
                let ignored = ignored_nodes(directive, [saved, actual]);
                let show = |value: &Value, steps: &[Step<'_>], saved_marked: bool| {
                    clip(
                        &hider
                            .hide_with_path(value, &ignored, steps, saved_marked)
                            .to_string(),
                    )
                };
                compare(
                    saved,
                    actual,
                    &ignored,
                    &mut Vec::new(),
                    false,
                    &mut |steps, change, saved_marked| {
                        add(&|| {
                            let path = hider.show_path(steps);
                            match change {
                                Change::Changed(saved, actual) => {
                                    let (saved, actual) = (
                                        show(saved, steps, saved_marked),
                                        show(actual, steps, false),
                                    );
                                    let note = if saved == actual {
                                        " (the difference is hidden)"
                                    } else {
                                        ""
                                    };
                                    format!("~ {path}: {saved} -> {actual}{note}")
                                }
                                Change::Removed(saved) => {
                                    format!("- {path}: {}", show(saved, steps, saved_marked))
                                }
                                Change::Added(actual) => {
                                    format!("+ {path}: {}", show(actual, steps, false))
                                }
                            }
                        });
                    },
                );
            }
            (SavedBody::Text(saved), Body::Text(actual)) if !matches_saved(saved, actual) => {
                let saved = hider.hide_text(saved);
                let actual = hider.hide_text(actual);
                diff_lines(&saved, &actual, &mut add);
            }
            (SavedBody::Text(_), Body::Text(_)) => {}
            (SavedBody::Json(_), Body::Text(_)) => add(&|| "~ body: JSON -> text".to_string()),
            (SavedBody::Text(_), Body::Json(_)) => add(&|| "~ body: text -> JSON".to_string()),
        }
        (total, lines)
    }
}

/// Report the lines between the common start and the common end.
fn diff_lines(saved: &str, actual: &str, add: &mut dyn FnMut(&dyn Fn() -> String)) {
    let saved: Vec<&str> = saved.split('\n').collect();
    let actual: Vec<&str> = actual.split('\n').collect();
    let same = |(saved, actual): &(&&str, &&str)| matches_saved(saved, actual);
    let start = saved.iter().zip(&actual).take_while(same).count();
    let (saved, actual) = (&saved[start..], &actual[start..]);
    let end = saved
        .iter()
        .rev()
        .zip(actual.iter().rev())
        .take_while(same)
        .count();
    let (saved, actual) = (&saved[..saved.len() - end], &actual[..actual.len() - end]);
    if saved.is_empty() && actual.is_empty() {
        add(&|| "~ body: the difference is hidden".to_string());
    }
    // Paired, so that a long removal does not push every added line past the limit.
    for index in 0..saved.len().max(actual.len()) {
        let number = start + index + 1;
        if let Some(line) = saved.get(index) {
            add(&|| format!("- line {number}: {}", clip(line)));
        }
        if let Some(line) = actual.get(index) {
            add(&|| format!("+ line {number}: {}", clip(line)));
        }
    }
}

enum Step<'a> {
    Key(&'a str),
    Index(usize),
}

enum Change<'a> {
    Changed(&'a Value, &'a Value),
    Removed(&'a Value),
    Added(&'a Value),
}

/// Nodes the directive's paths select in any of the documents, by address.
fn ignored_nodes<'a>(
    directive: &SnapshotDirective,
    documents: impl IntoIterator<Item = &'a Value>,
) -> HashSet<*const Value> {
    documents
        .into_iter()
        .flat_map(|document| {
            directive
                .ignore
                .iter()
                .filter_map(|path| document.query(path).ok())
        })
        .flatten()
        .map(std::ptr::from_ref)
        .collect()
}

/// Report every difference between a saved document and a real one. An ignored field must still
/// exist, and a hidden value must keep its type.
fn compare<'a>(
    saved: &'a Value,
    actual: &'a Value,
    ignored: &HashSet<*const Value>,
    path: &mut Vec<Step<'a>>,
    saved_marked: bool,
    report: &mut dyn FnMut(&[Step<'a>], Change<'a>, bool),
) {
    if ignored.contains(&std::ptr::from_ref(saved)) || ignored.contains(&std::ptr::from_ref(actual))
    {
        return;
    }
    match (saved, actual) {
        (Value::Object(saved), Value::Object(actual)) => {
            let mut rest: BTreeMap<&str, &Value> = actual
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect();
            let mut unpaired = Vec::new();
            for (key, value) in sorted(saved) {
                match rest.remove(key) {
                    Some(actual) => {
                        path.push(Step::Key(key));
                        let marked = saved_marked || key.contains(MARK);
                        compare(value, actual, ignored, path, marked, report);
                        path.pop();
                    }
                    None => unpaired.push((key, value)),
                }
            }
            for (key, value) in unpaired {
                let pattern = without_counter(key);
                let found = if pattern.contains(MARK) {
                    rest.keys()
                        .copied()
                        .find(|actual| {
                            crate::redact::is_sensitive_key(actual)
                                && matches_saved(pattern, actual)
                        })
                        .or_else(|| {
                            rest.keys()
                                .copied()
                                .find(|actual| matches_saved(pattern, actual))
                        })
                } else {
                    None
                };
                let marked = saved_marked || key.contains(MARK);
                match found.and_then(|found| rest.remove(found).map(|actual| (found, actual))) {
                    Some((actual_key, actual)) => {
                        path.push(Step::Key(actual_key));
                        compare(value, actual, ignored, path, marked, report);
                        path.pop();
                    }
                    None => {
                        path.push(Step::Key(key));
                        report(path, Change::Removed(value), marked);
                        path.pop();
                    }
                }
            }
            for (key, value) in rest {
                path.push(Step::Key(key));
                report(path, Change::Added(value), saved_marked);
                path.pop();
            }
        }
        (Value::Array(saved), Value::Array(actual)) => {
            for index in 0..saved.len().max(actual.len()) {
                path.push(Step::Index(index));
                match (saved.get(index), actual.get(index)) {
                    (Some(saved), Some(actual)) => {
                        compare(saved, actual, ignored, path, saved_marked, report)
                    }
                    (Some(saved), None) => report(path, Change::Removed(saved), saved_marked),
                    (None, Some(actual)) => report(path, Change::Added(actual), saved_marked),
                    (None, None) => {}
                }
                path.pop();
            }
        }
        _ => {
            let same = match (saved, actual) {
                (Value::String(saved), Value::String(actual)) => matches_saved(saved, actual),
                (Value::String(saved), _) => *saved == hidden_marker(actual),
                (Value::Number(saved), Value::Number(actual)) => {
                    // A float can change in its last digit when written and read back once.
                    saved == actual
                        || serde_json::from_str::<Value>(&actual.to_string())
                            .is_ok_and(|actual| actual.as_number() == Some(saved))
                }
                _ => saved == actual,
            };
            if !same {
                report(path, Change::Changed(saved, actual), saved_marked);
            }
        }
    }
}

fn sorted(map: &Map<String, Value>) -> BTreeMap<&str, &Value> {
    map.iter()
        .map(|(key, value)| (key.as_str(), value))
        .collect()
}

/// Whether `actual` is `saved` with each `***` standing for at least one character.
fn matches_saved(saved: &str, actual: &str) -> bool {
    let mut parts = saved.split(MARK);
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = actual.strip_prefix(first) else {
        return false;
    };
    let mut parts = parts.peekable();
    if parts.peek().is_none() {
        return rest.is_empty();
    }
    while let Some(part) = parts.next() {
        let Some(hidden) = rest.chars().next() else {
            return false;
        };
        rest = &rest[hidden.len_utf8()..];
        if parts.peek().is_none() {
            return rest.ends_with(part);
        }
        match rest.find(part) {
            Some(found) => rest = &rest[found + part.len()..],
            None => return false,
        }
    }
    true
}

/// Marker for a hidden value that is not a string. It keeps the type.
fn hidden_marker(value: &Value) -> String {
    format!("<redacted {}>", JsonType::of(value).as_str())
}

/// Keys that look the same once redacted are saved as `***`, `***#2`, and so on.
fn without_counter(key: &str) -> &str {
    match key.rsplit_once('#') {
        Some((base, count))
            if base.contains(MARK)
                && !count.is_empty()
                && count.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            base
        }
        _ => key,
    }
}

/// Hides known values in JSON without breaking its structure.
struct Hider<'a> {
    known_values: &'a Findings,
    contextual_paths: BTreeSet<Vec<PathStep>>,
    redactor: Redactor,
    /// Known values that are whole JSON objects or arrays, such as a captured object.
    composites: Vec<Value>,
}

impl<'a> Hider<'a> {
    fn new(known_values: &'a Findings) -> Self {
        // A regex can capture `1.50`, which is written back as `1.5`.
        let respelled_numbers = known_values.iter().filter_map(|value| {
            let number: serde_json::Number = serde_json::from_str(value).ok()?;
            Some(number.to_string())
        });
        let contextual_paths = known_values
            .contextual()
            .iter()
            .filter_map(|finding| match &finding.location {
                Location::Json(path) => Some(path.clone()),
                Location::Header(_) => None,
            })
            .collect();
        Self {
            known_values,
            contextual_paths,
            redactor: Redactor::new(known_values.iter().cloned().chain(respelled_numbers)),
            composites: known_values
                .iter()
                .filter_map(|value| parse_composite(value))
                .collect(),
        }
    }

    fn hide(&self, value: &Value, ignored: &HashSet<*const Value>) -> Value {
        let mut path = Vec::new();
        self.hide_at(value, ignored, &mut path, false)
    }

    fn hide_with_path(
        &self,
        value: &Value,
        ignored: &HashSet<*const Value>,
        steps: &[Step<'_>],
        saved_marked: bool,
    ) -> Value {
        let mut path: Vec<PathStep> = steps
            .iter()
            .map(|step| match step {
                Step::Key(key) => PathStep::Key((*key).to_string()),
                Step::Index(index) => PathStep::Index(*index),
            })
            .collect();
        self.hide_at(value, ignored, &mut path, saved_marked)
    }

    fn hide_at(
        &self,
        value: &Value,
        ignored: &HashSet<*const Value>,
        path: &mut Vec<PathStep>,
        marks_sensitive: bool,
    ) -> Value {
        if ignored.contains(&std::ptr::from_ref(value)) {
            return json!(IGNORED);
        }
        let exact = self.contextual_paths.contains(path);
        let fallback = sensitive_fallback(path, marks_sensitive);
        match value {
            Value::String(text) => {
                if exact || fallback {
                    json!("***")
                } else {
                    json!(self.redactor.redact(text))
                }
            }
            Value::Number(_) if exact || fallback => json!(hidden_marker(value)),
            Value::Object(_) | Value::Array(_) if self.composites.contains(value) => {
                json!(hidden_marker(value))
            }
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    path.push(PathStep::Index(index));
                    let hidden = self.hide_at(item, ignored, path, marks_sensitive);
                    path.pop();
                    hidden
                })
                .collect(),
            Value::Object(fields) => {
                let mut hidden = Map::new();
                let mut repeats: HashMap<String, usize> = HashMap::new();
                for (key, value) in sorted(fields) {
                    let base = self.redactor.redact(key);
                    let mut key = base.clone();
                    while hidden.contains_key(&key) {
                        let count = repeats.entry(base.clone()).or_insert(1);
                        *count += 1;
                        key = format!("{base}#{count}");
                    }
                    path.push(PathStep::Key(key.to_string()));
                    let hidden_value = self.hide_at(value, ignored, path, marks_sensitive);
                    path.pop();
                    hidden.insert(key, hidden_value);
                }
                Value::Object(hidden)
            }
            scalar => {
                let text = scalar.to_string();
                if self.redactor.redact(&text) == text {
                    scalar.clone()
                } else {
                    json!(hidden_marker(scalar))
                }
            }
        }
    }

    fn hide_text(&self, text: &str) -> String {
        let mut findings = self.known_values.contextual().to_vec();
        findings.extend(partial_json_contextual(text));
        let (text, stream_findings) =
            sanitize_stream_body(text, "text/event-stream", self.known_values.rules());
        findings.extend(stream_findings);
        let (text, stream_findings) =
            sanitize_stream_body(&text, "application/x-ndjson", self.known_values.rules());
        findings.extend(stream_findings);
        let text = redact_contextual_text(&text, &findings);
        self.redactor.redact(&text)
    }

    /// Refuse to write or show a body where a known value covers several JSON fields, such as a
    /// regex capture of `1,"b":2`: it cannot be recognized once the body is taken apart.
    fn require_hideable(
        &self,
        actual: &Actual<'_>,
        response: &ResponseResult,
    ) -> Result<(), String> {
        let Body::Json(json) = &actual.body else {
            return Ok(());
        };
        let spans_fields = self.known_values.iter().any(|value| {
            let value = value.trim();
            value.contains(['{', '}', '[', ']', '"', ',', ':'])
                && response.body.contains(value)
                && parse_composite(value).is_none()
                && !any_text_contains(json, value)
        });
        if spans_fields {
            return Err(
                "a captured or secret value covers several JSON fields of the response, so a snapshot cannot hide it; capture a single field instead"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn show_path(&self, path: &[Step<'_>]) -> String {
        let mut shown = String::from("$");
        for step in path {
            match step {
                Step::Index(index) => shown.push_str(&format!("[{index}]")),
                Step::Key(key) => {
                    let key = clip_to(&self.redactor.redact(key), MAX_KEY_CHARS);
                    if crate::parser::is_valid_ident(&key) {
                        shown.push_str(&format!(".{key}"));
                    } else {
                        shown.push_str(&format!("['{}']", key.escape_debug()));
                    }
                }
            }
        }
        clip_to(&shown, 2 * MAX_VALUE_CHARS)
    }
}

fn sensitive_fallback(path: &[PathStep], marks_sensitive: bool) -> bool {
    let Some(index) = path
        .iter()
        .rposition(|step| matches!(step, PathStep::Key(_)))
    else {
        return false;
    };
    let PathStep::Key(key) = &path[index] else {
        return false;
    };
    if !crate::redact::is_sensitive_key(key) && !(marks_sensitive && key.contains(MARK)) {
        return false;
    }
    let trailing = &path[index + 1..];
    trailing.is_empty() || (trailing.len() == 1 && matches!(trailing[0], PathStep::Index(_)))
}

fn parse_composite(text: &str) -> Option<Value> {
    if !text.trim_start().starts_with(['{', '[']) {
        return None;
    }
    serde_json::from_str(text).ok()
}

fn any_text_contains(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(text) => text.contains(needle),
        Value::Array(items) => items.iter().any(|item| any_text_contains(item, needle)),
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| key.contains(needle) || any_text_contains(value, needle)),
        _ => false,
    }
}

fn clip(text: &str) -> String {
    clip_to(text, MAX_VALUE_CHARS)
}

/// Shorten already redacted text.
fn clip_to(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directive(ignore: &[&str]) -> SnapshotDirective {
        SnapshotDirective {
            ignore: ignore.iter().map(|path| path.to_string()).collect(),
        }
    }

    fn response(body: &str) -> ResponseResult {
        ResponseResult {
            status: 200,
            headers: BTreeMap::new(),
            body: body.to_string(),
            download: None,
            stream: None,
            websocket: None,
            body_cut: false,
        }
    }

    fn known(values: &[&str]) -> Findings {
        Findings::from_values(values.iter().map(|value| value.to_string()))
    }

    fn save(body: &str, ignore: &[&str], values: &[&str]) -> String {
        let response = response(body);
        let known = known(values);
        let hider = Hider::new(&known);
        render(&Actual::new(&response).unwrap(), &directive(ignore), &hider).unwrap()
    }

    /// Differences between a saved text and a body, as shown when `values` are known.
    fn diff(saved: &str, body: &str, ignore: &[&str], values: &[&str]) -> Vec<String> {
        let response = response(body);
        let known = known(values);
        let (saved, actual) = (
            Saved::parse(saved).unwrap(),
            Actual::new(&response).unwrap(),
        );
        let (total, lines) = saved.diff(&actual, &directive(ignore), &Hider::new(&known));
        assert_eq!(total == 0, saved.matches(&actual, &directive(ignore)));
        lines
    }

    #[test]
    fn file_names_are_readable_safe_and_distinct() {
        assert_eq!(snapshot_file_name("get-user", None), "get-user.json");
        assert_eq!(
            snapshot_file_name("get-user", Some(3)),
            "get-user@row-3.json"
        );
        assert_eq!(
            snapshot_file_name("v1.users_list", None),
            "v1.users_list.json"
        );
        let long = "x".repeat(300);
        let names = [
            "Get user",
            "get user",
            "get/user",
            "get-user",
            "GET-USER",
            "api#1",
            "api#2",
            "..",
            "../../etc",
            "",
            "con",
            "nul.txt",
            "日本",
            "語",
            ".hidden",
            "-x",
            &long,
        ];
        let files: BTreeSet<String> = names
            .iter()
            .map(|name| snapshot_file_name(name, None))
            .collect();
        assert_eq!(files.len(), names.len(), "{files:?}");
        for file in &files {
            assert!(file.len() < 90 && file.is_ascii(), "{file}");
            assert!(!file.contains(['/', '\\', '#', ' ']), "{file}");
            assert!(!file.starts_with(['.', '-']), "{file}");
            assert_eq!(*file, file.to_lowercase());
        }
        assert!(!files.contains("con.json") && !files.contains("nul.txt.json"));
    }

    #[test]
    fn marks_stand_for_one_or_more_characters() {
        for (saved, actual, expected) in [
            ("abc", "abc", true),
            ("abc", "abcd", false),
            ("***", "x", true),
            ("***", "", false),
            ("a-***-b", "a-é-b", true),
            ("a-***-b", "a--b", false),
            ("a-***-b", "a-x-c", false),
            ("***:***", "u:p", true),
            ("***:***", "u:", false),
            ("******", "xy", true),
            ("******", "x", false),
            ("a***a", "a", false),
        ] {
            assert_eq!(matches_saved(saved, actual), expected, "{saved} {actual}");
        }
    }

    #[test]
    fn saved_text_is_sorted_stable_and_hides_every_type() {
        let saved = save(
            r#"{"z":1,"a":{"n":4242,"t":"id 4242","b":true,"o":{"k":"v"}},"4242":[]}"#,
            &["$.z"],
            &["4242", "true", r#"{"k":"v"}"#],
        );
        assert_eq!(
            saved,
            r#"{
  "suzi_snapshot": 1,
  "status": 200,
  "json": {
    "***": [],
    "a": {
      "b": "<redacted boolean>",
      "n": "<redacted number>",
      "o": "<redacted object>",
      "t": "id ***"
    },
    "z": "<ignored>"
  }
}
"#
        );
    }

    #[test]
    fn hidden_values_may_change_but_not_their_type_or_presence() {
        let saved = save(r#"{"id":4242,"t":"tok-aaaa"}"#, &[], &["4242", "tok-aaaa"]);
        let values = ["977", "tok-bbbb"];
        let changed = |body: &str| diff(&saved, body, &[], &values);
        assert!(changed(r#"{"t":"tok-bbbb","id":977}"#).is_empty());
        assert_eq!(
            changed(r#"{"id":"977","t":"tok-bbbb"}"#),
            [r#"~ $.id: "<redacted number>" -> "***""#]
        );
        assert_eq!(
            changed(r#"{"id":null,"t":""}"#),
            [
                r#"~ $.id: "<redacted number>" -> null"#,
                r#"~ $.t: "***" -> """#
            ]
        );
        assert_eq!(changed(r#"{"id":977}"#), [r#"- $.t: "***""#]);
        // A value that only happens to contain the known one matches in both directions.
        let saved = save(r#"{"page":"item 10"}"#, &[], &["1"]);
        assert!(diff(&saved, r#"{"page":"item 10"}"#, &[], &["7"]).is_empty());
        let saved = save(r#"{"page":"item 10"}"#, &[], &["7"]);
        assert!(diff(&saved, r#"{"page":"item 10"}"#, &[], &["1"]).is_empty());
    }

    #[test]
    fn a_captured_number_is_hidden_when_written_differently() {
        for (body, value) in [(r#"{"p":41.50}"#, "41.50"), (r#"{"p":7e3}"#, "7e3")] {
            let saved = save(body, &[], &[value]);
            assert!(saved.contains(r#""p": "<redacted number>""#), "{saved}");
        }
    }

    #[test]
    fn keys_that_look_the_same_once_hidden_are_all_kept() {
        let saved = save(
            r#"{"tok-aaaa":1,"tok-bbbb":1,"x":2}"#,
            &[],
            &["tok-aaaa", "tok-bbbb"],
        );
        assert!(saved.contains(r#""***#2": 1"#), "{saved}");
        let values = ["tok-cccc", "tok-dddd"];
        assert!(diff(&saved, r#"{"tok-cccc":1,"tok-dddd":1,"x":2}"#, &[], &values).is_empty());
        assert_eq!(
            diff(&saved, r#"{"tok-cccc":1,"x":2}"#, &[], &values),
            [r#"- $['***#2']: "<redacted number>""#]
        );
    }

    #[test]
    fn ignored_paths_skip_the_value_but_not_its_presence() {
        let ignore = ["$.items[*].at", "$.items[?(@.kind == 'tmp')].n"];
        let body = r#"{"items":[{"at":1,"n":1,"kind":"x"},{"at":2,"n":1,"kind":"tmp"}]}"#;
        let saved = save(body, &ignore, &[]);
        let same = r#"{"items":[{"at":"now","n":1,"kind":"x"},{"at":[],"n":9,"kind":"tmp"}]}"#;
        assert!(diff(&saved, same, &ignore, &[]).is_empty());
        let other = r#"{"items":[{"n":2,"kind":"x"},{"at":2,"n":1,"kind":"tmp"}]}"#;
        assert_eq!(
            diff(&saved, other, &ignore, &[]),
            ["~ $.items[0].n: 1 -> 2", r#"- $.items[0].at: "<ignored>""#]
        );
        // Paths added after the snapshot was saved apply to its old values too.
        assert!(diff(&save(body, &[], &[]), same, &ignore, &[]).is_empty());
    }

    #[test]
    fn numbers_survive_a_round_trip() {
        for number in [
            "1.0",
            "0.1",
            "1e300",
            "5e-324",
            "2.2250738585072011e-308",
            "18446744073709551615",
            "123456789012345678901234567890",
            "0.30000000000000004",
            "8.41e21",
            "9.5367431640625e-7",
        ] {
            let body = format!("[{number}]");
            assert!(
                diff(&save(&body, &[], &[]), &body, &[], &[]).is_empty(),
                "{number}"
            );
        }
        assert_eq!(
            diff(&save("[1]", &[], &[]), "[1.5]", &[], &[]),
            ["~ $[0]: 1 -> 1.5"]
        );
    }

    #[test]
    fn text_is_compared_by_line_and_values_may_span_lines() {
        let saved = save("a\nkey: one\ntwo\nb\nend\n", &[], &["one\ntwo"]);
        assert!(saved.contains("\"key: ***\",\n    \"b\""), "{saved}");
        assert!(diff(&saved, "a\nkey: 1\n2\n3\nb\nend\n", &[], &["1\n2\n3"]).is_empty());
        assert_eq!(
            diff(&saved, "a\nkey: hush\nc\nend\n", &[], &["hush"]),
            ["- line 3: b", "+ line 3: c"]
        );
        assert_eq!(diff(&saved, "{}", &[], &[]), ["~ body: text -> JSON"]);
        assert!(diff(&save("", &[], &[]), "", &[], &[]).is_empty());
    }

    #[test]
    fn diffs_are_bounded_and_hidden_before_they_are_cut() {
        let zeros = format!("[{}]", vec!["0"; 500].join(","));
        let ones = format!("[{}]", vec!["1"; 500].join(","));
        assert_eq!(
            diff(&save(&zeros, &[], &[]), &ones, &[], &[]).len(),
            MAX_DIFF_LINES
        );
        // The secret starts just before the cut, where a prefix of it would not be recognized.
        let secret = "dummy-secret-value-0123456789";
        let body = json!({"a": format!("{}{secret}", "x".repeat(MAX_VALUE_CHARS - 8))}).to_string();
        let lines = diff(&save(r#"{"a":1}"#, &[], &[]), &body, &[], &[secret]).join("\n");
        assert!(!lines.contains("dummy") && lines.len() < 300, "{lines}");
        let lines = diff(&save("x", &[], &[]), &body[5..], &[], &[secret]).join("\n");
        assert!(!lines.contains("dummy") && lines.len() < 300, "{lines}");
    }

    #[test]
    fn values_covering_several_fields_and_unsupported_bodies_are_refused() {
        let refused = |body: &str, value: &str| {
            let (response, known) = (response(body), known(&[value]));
            let actual = Actual::new(&response).unwrap();
            Hider::new(&known)
                .require_hideable(&actual, &response)
                .is_err()
        };
        let body = r#"{"a":1,"b":{"c":2},"t":"x:y"}"#;
        assert!(refused(body, r#"1,"b":{"#));
        assert!(refused(body, r#""x:y""#));
        assert!(!refused(body, r#"{"c":2}"#));
        assert!(!refused(body, "x:y"));
        assert!(!refused(body, "not,there"));
        assert!(Actual::new(&response("\u{fffd}PNG\0")).is_err());
        assert!(Actual::new(&response(&"x".repeat(MAX_SNAPSHOT_BYTES + 1))).is_err());
        assert!(Saved::parse("{}").is_err() && Saved::parse("<<<<").is_err());
    }
}

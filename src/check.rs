//! `suzi check` and MCP `validate`: every parse error and likely mistake in one pass, without
//! sending requests or opening the secret store.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use serde::Serialize;

use crate::errors::ErrorCode;
use crate::parser::{ParseReport, RequestSpan, directive_keyword, parse_all};
use crate::redact::Redactor;
use crate::run::{INLINE_FILE_NAME, confine_path_to_root, for_each_request_template};
use crate::vars::required_plain_refs;

const SECRET_ENV_PREFIX: &str = "SUZI_SECRET_";

/// A problem that makes `suzi run` refuse the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckError {
    pub code: ErrorCode,
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
    /// Syntax the line should have had, when the line is malformed.
    pub expected: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    UnassertedRequest,
    UndefinedVariable,
    DuplicateName,
    UnreadableEnvFile,
}

/// Something that runs but is probably a mistake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckWarning {
    pub code: WarningCode,
    pub file: String,
    pub line: Option<usize>,
    pub request: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    /// No errors; warnings do not count.
    pub ok: bool,
    pub files: usize,
    pub requests: usize,
    pub errors: Vec<CheckError>,
    pub warnings: Vec<CheckWarning>,
}

/// Check `(display path, filesystem path)` files in the order `suzi run` would run them. With
/// `confine`, config and env files outside `root` are not read.
pub fn check_files(files: &[(String, PathBuf)], root: &Path, confine: bool) -> CheckReport {
    let mut checker = Checker::new(root, confine);
    for (display, path) in files {
        match fs::read_to_string(path) {
            Ok(content) => {
                let base_dir = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                checker.check(display, base_dir, &content);
            }
            Err(err) => checker.report.errors.push(CheckError {
                code: ErrorCode::Io,
                file: display.clone(),
                line: None,
                message: format!("failed to read `{display}`: {err}"),
                expected: None,
            }),
        }
    }
    checker.finish(files.len())
}

/// Check inline `.http` source; relative file directives resolve from `root`.
pub fn check_source(content: &str, root: &Path, confine: bool) -> CheckReport {
    let mut checker = Checker::new(root, confine);
    checker.check(INLINE_FILE_NAME, root, content);
    checker.finish(1)
}

struct Checker {
    report: CheckReport,
    /// Variables from `suzi.toml` environments, env files, and captures of earlier requests.
    defined: BTreeSet<String>,
    /// Env files that could not be used, so variables may be defined there.
    unreadable: Vec<CheckWarning>,
    /// `suzi.toml` itself is broken, so what it defines is unknown.
    config_failed: bool,
    /// Secret values already at hand from the environment and env files, for redaction only.
    known_values: BTreeSet<String>,
}

impl Checker {
    fn new(root: &Path, confine: bool) -> Self {
        let mut checker = Self {
            report: CheckReport {
                ok: true,
                files: 0,
                requests: 0,
                errors: Vec::new(),
                warnings: Vec::new(),
            },
            defined: BTreeSet::new(),
            unreadable: Vec::new(),
            config_failed: false,
            known_values: std::env::vars_os()
                .filter_map(|(name, value)| {
                    name.to_str()?
                        .starts_with(SECRET_ENV_PREFIX)
                        .then_some(())?;
                    value.into_string().ok()
                })
                .collect(),
        };
        let sources = match crate::config::variable_sources(root, confine) {
            Ok(sources) => sources,
            Err(message) => {
                checker.config_failed = true;
                checker.report.errors.push(CheckError {
                    code: ErrorCode::Config,
                    file: crate::config::CONFIG_FILE.to_string(),
                    line: None,
                    message,
                    expected: None,
                });
                return checker;
            }
        };
        checker.defined = sources.names;
        for (path, display) in sources.env_files {
            match read_env_file(root, &path, &display, confine) {
                Ok(vars) => {
                    for (name, value) in vars {
                        if name.starts_with(SECRET_ENV_PREFIX) {
                            checker.known_values.insert(value);
                        }
                        checker.defined.insert(name);
                    }
                }
                Err(reason) => checker.unreadable.push(CheckWarning {
                    code: WarningCode::UnreadableEnvFile,
                    file: display,
                    line: None,
                    request: None,
                    message: format!("{reason}; undefined variables were not checked"),
                }),
            }
        }
        checker
    }

    fn check(&mut self, display: &str, base_dir: &Path, content: &str) {
        let parsed = parse_all(display, base_dir, content);
        let lines: Vec<&str> = content.lines().collect();
        self.report.requests += parsed.file.requests.len();
        let first_error = self.report.errors.len();
        for error in &parsed.errors {
            let line = lines.get(error.line - 1).copied().unwrap_or("");
            self.report.errors.push(CheckError {
                code: ErrorCode::Parse,
                file: display.to_string(),
                line: Some(error.line),
                message: without_credentials(&error.message),
                expected: expected_syntax(line, &error.message),
            });
        }
        let first_warning = self.report.warnings.len();
        self.check_requests(display, &parsed);
        self.check_variables(display, &parsed, &lines);
        self.report.errors[first_error..].sort_by_key(|error| error.line);
        self.report.warnings[first_warning..].sort_by_key(|warning| warning.line);
    }

    fn check_requests(&mut self, display: &str, parsed: &ParseReport) {
        let mut names: BTreeMap<&str, usize> = BTreeMap::new();
        for (request, span) in parsed.file.requests.iter().zip(&parsed.spans) {
            if request.directives.stream && request.directives.download.is_some() {
                // `run` accepts this combination while parsing and refuses it before sending.
                self.report.errors.push(CheckError {
                    code: ErrorCode::Config,
                    file: display.to_string(),
                    line: Some(span.line),
                    message: format!(
                        "request `{}` cannot combine @stream with @download",
                        request.name
                    ),
                    expected: None,
                });
            }
            let mut warn = |code, message: String| {
                self.report.warnings.push(CheckWarning {
                    code,
                    file: display.to_string(),
                    line: Some(span.line),
                    request: Some(request.name.clone()),
                    message,
                });
            };
            if request.directives.assertions.is_empty() && !span.broken_assert {
                warn(
                    WarningCode::UnassertedRequest,
                    format!(
                        "request `{}` has no @assert, so any response passes",
                        request.name
                    ),
                );
            }
            match names.get(request.name.as_str()) {
                Some(line) => warn(
                    WarningCode::DuplicateName,
                    format!(
                        "request name `{}` is already used on line {line}",
                        request.name
                    ),
                ),
                None => {
                    names.insert(&request.name, span.line);
                }
            }
        }
    }

    /// Warn once per file about each variable that nothing defines by the time it is used.
    fn check_variables(&mut self, display: &str, parsed: &ParseReport, lines: &[&str]) {
        let file = &parsed.file;
        let captured_here: BTreeSet<&str> = file
            .requests
            .iter()
            .flat_map(|request| &request.directives.captures)
            .map(|capture| capture.name.as_str())
            .collect();
        let mut reported: BTreeSet<String> = BTreeSet::new();
        for (request, span) in file.requests.iter().zip(&parsed.spans) {
            let mut missing = BTreeSet::new();
            for_each_request_template(request, |template| {
                for name in required_plain_refs(template) {
                    if !(self.defined.contains(&name)
                        || file.file_vars.contains_key(&name)
                        || parsed.doubtful_names.contains(&name)
                        || reported.contains(&name)
                        || std::env::var(&name).is_ok())
                    {
                        missing.insert(name);
                    }
                }
            });
            if !missing.is_empty() && !self.config_failed {
                let used_on = reference_lines(lines, span);
                for name in &missing {
                    let message = if captured_here.contains(name.as_str()) {
                        format!("variable `{name}` is used before a request captures it")
                    } else {
                        format!(
                            "variable `{name}` is not defined by a file variable, an earlier capture, suzi.toml, an env file, or the process environment (fine if you pass it when running)"
                        )
                    };
                    self.report.warnings.push(CheckWarning {
                        code: WarningCode::UndefinedVariable,
                        file: display.to_string(),
                        line: Some(used_on.get(name).copied().unwrap_or(span.line)),
                        request: Some(request.name.clone()),
                        message,
                    });
                }
            }
            reported.extend(missing);
            // Captures outlive their file, as they do in a run.
            self.defined.extend(
                request
                    .directives
                    .captures
                    .iter()
                    .map(|capture| capture.name.clone()),
            );
        }
        self.defined.extend(parsed.doubtful_names.iter().cloned());
    }

    fn finish(mut self, files: usize) -> CheckReport {
        let is_undefined = |warning: &CheckWarning| warning.code == WarningCode::UndefinedVariable;
        if !self.unreadable.is_empty() && self.report.warnings.iter().any(is_undefined) {
            self.report
                .warnings
                .retain(|warning| !is_undefined(warning));
            self.report.warnings.append(&mut self.unreadable);
        }
        self.report.files = files;
        self.report.ok = self.report.errors.is_empty();
        let redactor = Redactor::new(self.known_values);
        for error in &mut self.report.errors {
            error.file = redactor.redact(&error.file);
            error.message = redactor.redact(&error.message);
        }
        for warning in &mut self.report.warnings {
            warning.file = redactor.redact(&warning.file);
            warning.message = redactor.redact(&warning.message);
            warning.request = warning.request.as_deref().map(|name| redactor.redact(name));
        }
        self.report
    }
}

fn read_env_file(
    root: &Path,
    path: &Path,
    display: &str,
    confine: bool,
) -> Result<BTreeMap<String, String>, String> {
    let path = if confine {
        confine_path_to_root(root, path, "env file")?
    } else {
        path.to_path_buf()
    };
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read env file `{display}`: {err}"))?;
    crate::vars::parse_env_file(display, &content)
}

/// First line in the request that needs each variable.
fn reference_lines(lines: &[&str], span: &RequestSpan) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    for number in span.first..=span.last {
        let line = lines.get(number - 1).copied().unwrap_or("");
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') && !trimmed.starts_with("# @") {
            continue;
        }
        for name in required_plain_refs(line) {
            found.entry(name).or_insert(number);
        }
    }
    found
}

/// Parse errors quote the rejected text. Drop the quote for directives that hold credentials.
fn without_credentials(message: &str) -> String {
    let quotes_credentials = [
        "malformed @auth directive",
        "malformed @oauth directive",
        "malformed @form-field directive",
    ]
    .iter()
    .any(|prefix| message.starts_with(prefix));
    match message.split_once(':') {
        Some((summary, _)) if quotes_credentials => summary.to_string(),
        _ => message.to_string(),
    }
}

/// Syntax for a line rejected because of how it is written, not where it is or what surrounds it.
fn expected_syntax(line: &str, message: &str) -> Option<String> {
    if message.starts_with("malformed request line") {
        return Some("METHOD URL".to_string());
    }
    if message.starts_with("malformed header") {
        return Some("Name: value".to_string());
    }
    if !message.starts_with("malformed") && !message.starts_with("invalid") {
        return None;
    }
    let Some(directive) = line.trim().strip_prefix("# @") else {
        return Some("@name = value".to_string());
    };
    let keyword = directive_keyword(directive);
    static SCHEMA: LazyLock<serde_json::Value> = LazyLock::new(crate::schema::schema_value);
    SCHEMA["http"]["directives"]
        .as_array()?
        .iter()
        .find(|entry| entry["name"] == keyword)?["syntax"]
        .as_str()
        .map(str::to_string)
}

pub fn render_human(report: &CheckReport) -> String {
    let place = |file: &str, line: Option<usize>| match line {
        Some(line) => format!("{file}:{line}"),
        None => file.to_string(),
    };
    let mut out = String::new();
    for error in &report.errors {
        let place = place(&error.file, error.line);
        out.push_str(&format!("{place}: error: {}\n", error.message));
        if let Some(expected) = &error.expected {
            out.push_str(&format!("  expected: {expected}\n"));
        }
    }
    for warning in &report.warnings {
        let place = place(&warning.file, warning.line);
        out.push_str(&format!("{place}: warning: {}\n", warning.message));
    }
    out.push_str(&format!(
        "checked: {} files, {} requests, {} errors, {} warnings\n",
        report.files,
        report.requests,
        report.errors.len(),
        report.warnings.len()
    ));
    out
}

//! `suzi check` and MCP `validate`: every parse error and likely mistake in one pass, without
//! sending requests or opening the secret store.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::errors::ErrorCode;
use crate::parser::{Assertion, ParseReport, Request, RequestSpan, parse_all};
use crate::redact::Redactor;
use crate::run::{INLINE_FILE_NAME, confine_path_to_root, for_each_request_template};
use crate::vars::{required_plain_refs, template_refs};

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
    /// How to fix the line, when that can be told.
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    UnassertedRequest,
    UndefinedVariable,
    DuplicateName,
    UnreadableEnvFile,
    UnboundSecret,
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
/// `confine`, config, env, and data files outside `root` are not read. The columns of a `data` file
/// (`--data`) count as defined.
pub fn check_files(
    files: &[(String, PathBuf)],
    root: &Path,
    confine: bool,
    data: Option<&Path>,
) -> CheckReport {
    let mut checker = Checker::new(root, confine);
    checker.define_columns(root, confine, data);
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
                hint: None,
            }),
        }
    }
    checker.finish(files.len())
}

/// Check inline `.http` source; relative file directives resolve from `root`.
pub fn check_source(content: &str, root: &Path, confine: bool, data: Option<&Path>) -> CheckReport {
    let mut checker = Checker::new(root, confine);
    checker.define_columns(root, confine, data);
    checker.check(INLINE_FILE_NAME, root, content);
    checker.finish(1)
}

struct Checker {
    report: CheckReport,
    /// Variables from `suzi.toml` environments, env files, and captures of earlier requests.
    defined: BTreeSet<String>,
    /// Env files that could not be used, so variables may be defined there.
    unreadable: Vec<CheckWarning>,
    /// `suzi.toml` or the data file is broken, so what it defines is unknown.
    sources_failed: bool,
    /// Secret values already at hand from the environment and env files, for redaction only.
    known_values: BTreeSet<String>,
    /// Secret names bound under `[secrets.hosts]` in the project config, uppercased.
    bound_secrets: BTreeSet<String>,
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
            sources_failed: false,
            known_values: crate::hints::process_secret_values().collect(),
            bound_secrets: BTreeSet::new(),
        };
        let sources = match crate::config::variable_sources(root, confine) {
            Ok(sources) => sources,
            Err(_) => {
                checker.sources_failed = true;
                checker
                    .known_values
                    .extend(broken_config_secrets(root, confine));
                let problems = crate::config::problems(root, confine);
                checker
                    .report
                    .errors
                    .extend(problems.into_iter().map(|message| CheckError {
                        code: ErrorCode::Config,
                        file: crate::config::CONFIG_FILE.to_string(),
                        line: None,
                        message,
                        expected: None,
                        hint: None,
                    }));
                return checker;
            }
        };
        checker.defined = sources.names;
        checker.bound_secrets = sources.bound_secrets;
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
                Err(reason) => {
                    let confined = if confine {
                        confine_path_to_root(root, &path, "env file")
                    } else {
                        Ok(path)
                    };
                    if let Ok(path) = confined {
                        checker
                            .known_values
                            .extend(unusable_env_file_secrets(&path));
                    }
                    checker.unreadable.push(CheckWarning {
                        code: WarningCode::UnreadableEnvFile,
                        file: display,
                        line: None,
                        request: None,
                        message: format!("{reason}; undefined variables were not checked"),
                    });
                }
            }
        }
        checker
    }

    fn define_columns(&mut self, root: &Path, confine: bool, data: Option<&Path>) {
        let Some(path) = data else { return };
        let confined = if confine {
            confine_path_to_root(root, path, "--data")
        } else {
            Ok(path.to_path_buf())
        };
        match confined.and_then(|path| crate::run::data::load(&path)) {
            Ok(data) => self.defined.extend(data.columns),
            Err(message) => {
                self.sources_failed = true;
                self.report.errors.push(CheckError {
                    code: ErrorCode::Config,
                    file: crate::run::normalize_display_path(path),
                    line: None,
                    message,
                    expected: None,
                    hint: None,
                });
            }
        }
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
                message: error.message.clone(),
                expected: crate::hints::expected_syntax(line, &error.message),
                hint: error.hint.clone(),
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
                    hint: None,
                });
            }
            if let Some(message) = crate::grpc::problem(&parsed.file.base_dir, request) {
                self.report.errors.push(CheckError {
                    code: ErrorCode::Config,
                    file: display.to_string(),
                    line: Some(span.line),
                    message,
                    expected: None,
                    hint: None,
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
            if request.has_no_assertions()
                && request.directives.snapshot.is_none()
                && !span.broken_assert
            {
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
        let mut reported_secrets: BTreeSet<String> = BTreeSet::new();
        for (request, span) in file.requests.iter().zip(&parsed.spans) {
            let mut missing = BTreeSet::new();
            let mut unbound: BTreeMap<String, String> = BTreeMap::new();
            for_each_request_template(request, |template| {
                for (name, secret) in template_refs(template) {
                    let canonical = name.to_ascii_uppercase();
                    if secret
                        && !self.bound_secrets.contains(&canonical)
                        && !reported_secrets.contains(&canonical)
                    {
                        unbound.entry(canonical).or_insert(name);
                    }
                }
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
            if (!missing.is_empty() || !unbound.is_empty()) && !self.sources_failed {
                let used_on = reference_lines(lines, span, request);
                for name in unbound.values() {
                    self.report.warnings.push(CheckWarning {
                        code: WarningCode::UnboundSecret,
                        file: display.to_string(),
                        line: Some(used_on.get(name).copied().unwrap_or(span.line)),
                        request: Some(request.name.clone()),
                        message: format!(
                            "secret `{name}` is not bound to any host; add it under [secrets.hosts] in suzi.toml"
                        ),
                    });
                }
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
            reported_secrets.extend(unbound.into_keys());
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
            error.hint = error.hint.as_deref().map(|hint| redactor.redact(hint));
        }
        for warning in &mut self.report.warnings {
            warning.file = redactor.redact(&warning.file);
            warning.message = redactor.redact(&warning.message);
            warning.request = warning.request.as_deref().map(|name| redactor.redact(name));
        }
        self.report
    }
}

/// Secret values in an env file that a run would reject for a broken line, for redaction only: other
/// files may quote them.
pub(crate) fn unusable_env_file_secrets(path: &Path) -> Vec<String> {
    let content = fs::read(path).unwrap_or_default();
    let mut values = Vec::new();
    for line in String::from_utf8_lossy(&content).lines() {
        let Some((_, assignment)) = line.split_once(SECRET_ENV_PREFIX) else {
            continue;
        };
        match crate::vars::parse_env_file("", line) {
            Ok(vars) => values.extend(
                vars.into_iter()
                    .filter(|(name, _)| name.starts_with(SECRET_ENV_PREFIX))
                    .map(|(_, value)| value),
            ),
            Err(_) => values.extend(assignment.split_once('=').map(|(_, value)| {
                value
                    .trim()
                    .trim_matches(|ch| matches!(ch, '"' | '\''))
                    .to_string()
            })),
        }
    }
    values
}

/// Like [`unusable_env_file_secrets`], for the env files named in a suzi.toml that does not load.
pub(crate) fn broken_config_secrets(root: &Path, confine: bool) -> Vec<String> {
    static ENV_FILE_SETTING: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\benv_file["']?\s*=\s*["']([^"'\n]+)["']"#).unwrap());
    let config = root.join(crate::config::CONFIG_FILE);
    let config = if confine {
        confine_path_to_root(root, &config, "config")
    } else {
        Ok(config)
    };
    let content = config
        .ok()
        .and_then(|path| fs::read_to_string(path).ok())
        .unwrap_or_default();
    ENV_FILE_SETTING
        .captures_iter(&content)
        .map(|setting| root.join(&setting[1]))
        .filter_map(|path| {
            if confine {
                confine_path_to_root(root, &path, "env file").ok()
            } else {
                Some(path)
            }
        })
        .flat_map(|path| unusable_env_file_secrets(&path))
        .collect()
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
fn reference_lines(
    lines: &[&str],
    span: &RequestSpan,
    request: &Request,
) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    let mut in_body = false;
    for number in span.first..=span.last {
        let line = lines.get(number - 1).copied().unwrap_or("");
        let trimmed = line.trim_start();
        if number > span.line && line.trim().is_empty() {
            in_body = true;
            continue;
        }
        if !in_body
            && (trimmed.starts_with('#') || trimmed.starts_with("//"))
            && !trimmed.starts_with("# @")
        {
            continue;
        }
        // Only the value of an assertion has templates; a path or regular expression is literal.
        let line = match trimmed.strip_prefix("# @assert ") {
            Some(expr) => {
                let assertions = &request.directives.assertions;
                let written = assertions.iter().find(|item| item.expr == expr.trim());
                written.and_then(Assertion::template).unwrap_or("")
            }
            None => line,
        };
        for name in required_plain_refs(line) {
            found.entry(name).or_insert(number);
        }
        for (name, secret) in template_refs(line) {
            if secret {
                found.entry(name).or_insert(number);
            }
        }
    }
    found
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
        } else if let Some(hint) = &error.hint {
            out.push_str(&format!("  hint: {hint}\n"));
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

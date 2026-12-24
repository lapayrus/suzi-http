//! `suzi doctor`: every setup problem of a project in one read-only pass. It sends no HTTP, writes
//! nothing, prints secret names but never values, and does not open the OS keyring.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use regex::Regex;
use serde::Serialize;

use crate::check::{CheckReport, WarningCode, check_files};
use crate::config::{CONFIG_FILE, ConfigSettings, SecretBackend};
use crate::errors::{ErrorCode, SuziError};
use crate::redact::Redactor;
use crate::run::{find_http_files, for_each_request_template, normalize_display_path};
use crate::secrets::{self, GITIGNORE_FILE, STORE_DIR, STORE_FILE};
use crate::skill::{SkillStatus, check_skill_at};
use crate::vars::{required_plain_refs, template_refs};

const SECRET_ENV_PREFIX: &str = "SUZI_SECRET_";

/// `env_file` settings of a suzi.toml that does not load.
static ENV_FILE_SETTING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\benv_file["']?\s*=\s*["']([^"'\n]+)["']"#).unwrap());

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCode {
    InvalidConfig,
    ParseError,
    InvalidRequest,
    UnreadableFile,
    UnreadableDefaultEnvFile,
    MissingTlsFile,
    MissingSecret,
    InvalidSecretName,
    UnreadableSecretStore,
    SecretStoreNotIgnored,
    UnassertedRequest,
    UndefinedVariable,
    DuplicateName,
    UnreadableEnvFile,
    EnvironmentMissingVariable,
    EnvFileNotIgnored,
    GitignoreEntryMissing,
    StaleSkill,
    UnreadableSkill,
    NoRequests,
    SecretsNotChecked,
    NotAGitRepository,
    SkillNotInstalled,
}

impl FindingCode {
    pub fn severity(self) -> Severity {
        match self {
            Self::InvalidConfig
            | Self::ParseError
            | Self::InvalidRequest
            | Self::UnreadableFile
            | Self::UnreadableDefaultEnvFile
            | Self::MissingTlsFile
            | Self::MissingSecret
            | Self::InvalidSecretName
            | Self::UnreadableSecretStore
            | Self::SecretStoreNotIgnored => Severity::Error,
            Self::UnassertedRequest
            | Self::UndefinedVariable
            | Self::DuplicateName
            | Self::UnreadableEnvFile
            | Self::EnvironmentMissingVariable
            | Self::EnvFileNotIgnored
            | Self::GitignoreEntryMissing
            | Self::StaleSkill
            | Self::UnreadableSkill
            | Self::NoRequests => Severity::Warning,
            Self::SecretsNotChecked | Self::NotAGitRepository | Self::SkillNotInstalled => {
                Severity::Info
            }
        }
    }

    /// Class of the `--error-json` envelope for this finding.
    pub fn error_code(self) -> ErrorCode {
        match self {
            Self::ParseError => ErrorCode::Parse,
            Self::UnreadableFile => ErrorCode::Io,
            Self::MissingSecret => ErrorCode::MissingVar,
            _ => ErrorCode::Config,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: FindingCode,
    pub severity: Severity,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub message: String,
    pub fix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    /// No finding is an error; warnings and infos do not count.
    pub ok: bool,
    /// Version of suzi that made the report, which the installed skill must match.
    pub version: &'static str,
    pub files: usize,
    pub requests: usize,
    pub environments: Vec<String>,
    /// Errors first, then warnings, then infos.
    pub findings: Vec<Finding>,
}

impl DoctorReport {
    pub fn errors(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|finding| finding.severity == Severity::Error)
    }
}

#[derive(Default)]
struct Findings(Vec<Finding>);

impl Findings {
    fn add(
        &mut self,
        code: FindingCode,
        place: Option<(&str, Option<usize>)>,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) {
        self.0.push(Finding {
            code,
            severity: code.severity(),
            file: place.map(|(file, _)| file.to_string()),
            line: place.and_then(|(_, line)| line),
            message: message.into(),
            fix: fix.into(),
        });
    }
}

/// First place that uses a name: `(file, line)`.
type Uses = BTreeMap<String, (String, Option<usize>)>;

/// Settings of one `--env` choice; `name` is `None` without `--env`.
struct Environment {
    name: Option<String>,
    settings: ConfigSettings,
}

pub fn diagnose(root: &Path) -> DoctorReport {
    let root = &fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut findings = Findings::default();
    let files = match find_http_files(root, false) {
        Ok(paths) => paths,
        Err(err) => {
            findings.add(
                FindingCode::UnreadableFile,
                None,
                SuziError::from_run_failure(err).message,
                "make the project directory readable",
            );
            Vec::new()
        }
    };
    let files: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|path| (display(root, &path), path))
        .collect();
    let checked = check_files(&files, root, false, None);
    add_check_findings(&mut findings, &checked);
    if files.is_empty() {
        findings.add(
            FindingCode::NoRequests,
            None,
            "no .http files found",
            "run `suzi init` to add a working example",
        );
    }

    // `None` when suzi.toml is broken, which `check_files` already reported.
    let environments = load_environments(root);
    let env_files = read_env_files(&mut findings, root, environments.as_deref());
    let (secret_uses, variable_uses) = collect_uses(&files);
    let stored = check_secrets(
        &mut findings,
        root,
        environments.as_deref(),
        &env_files,
        &secret_uses,
    );
    // Environments cannot override the certificate settings.
    if let Some(default) = environments.as_deref().and_then(<[_]>::first) {
        check_tls_files(&mut findings, root, &default.settings);
    }
    check_environment_variables(
        &mut findings,
        environments.as_deref().unwrap_or_default(),
        &env_files,
        &variable_uses,
    );
    check_gitignore(&mut findings, root, &env_files);
    check_skills(&mut findings, root);

    let redactor = Redactor::new(
        crate::hints::process_secret_values()
            .chain(env_files.values().flatten().flat_map(secret_values))
            .chain(unusable_env_file_secrets(
                root,
                environments.is_none(),
                &env_files,
            ))
            .chain(stored.into_values()),
    );
    let mut findings = findings.0;
    findings.sort_by_key(|finding| finding.severity);
    for finding in &mut findings {
        finding.file = finding.file.as_deref().map(|file| redactor.redact(file));
        finding.message = redactor.redact(&finding.message);
        finding.fix = redactor.redact(&finding.fix);
    }
    DoctorReport {
        ok: findings
            .iter()
            .all(|finding| finding.severity != Severity::Error),
        version: env!("CARGO_PKG_VERSION"),
        files: checked.files,
        requests: checked.requests,
        environments: environments
            .iter()
            .flatten()
            .filter_map(|environment| environment.name.as_deref())
            .map(|name| redactor.redact(name))
            .collect(),
        findings,
    }
}

fn display(root: &Path, path: &Path) -> String {
    normalize_display_path(path.strip_prefix(root).unwrap_or(path))
}

fn secret_values(vars: &BTreeMap<String, String>) -> impl Iterator<Item = String> {
    vars.iter()
        .filter(|(name, _)| name.starts_with(SECRET_ENV_PREFIX))
        .map(|(_, value)| value.clone())
}

/// Secret values of env files that a run would reject: those with a broken line, and those named in
/// a suzi.toml that is itself broken. Findings may quote the same values from other files.
fn unusable_env_file_secrets(
    root: &Path,
    broken_config: bool,
    env_files: &BTreeMap<PathBuf, Option<BTreeMap<String, String>>>,
) -> Vec<String> {
    let mut paths: BTreeSet<PathBuf> = env_files
        .iter()
        .filter(|(_, vars)| vars.is_none())
        .map(|(path, _)| path.clone())
        .collect();
    if broken_config && let Ok(config) = fs::read_to_string(root.join(CONFIG_FILE)) {
        paths.extend(
            ENV_FILE_SETTING
                .captures_iter(&config)
                .map(|setting| root.join(&setting[1])),
        );
    }
    let mut values = Vec::new();
    for path in paths {
        let content = fs::read(path).unwrap_or_default();
        for line in String::from_utf8_lossy(&content).lines() {
            let Some((_, assignment)) = line.split_once(SECRET_ENV_PREFIX) else {
                continue;
            };
            match crate::vars::parse_env_file("", line) {
                Ok(vars) => values.extend(secret_values(&vars)),
                Err(_) => values.extend(assignment.split_once('=').map(|(_, value)| {
                    value
                        .trim()
                        .trim_matches(|ch| matches!(ch, '"' | '\''))
                        .to_string()
                })),
            }
        }
    }
    values
}

fn add_check_findings(findings: &mut Findings, report: &CheckReport) {
    for error in &report.errors {
        let (code, fix) = match error.code {
            ErrorCode::Config if error.file == CONFIG_FILE => (
                FindingCode::InvalidConfig,
                "correct suzi.toml; `suzi schema` lists the supported settings",
            ),
            ErrorCode::Config => (
                FindingCode::InvalidRequest,
                "remove one of the two directives",
            ),
            ErrorCode::Io => (
                FindingCode::UnreadableFile,
                "make the file readable UTF-8 text, or remove it",
            ),
            _ => (
                FindingCode::ParseError,
                "correct the line; `suzi schema` lists the supported syntax",
            ),
        };
        let fix = error.hint.as_deref().unwrap_or(fix);
        let place = Some((error.file.as_str(), error.line));
        findings.add(code, place, error.message.as_str(), fix);
    }
    for warning in &report.warnings {
        let (code, fix) = match warning.code {
            WarningCode::UnassertedRequest => (
                FindingCode::UnassertedRequest,
                "add an assertion, such as `# @assert status == 200`",
            ),
            WarningCode::UndefinedVariable => (
                FindingCode::UndefinedVariable,
                "define it with `@name = value` in the file, in suzi.toml, or in an env file",
            ),
            WarningCode::DuplicateName => (
                FindingCode::DuplicateName,
                "give each request in the file its own `# @name`",
            ),
            // `read_env_files` reports every env file, not only when variables are undefined.
            WarningCode::UnreadableEnvFile => continue,
        };
        let place = Some((warning.file.as_str(), warning.line));
        findings.add(code, place, warning.message.as_str(), fix);
    }
}

fn load_environments(root: &Path) -> Option<Vec<Environment>> {
    let names = crate::config::environment_names(root).ok()?;
    std::iter::once(None)
        .chain(names.into_iter().map(Some))
        .map(|name| {
            let settings = crate::config::load(None, root, name.as_deref()).ok()?;
            Some(Environment { name, settings })
        })
        .collect()
}

/// Variables of every configured env file by path; `None` for a file that cannot be used.
fn read_env_files(
    findings: &mut Findings,
    root: &Path,
    environments: Option<&[Environment]>,
) -> BTreeMap<PathBuf, Option<BTreeMap<String, String>>> {
    let mut read = BTreeMap::new();
    for environment in environments.unwrap_or_default() {
        let Some(path) = &environment.settings.env_file else {
            continue;
        };
        if read.contains_key(path) {
            continue;
        }
        let shown = display(root, path);
        let vars = fs::read_to_string(path)
            .map_err(|err| format!("failed to read env file `{shown}`: {err}"))
            .and_then(|content| crate::vars::parse_env_file(&shown, &content));
        if let Err(message) = &vars {
            let (code, setting) = match &environment.name {
                None => (
                    FindingCode::UnreadableDefaultEnvFile,
                    "[defaults]".to_string(),
                ),
                Some(name) => (
                    FindingCode::UnreadableEnvFile,
                    format!("[environments.{name}]"),
                ),
            };
            findings.add(
                code,
                Some((&shown, None)),
                message.as_str(),
                format!(
                    "create or correct `{shown}`, or change `env_file` under {setting} in suzi.toml"
                ),
            );
        }
        read.insert(path.clone(), vars.ok());
    }
    read
}

/// Secrets, and plain variables that neither their file, a capture, nor the process environment
/// defines, with the first place that uses each.
fn collect_uses(files: &[(String, PathBuf)]) -> (Uses, Uses) {
    let mut secrets = Uses::new();
    let mut variables = Uses::new();
    let mut captured = BTreeSet::new();
    for (shown, path) in files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let parsed = crate::parser::parse_all(shown, Path::new("."), &content);
        let lines: Vec<&str> = content.lines().collect();
        for (request, span) in parsed.file.requests.iter().zip(&parsed.spans) {
            captured.extend(
                request
                    .directives
                    .captures
                    .iter()
                    .map(|capture| capture.name.clone()),
            );
            let line_using = |found: &dyn Fn(&str) -> bool| {
                (span.first..=span.last)
                    .find(|number| lines.get(number - 1).is_some_and(|line| found(line)))
                    .unwrap_or(span.line)
            };
            for_each_request_template(request, |template| {
                for (name, secret) in template_refs(template) {
                    if secret {
                        secrets.entry(name.clone()).or_insert_with(|| {
                            let line = line_using(&|line| {
                                template_refs(line).contains(&(name.clone(), true))
                            });
                            (shown.clone(), Some(line))
                        });
                    }
                }
                for name in required_plain_refs(template) {
                    if !parsed.file.file_vars.contains_key(&name)
                        && !parsed.doubtful_names.contains(&name)
                        && std::env::var(&name).is_err()
                    {
                        variables.entry(name.clone()).or_insert_with(|| {
                            let line =
                                line_using(&|line| required_plain_refs(line).contains(&name));
                            (shown.clone(), Some(line))
                        });
                    }
                }
            });
        }
    }
    variables.retain(|name, _| !captured.contains(name));
    (secrets, variables)
}

/// Report secrets that no source has. Returns the file store, for redaction.
fn check_secrets(
    findings: &mut Findings,
    root: &Path,
    environments: Option<&[Environment]>,
    env_files: &BTreeMap<PathBuf, Option<BTreeMap<String, String>>>,
    uses: &Uses,
) -> BTreeMap<String, String> {
    let backend = environments
        .and_then(<[_]>::first)
        .map(|default| default.settings.secret_backend);
    // Why a secret that was not found may still exist.
    let mut unknown = match backend {
        None => Some((
            "suzi.toml is broken, so their source is unknown",
            "correct suzi.toml, then run `suzi doctor` again",
        )),
        Some(SecretBackend::Keyring) => Some((
            "doctor does not open the OS keyring",
            "run `suzi secret list` to see the names in the keyring, and `suzi secret set NAME` to add one",
        )),
        Some(SecretBackend::File) => None,
    };
    let stored = match secrets::load_store_readonly(root) {
        Ok(stored) => stored,
        Err(message) => {
            if backend != Some(SecretBackend::Keyring) {
                let shown = format!("{STORE_DIR}/{STORE_FILE}");
                findings.add(
                    FindingCode::UnreadableSecretStore,
                    Some((&shown, None)),
                    message,
                    "correct or remove the store, then set its secrets again with `suzi secret set NAME`",
                );
                unknown = unknown.or(Some((
                    "the secret store cannot be read",
                    "correct the store, then run `suzi doctor` again",
                )));
            }
            BTreeMap::new()
        }
    };
    let mut unchecked = Vec::new();
    for (name, (file, line)) in uses {
        let place = Some((file.as_str(), *line));
        if !secrets::is_valid_name(name) {
            findings.add(
                FindingCode::InvalidSecretName,
                place,
                format!("secret name `{name}` is invalid"),
                "rename it to match [A-Za-z_][A-Za-z0-9_]*",
            );
            continue;
        }
        let variable = secrets::env_var_name(name);
        let available = std::env::var(&variable).is_ok()
            || env_files
                .values()
                .flatten()
                .any(|vars| vars.contains_key(&variable))
            || (backend != Some(SecretBackend::Keyring) && stored.contains_key(name));
        if available {
            continue;
        }
        if unknown.is_some() {
            unchecked.push(format!("`{name}`"));
        } else {
            findings.add(
                FindingCode::MissingSecret,
                place,
                format!("secret `{name}` is not set"),
                format!("run `suzi secret set {name}`, or set `{variable}` in the environment or an env file"),
            );
        }
    }
    if let Some((reason, fix)) = unknown
        && !unchecked.is_empty()
    {
        findings.add(
            FindingCode::SecretsNotChecked,
            None,
            format!("secrets not checked: {} ({reason})", unchecked.join(", ")),
            fix,
        );
    }
    stored
}

fn check_tls_files(findings: &mut Findings, root: &Path, settings: &ConfigSettings) {
    let place = Some((CONFIG_FILE, None));
    for (key, path) in [
        ("cacert", &settings.cacert),
        ("client_cert", &settings.client_cert),
        ("client_key", &settings.client_key),
    ] {
        if let Some(path) = path
            && !path.is_file()
        {
            findings.add(
                FindingCode::MissingTlsFile,
                place,
                format!("[defaults] {key} file `{}` not found", display(root, path)),
                format!("create the file, or change `{key}` in suzi.toml"),
            );
        }
    }
    if settings.client_cert.is_some() != settings.client_key.is_some() {
        findings.add(
            FindingCode::InvalidConfig,
            place,
            "[defaults] client_cert and client_key must be set together",
            "set both in suzi.toml, or neither",
        );
    }
}

/// Report variables that requests need and that only some environments define.
fn check_environment_variables(
    findings: &mut Findings,
    environments: &[Environment],
    env_files: &BTreeMap<PathBuf, Option<BTreeMap<String, String>>>,
    uses: &Uses,
) {
    // Names each environment defines, and whether its env file could be read.
    let defined: Vec<(BTreeSet<&str>, bool)> = environments
        .iter()
        .map(|environment| {
            let settings = &environment.settings;
            let mut names: BTreeSet<&str> = settings.env_vars.keys().map(String::as_str).collect();
            let Some(path) = &settings.env_file else {
                return (names, true);
            };
            let vars = env_files.get(path).and_then(Option::as_ref);
            names.extend(vars.into_iter().flatten().map(|(name, _)| name.as_str()));
            (names, vars.is_some())
        })
        .collect();
    for (environment, (names, complete)) in environments.iter().zip(&defined) {
        let Some(environment) = &environment.name else {
            continue;
        };
        if !complete {
            continue;
        }
        let missing: Vec<String> = uses
            .keys()
            .map(String::as_str)
            .filter(|name| !names.contains(name))
            .filter(|name| defined.iter().any(|(other, _)| other.contains(name)))
            .map(|name| format!("`{name}`"))
            .collect();
        if !missing.is_empty() {
            let missing = missing.join(", ");
            findings.add(
                FindingCode::EnvironmentMissingVariable,
                Some((CONFIG_FILE, None)),
                format!(
                    "environment `{environment}` does not define {missing}, which requests use and another environment defines"
                ),
                format!("add {missing} under [environments.{environment}] or in its env file"),
            );
        }
    }
}

/// Which ignore rules count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IgnoreRules {
    /// `.gitignore` files, which every checkout shares.
    Shared,
    /// Also this checkout's `.git/info/exclude` and the user's global excludes.
    All,
}

/// Closest directory at or above `dir` that holds `.git`.
pub(crate) fn git_root(dir: &Path) -> Option<&Path> {
    dir.ancestors()
        .find(|dir| fs::symlink_metadata(dir.join(".git")).is_ok())
}

/// Whether git ignores `path`, an absolute path below `base`. As in git, nothing below an ignored
/// folder can be included again, and the closest `.gitignore` wins.
pub(crate) fn is_git_ignored(base: &Path, path: &Path, is_dir: bool, rules: IgnoreRules) -> bool {
    let load = |dir: &Path, file: &Path| {
        // Git does not follow a symlinked .gitignore.
        if !fs::symlink_metadata(file).is_ok_and(|meta| meta.is_file()) {
            return Gitignore::empty();
        }
        let mut builder = GitignoreBuilder::new(dir);
        let _ = builder.add(file);
        builder.build().unwrap_or_else(|_| Gitignore::empty())
    };
    let mut personal = Vec::new();
    if rules == IgnoreRules::All {
        personal.push(load(base, &base.join(".git/info/exclude")));
        personal.push(GitignoreBuilder::new(base).build_global().0);
    }
    let mut parts: Vec<&Path> = path
        .ancestors()
        .take_while(|part| *part != base && part.starts_with(base))
        .collect();
    parts.reverse();
    parts.into_iter().any(|part| {
        let is_dir = is_dir || part != path;
        let shared = part
            .ancestors()
            .skip(1)
            .take_while(|dir| dir.starts_with(base))
            .map(|dir| load(dir, &dir.join(GITIGNORE_FILE)));
        shared
            .chain(personal.iter().cloned())
            .find_map(|matcher| match matcher.matched(part, is_dir) {
                Match::Ignore(_) => Some(true),
                Match::Whitelist(_) => Some(false),
                Match::None => None,
            })
            .unwrap_or(false)
    })
}

fn check_gitignore(
    findings: &mut Findings,
    root: &Path,
    env_files: &BTreeMap<PathBuf, Option<BTreeMap<String, String>>>,
) {
    let Some(base) = git_root(root) else {
        findings.add(
            FindingCode::NotAGitRepository,
            None,
            "not a git repository, so gitignore entries were not checked",
            "none needed, unless you plan to commit this project: then run `git init` and `suzi doctor` again",
        );
        return;
    };
    let store = root.join(STORE_DIR);
    let exposed: Vec<String> = [(STORE_FILE, false), ("sessions", true)]
        .into_iter()
        .filter(|(name, is_dir)| {
            let path = store.join(name);
            fs::symlink_metadata(&path).is_ok()
                && !is_git_ignored(base, &path, *is_dir, IgnoreRules::All)
        })
        .map(|(name, _)| format!("{STORE_DIR}/{name}"))
        .collect();
    let fix = "add `.suzi/` to .gitignore, or run `suzi init` to do it";
    for shown in &exposed {
        findings.add(
            FindingCode::SecretStoreNotIgnored,
            Some((shown, None)),
            format!("`{shown}` holds secrets and git does not ignore it"),
            fix,
        );
    }
    if exposed.is_empty()
        && !is_git_ignored(base, &store.join(STORE_FILE), false, IgnoreRules::Shared)
    {
        findings.add(
            FindingCode::GitignoreEntryMissing,
            Some((GITIGNORE_FILE, None)),
            "no .gitignore entry covers `.suzi/`, where suzi keeps secrets and sessions",
            fix,
        );
    }
    for (path, vars) in env_files {
        let has_secrets = vars
            .as_ref()
            .is_some_and(|vars| vars.keys().any(|name| name.starts_with(SECRET_ENV_PREFIX)));
        let path = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        if has_secrets
            && path.starts_with(base)
            && !is_git_ignored(base, &path, false, IgnoreRules::All)
        {
            let shown = display(root, &path);
            findings.add(
                FindingCode::EnvFileNotIgnored,
                Some((&shown, None)),
                format!("env file `{shown}` sets SUZI_SECRET_* values and git does not ignore it"),
                format!("add `{shown}` to .gitignore"),
            );
        }
    }
}

fn check_skills(findings: &mut Findings, root: &Path) {
    let mut installed = false;
    for (harness, relative) in crate::install::project_skill_paths() {
        let command = crate::install::skill_command(harness);
        let (code, path, message, fix) = match check_skill_at(root, relative) {
            // No SKILL.md: not installed for this harness.
            Ok(SkillStatus::Missing(path)) if path == relative => continue,
            Ok(SkillStatus::UpToDate) => {
                installed = true;
                continue;
            }
            Ok(SkillStatus::Missing(path)) => (
                FindingCode::StaleSkill,
                path,
                format!("the installed suzi skill for {harness} is incomplete"),
                format!("run `{command}`"),
            ),
            Ok(SkillStatus::Stale(path)) => (
                FindingCode::StaleSkill,
                path,
                format!("the installed suzi skill for {harness} does not match this suzi version"),
                format!("run `{command}`"),
            ),
            Err(message) => (
                FindingCode::UnreadableSkill,
                relative.to_string(),
                message,
                format!("replace it with a regular file: remove it, then run `{command}`"),
            ),
        };
        installed = true;
        findings.add(code, Some((&path, None)), message, fix);
    }
    if !installed {
        findings.add(
            FindingCode::SkillNotInstalled,
            None,
            "the suzi skill for coding agents is not installed in this project",
            "none needed, unless agents work here: then run `suzi install`",
        );
    }
}

pub fn render_human(report: &DoctorReport) -> String {
    let mut out = String::new();
    let mut counts = [0; 3];
    for finding in &report.findings {
        let severity = match finding.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        counts[finding.severity as usize] += 1;
        let place = match (&finding.file, finding.line) {
            (Some(file), Some(line)) => format!("{file}:{line}: "),
            (Some(file), None) => format!("{file}: "),
            _ => String::new(),
        };
        let code = serde_json::json!(finding.code);
        out.push_str(&format!(
            "{place}{severity}[{}]: {}\n  fix: {}\n",
            code.as_str().unwrap_or_default(),
            finding.message,
            finding.fix
        ));
    }
    out.push_str(&format!(
        "checked: {} files, {} requests, {} environments; {} errors, {} warnings\n",
        report.files,
        report.requests,
        report.environments.len(),
        counts[0],
        counts[1]
    ));
    out
}

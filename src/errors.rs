use std::fmt;
use std::ops::Deref;

use serde::Serialize;
use serde_json::{Value, json};

use crate::parser::ParseError;
use crate::redact::Redactor;
use crate::run::{RequestResult, RunFailure};

/// Stable machine-readable error classes shared by CLI and MCP output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Parse,
    Config,
    Usage,
    NoMatch,
    MissingVar,
    Transport,
    Assertion,
    Capture,
    Io,
    Cancelled,
    Internal,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Config => "config",
            Self::Usage => "usage",
            Self::NoMatch => "no_match",
            Self::MissingVar => "missing_var",
            Self::Transport => "transport",
            Self::Assertion => "assertion",
            Self::Capture => "capture",
            Self::Io => "io",
            Self::Cancelled => "cancelled",
            Self::Internal => "internal",
        }
    }
}

/// Safe structured error context. Fields are omitted when unknown and must never contain
/// resolved secret or captured values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ErrorContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

/// Structured suzi error carried by the CLI `--error-json` envelope and MCP tool errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SuziError {
    pub code: ErrorCode,
    pub message: String,
    /// How to fix the problem. Never repeats rejected input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub context: Box<ErrorContext>,
}

impl SuziError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            context: Box::default(),
        }
    }

    pub fn parse(error: ParseError) -> Self {
        let message = error.to_string();
        let mut err = Self::new(ErrorCode::Parse, message);
        err.context.file = Some(error.file);
        err.context.line = Some(error.line);
        err.with_hint(error.hint)
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Config, message)
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Usage, message)
    }

    pub fn no_match(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NoMatch, message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Io, message)
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Cancelled, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    /// Create an error with an explicit code and derive safe context from known message forms.
    pub fn from_message(code: ErrorCode, message: impl Into<String>) -> Self {
        let message = message.into();
        let context = context_from_message(&message);
        Self {
            code,
            message,
            hint: None,
            context: Box::new(context),
        }
    }

    /// Classify a raw CLI/MCP text error into a stable code and derive safe context.
    pub fn classify(message: impl Into<String>) -> Self {
        let message = message.into();
        let code = classify_message(&message);
        Self::from_message(code, message)
    }

    pub fn with_context(mut self, context: ErrorContext) -> Self {
        self.context = Box::new(context);
        self
    }

    pub fn with_hint(mut self, hint: Option<String>) -> Self {
        self.hint = hint;
        self
    }

    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        self.context.command = Some(command.into());
        self
    }

    pub fn with_tool(mut self, tool: impl Into<String>) -> Self {
        self.context.tool = Some(tool.into());
        self
    }

    pub fn with_argument(mut self, argument: impl Into<String>) -> Self {
        self.context.argument = Some(argument.into());
        self
    }

    pub fn with_file(mut self, file: impl Into<String>) -> Self {
        self.context.file = Some(file.into());
        self
    }

    pub fn with_request(mut self, request: impl Into<String>) -> Self {
        self.context.request = Some(request.into());
        self
    }

    pub fn with_variable(mut self, variable: impl Into<String>) -> Self {
        self.context.variable = Some(variable.into());
        self
    }

    pub fn with_environment(mut self, environment: impl Into<String>) -> Self {
        self.context.environment = Some(environment.into());
        self
    }

    /// Redact all rendered strings (message and context) with the run's known values.
    pub fn redacted(mut self, redactor: &Redactor) -> Self {
        self.message = redactor.redact(&self.message);
        self.hint = self.hint.as_deref().map(|hint| redactor.redact(hint));
        if let Some(value) = &self.context.command {
            self.context.command = Some(redactor.redact(value));
        }
        if let Some(value) = &self.context.tool {
            self.context.tool = Some(redactor.redact(value));
        }
        if let Some(value) = &self.context.argument {
            self.context.argument = Some(redactor.redact(value));
        }
        if let Some(value) = &self.context.file {
            self.context.file = Some(redactor.redact(value));
        }
        if let Some(value) = &self.context.request {
            self.context.request = Some(redactor.redact(value));
        }
        if let Some(value) = &self.context.variable {
            self.context.variable = Some(redactor.redact(value));
        }
        if let Some(value) = &self.context.environment {
            self.context.environment = Some(redactor.redact(value));
        }
        self
    }

    /// The JSON envelope shared by CLI stderr and MCP error tool results.
    pub fn envelope(&self) -> Value {
        json!({ "error": self })
    }

    pub fn envelope_string(&self) -> String {
        serde_json::to_string(&self.envelope())
            .unwrap_or_else(|_| r#"{"error":{"code":"internal","message":"failed to serialize error","context":{}}}"#.to_string())
    }

    pub fn from_run_failure(failure: RunFailure) -> Self {
        match failure {
            RunFailure::Parse(err) => Self::parse(err),
            RunFailure::Config(message) => Self::classify(message),
            RunFailure::Hinted { message, hint } => Self::classify(message).with_hint(Some(hint)),
        }
    }

    /// Build the structured error for a failed request result (assertion, missing variable,
    /// transport failure, capture failure, and local fixture/download errors).
    pub fn from_request_result(result: &RequestResult, redactor: &Redactor) -> Option<Self> {
        if result.passed() {
            return None;
        }
        let (code, message) = if let Some(error) = &result.error {
            (classify_result_error(error), error.clone())
        } else {
            let failed: Vec<_> = result.assertions.iter().filter(|a| !a.passed).collect();
            let details = failed
                .iter()
                .map(|a| format!("{} {}", a.expr, a.outcome()))
                .collect::<Vec<_>>()
                .join("; ");
            let message = if failed.len() == 1 {
                format!("assertion failed: {details}")
            } else {
                format!("{} assertions failed: {details}", failed.len())
            };
            (ErrorCode::Assertion, message)
        };
        let variable = if code == ErrorCode::MissingVar {
            extract_variable(&message)
        } else {
            None
        };
        let derived = context_from_message(&message);
        let file = if message.starts_with("failed to parse fixture `")
            || message.starts_with("failed to read fixture `")
            || message.starts_with("failed to write fixture `")
            || message.starts_with("failed to serialize fixture `")
            || message.starts_with("failed to replace fixture `")
            || message.starts_with("fixture `")
            || message.starts_with("failed to download `")
            || message.starts_with("failed to create directory for download `")
            || message.starts_with("failed to name temporary file for download `")
            || message.starts_with("failed to write download `")
            || message.starts_with("failed to replace download `")
        {
            derived.file.or_else(|| Some(result.file.clone()))
        } else {
            Some(result.file.clone())
        };
        let mut err = Self::new(code, message);
        err.context.file = file;
        err.context.request = Some(result.name.clone());
        err.context.row = result.row;
        err.context.variable = variable;
        Some(err.redacted(redactor))
    }
}

impl fmt::Display for SuziError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SuziError {}

impl Deref for SuziError {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl PartialEq<&str> for SuziError {
    fn eq(&self, other: &&str) -> bool {
        self.message == *other
    }
}

impl PartialEq<String> for SuziError {
    fn eq(&self, other: &String) -> bool {
        self.message == *other
    }
}

fn classify_message(message: &str) -> ErrorCode {
    let message = message.trim();
    if message == "run cancelled" || message.starts_with("run cancelled ") {
        return ErrorCode::Cancelled;
    }
    if is_path_guard_message(message) {
        return ErrorCode::Usage;
    }
    if is_config_file_message(message) || parse_env_location(message).is_some() {
        return ErrorCode::Config;
    }
    if message.starts_with("no requests match selection")
        || message.starts_with("no .http files found in directory")
        || message.starts_with("no .http files match")
    {
        return ErrorCode::NoMatch;
    }
    if message.starts_with("missing variable ") || message.starts_with("missing secret ") {
        return ErrorCode::MissingVar;
    }
    if message.contains("is read-only ([policy.environments.") {
        return ErrorCode::Config;
    }
    if message.starts_with("live non-GET request")
        || message.starts_with("live request with @download")
        || message.starts_with("live request with OAuth token exchange")
        || message.starts_with("interactive browser OAuth is disabled")
    {
        return ErrorCode::Usage;
    }
    if message.contains("must be provided together")
        || message.contains("cannot be combined")
        || message.contains("mutually exclusive")
        || message.starts_with("invalid timeout")
        || message.starts_with("invalid oauth login timeout")
        || message.contains("invalid body limit")
        || message.contains("timeout must be greater than 0 seconds")
        || message.contains("oauth login timeout must be greater than 0 seconds")
        || message.starts_with("invalid session name")
        || message.starts_with("unknown harness")
        || message.starts_with("invalid harness")
        || message.starts_with("no harnesses selected")
    {
        return ErrorCode::Usage;
    }
    if message.starts_with("path not found")
        || message.starts_with("failed to read directory")
        || message.starts_with("failed to read `")
        || message.starts_with("failed to read fixture")
        || message.starts_with("failed to write fixture")
        || message.starts_with("failed to create fixture")
        || message.starts_with("failed to serialize fixture")
        || message.starts_with("fixture directory")
        || message.starts_with("failed to write ")
    {
        return ErrorCode::Io;
    }
    ErrorCode::Config
}

fn classify_result_error(message: &str) -> ErrorCode {
    let message = message.trim();
    if message.starts_with(crate::run::INVALID_ASSERT_VALUE) {
        return ErrorCode::Assertion;
    }
    if message.starts_with("missing variable ")
        || message.starts_with("missing secret ")
        || message.contains("missing variable `")
        || message.contains("missing secret `")
    {
        return ErrorCode::MissingVar;
    }
    if message.starts_with("unexpected status ") {
        return ErrorCode::Assertion;
    }
    if message.starts_with("capture ") {
        return ErrorCode::Capture;
    }
    if is_path_guard_message(message) {
        return ErrorCode::Usage;
    }
    if message.starts_with("failed to parse fixture") || message.starts_with("fixture `") {
        return ErrorCode::Config;
    }
    if message.starts_with("request failed:")
        || message.starts_with("failed to read response body")
        || message.starts_with("response body exceeds")
        || message.starts_with("invalid method ")
        || message.starts_with("invalid header")
    {
        return ErrorCode::Transport;
    }
    if message.starts_with("failed to read fixture")
        || message.starts_with("failed to write fixture")
        || message.starts_with("failed to replace fixture")
        || message.starts_with("failed to download")
        || message.starts_with("failed to create directory for download")
        || message.starts_with("failed to name temporary file for download")
        || message.starts_with("failed to write download")
        || message.starts_with("failed to replace download")
        || message.starts_with("fixture directory")
    {
        return ErrorCode::Io;
    }
    ErrorCode::Transport
}

fn is_config_file_message(message: &str) -> bool {
    message.starts_with("config `")
        || message.starts_with("failed to parse fixture `")
        || message.starts_with("failed to parse config ")
        || message.starts_with("failed to read config ")
        || message.starts_with("failed to resolve config ")
        || message.starts_with("failed to inspect config ")
        || message.starts_with("failed to read env file ")
        || message.starts_with("failed to parse env file ")
}

fn context_from_message(message: &str) -> ErrorContext {
    let mut context = ErrorContext::default();

    if let Some(variable) = extract_variable(message) {
        context.variable = Some(variable);
    }

    if let Some((file, line, column)) = parse_config_error_location(message) {
        context.file = Some(file);
        context.line = Some(line);
        context.column = Some(column);
        return context;
    }
    if let Some((file, line)) = parse_env_location(message) {
        context.file = Some(file);
        context.line = Some(line);
        return context;
    }
    if let Some((file, line, column)) = parse_secret_store_parse_location(message) {
        context.file = Some(file);
        context.line = line;
        context.column = column;
        return context;
    }

    if let Some(rest) = message.strip_prefix("config `") {
        if let Some(end) = rest.find('`') {
            context.file = Some(rest[..end].to_string());
        }
        if is_path_guard_message(message) {
            context.argument = Some("config".to_string());
        }
        if let Some(rest) = message.split("unknown environment `").nth(1)
            && let Some(end) = rest.find('`')
        {
            context.environment = Some(rest[..end].to_string());
        }
        return context;
    }

    if is_path_guard_message(message) {
        for (prefix, argument) in [
            ("--config `", "config"),
            ("--env-file `", "env_file"),
            ("--cacert `", "cacert"),
            ("--record `", "record"),
            ("--replay `", "replay"),
            ("--client-cert `", "client_cert"),
            ("--client-key `", "client_key"),
        ] {
            if let Some(rest) = message.strip_prefix(prefix) {
                if let Some(end) = rest.find('`') {
                    context.file = Some(rest[..end].to_string());
                }
                context.argument = Some(argument.to_string());
                return context;
            }
        }
    }

    if let Some(file) = extract_tls_context_file(message) {
        context.file = Some(file);
        return context;
    }

    for (prefix, argument) in [
        ("failed to resolve --config `", "config"),
        ("failed to resolve --env-file `", "env_file"),
        ("failed to resolve --cacert `", "cacert"),
        ("failed to resolve --record `", "record"),
        ("failed to resolve --replay `", "replay"),
        ("failed to resolve --client-cert `", "client_cert"),
        ("failed to resolve --client-key `", "client_key"),
    ] {
        if let Some(rest) = message.strip_prefix(prefix) {
            if let Some(end) = rest.find('`') {
                context.file = Some(rest[..end].to_string());
            }
            context.argument = Some(argument.to_string());
            return context;
        }
    }

    for prefix in [
        "failed to parse config `",
        "failed to read config `",
        "failed to resolve config `",
        "failed to inspect config `",
        "failed to read env file `",
        "failed to parse env file `",
        "failed to read fixture directory `",
        "fixture directory is not a directory: `",
        "fixture directory not found: `",
        "failed to create fixture directory `",
        "failed to parse fixture `",
        "failed to read fixture `",
        "failed to write fixture `",
        "failed to replace fixture `",
        "failed to serialize fixture `",
        "fixture `",
        "failed to download `",
        "failed to create directory for download `",
        "failed to name temporary file for download `",
        "failed to write download `",
        "failed to replace download `",
        "failed to resolve server root `",
        "failed to resolve working directory `",
        "duplicate fixture key: file `",
        "failed to read `",
        "failed to read directory `",
        "path not found: `",
        "no .http files found in directory `",
        "failed to read CA certificate bundle `",
        "invalid CA certificate bundle `",
        "failed to read client certificate `",
        "invalid client certificate `",
        "failed to read client private key `",
        "invalid client private key `",
    ] {
        if let Some(rest) = message.strip_prefix(prefix) {
            if let Some(end) = rest.find('`') {
                context.file = Some(rest[..end].to_string());
            }
            return context;
        }
    }

    if message.starts_with("live ")
        && let Some(open) = message.find('`')
        && let Some(close) = message[open + 1..].find('`')
    {
        context.request = Some(message[open + 1..open + 1 + close].to_string());
    }

    context
}

fn parse_config_error_location(message: &str) -> Option<(String, usize, usize)> {
    let rest = message.strip_prefix("failed to parse config `")?;
    let end = rest.find('`')?;
    let file = rest[..end].to_string();
    let rest = &rest[end + 1..];
    let line_rest = rest.strip_prefix(" at line ")?;
    let comma = line_rest.find(',')?;
    let line = line_rest[..comma].parse().ok()?;
    let column_rest = line_rest[comma + 1..].strip_prefix(" column ")?;
    let colon = column_rest.find(':')?;
    let column = column_rest[..colon].parse().ok()?;
    Some((file, line, column))
}

fn parse_secret_store_parse_location(
    message: &str,
) -> Option<(String, Option<usize>, Option<usize>)> {
    let rest = message.strip_prefix("failed to parse ")?;
    let (head, _) = rest.split_once(": invalid secret store")?;
    if let Some((file, location)) = head.rsplit_once(" at line ") {
        let (line, column) = location.split_once(", column ")?;
        if let (Ok(line), Ok(column)) = (line.parse::<usize>(), column.parse::<usize>()) {
            return Some((file.to_string(), Some(line), Some(column)));
        }
    }
    Some((head.to_string(), None, None))
}

fn parse_env_location(message: &str) -> Option<(String, usize)> {
    let first = message.find(':')?;
    let file = &message[..first];
    if file.is_empty() || file.contains(char::is_whitespace) {
        return None;
    }
    let rest = &message[first + 1..];
    let second = rest.find(':')?;
    let line = rest[..second].parse().ok()?;
    if !rest[second + 1..].starts_with(' ') {
        return None;
    }
    Some((file.to_string(), line))
}

fn extract_variable(message: &str) -> Option<String> {
    for prefix in ["missing variable `", "missing secret `"] {
        if let Some(pos) = message.find(prefix) {
            let rest = &message[pos + prefix.len()..];
            if let Some(end) = rest.find('`') {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

fn is_path_guard_message(message: &str) -> bool {
    message.contains("is outside the server root")
        || message.contains("must be inside the server root")
}

fn extract_tls_context_file(message: &str) -> Option<String> {
    for marker in [
        "missing --client-key for `",
        "missing --client-cert for `",
        "missing client_key for `",
        "missing client_cert for `",
    ] {
        if let Some(rest) = message.split_once(marker).map(|(_, rest)| rest)
            && let Some(end) = rest.find('`')
        {
            return Some(rest[..end].to_string());
        }
    }
    if let Some(rest) = message
        .split_once("invalid client certificate/key identity (`")
        .map(|(_, rest)| rest)
        && let Some(end) = rest.find("` / ")
    {
        return Some(rest[..end].to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_guards_and_local_paths_are_contextualized() {
        for (message, code, file, argument) in [
            (
                "--config `../x.toml` is outside the server root",
                ErrorCode::Usage,
                "../x.toml",
                Some("config"),
            ),
            (
                "config `../x.toml` is outside the server root",
                ErrorCode::Usage,
                "../x.toml",
                Some("config"),
            ),
            (
                "--env-file `../x.env` is outside the server root",
                ErrorCode::Usage,
                "../x.env",
                Some("env_file"),
            ),
            (
                "--client-cert and --client-key must be provided together: missing --client-key for `cert.pem`",
                ErrorCode::Usage,
                "cert.pem",
                None,
            ),
            (
                "config client_cert and client_key must be set together: missing client_cert for `key.pem`",
                ErrorCode::Config,
                "key.pem",
                None,
            ),
            (
                "invalid client certificate/key identity (`cert.pem` / `key.pem`): bad",
                ErrorCode::Config,
                "cert.pem",
                None,
            ),
            (
                "failed to resolve server root `/x`: E",
                ErrorCode::Config,
                "/x",
                None,
            ),
            (
                "failed to resolve config `cfg.toml`: E",
                ErrorCode::Config,
                "cfg.toml",
                None,
            ),
            (
                "failed to resolve working directory `/x` for config discovery: E",
                ErrorCode::Config,
                "/x",
                None,
            ),
            (
                "failed to resolve --config `cfg.toml`: E",
                ErrorCode::Config,
                "cfg.toml",
                Some("config"),
            ),
            (
                "failed to download `out/x.bin`: download destination must be inside the server root",
                ErrorCode::Usage,
                "out/x.bin",
                None,
            ),
        ] {
            let err = SuziError::classify(message);
            assert_eq!(err.code, code, "{message}");
            assert_eq!(err.context.file.as_deref(), Some(file), "{message}");
            assert_eq!(err.context.argument.as_deref(), argument, "{message}");
        }
    }

    #[test]
    fn download_local_errors_are_io_and_keep_destination_context() {
        for (message, code, file) in [
            (
                "failed to create directory for download `out/x.bin`: E",
                ErrorCode::Io,
                "out/x.bin",
            ),
            (
                "failed to name temporary file for download `out/x.bin`: E",
                ErrorCode::Io,
                "out/x.bin",
            ),
            (
                "failed to download `out/x.bin`: E",
                ErrorCode::Io,
                "out/x.bin",
            ),
        ] {
            let err = SuziError::from_message(classify_result_error(message), message);
            assert_eq!(err.code, code, "{message}");
            assert_eq!(err.context.file.as_deref(), Some(file), "{message}");
        }
    }
}

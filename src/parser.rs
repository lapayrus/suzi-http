use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use regex::Regex;
use serde_json::{Number, Value};

use crate::jsonschema;

const MAX_SCHEMA_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct RequestFile {
    pub path: String,
    /// Directory containing the `.http` file; relative file directives resolve from here.
    pub base_dir: PathBuf,
    pub file_vars: BTreeMap<String, String>,
    pub requests: Vec<Request>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub name: String,
    pub method: String,
    pub url_template: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// Steps of a `WEBSOCKET` request, which has these instead of a body.
    pub steps: Option<Vec<Step>>,
    pub tags: Vec<String>,
    pub directives: Directives,
}

impl Request {
    /// Whether nothing about the response is checked, apart from a snapshot.
    pub(crate) fn has_no_assertions(&self) -> bool {
        self.directives.assertions.is_empty()
            && !self
                .steps
                .iter()
                .flatten()
                .any(|step| matches!(step, Step::Expect { .. } | Step::ExpectClose(_)))
    }
}

/// The method of a request that is a WebSocket exchange.
pub const WEBSOCKET: &str = "WEBSOCKET";

/// The method of a request that is a gRPC call.
pub const GRPC: &str = "GRPC";

/// One step of a WebSocket exchange. Steps run in order.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Send a text message.
    Send(String),
    /// Wait for the next message, whatever it is.
    Wait,
    /// Wait for a message that meets the condition, skipping others, and name it.
    Expect { name: String, condition: Assertion },
    /// Wait for the server to close the connection, with this code if there is one.
    ExpectClose(Option<u16>),
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Directives {
    pub assertions: Vec<Assertion>,
    pub captures: Vec<Capture>,
    pub token_directive: Option<OAuthDirective>,
    pub auth: Option<AuthDirective>,
    pub graphql: bool,
    pub graphql_variables: Option<String>,
    pub graphql_operation: Option<String>,
    /// Per-request timeout override in seconds (`# @timeout`).
    pub timeout: Option<u64>,
    /// Per-request redirect limit (`# @redirects`), 0 disables following.
    pub redirects: Option<u8>,
    /// Retry policy (`# @retry`).
    pub retry: Option<RetryDirective>,
    /// Re-send until every assertion passes (`# @poll`).
    pub poll: Option<PollDirective>,
    /// Raw request body file (`# @body-file`), relative to the `.http` file.
    pub body_file: Option<String>,
    /// Ordered multipart directives (`# @form-field` / `# @form-file`).
    pub form: Vec<FormPart>,
    /// Response download path (`# @download`), literal relative to the working directory or absolute.
    pub download: Option<String>,
    /// Stream SSE/NDJSON responses live (`# @stream`).
    pub stream: bool,
    /// Per-request redaction rules (`# @redact`).
    pub redactions: Vec<RedactDirective>,
    /// Where the messages of a `GRPC` request are defined (`# @proto`).
    pub proto: Option<ProtoDirective>,
    /// Compare the response with a saved copy (`# @snapshot`).
    pub snapshot: Option<SnapshotDirective>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactDirective {
    JsonPath(String),
    Header(String),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoDirective {
    /// The `.proto` file, relative to the `.http` file.
    pub path: String,
    /// More directories to find its imports in, relative to the `.http` file.
    pub imports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotDirective {
    /// JSONPaths whose values may change; the fields must still exist.
    pub ignore: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormPart {
    Field { name: String, value: String },
    File { name: String, path: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct RetryDirective {
    /// Total attempts including the first, 2..=10.
    pub attempts: u32,
    /// Base delay before the second attempt; later delays multiply by `backoff`.
    pub delay_ms: u64,
    /// Backoff factor, 1..=10.
    pub backoff: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollDirective {
    /// Total attempts including the first, 2..=100.
    pub attempts: u32,
    /// Fixed wait between attempts, 1ms..=60s.
    pub interval_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuthDirective {
    pub user: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OAuthDirective {
    pub token_url: String,
    pub grant: OAuthGrant,
}

#[derive(Debug, Clone, PartialEq)]
pub enum OAuthGrant {
    ClientCredentials {
        client_id: String,
        client_secret: String,
        scope: Option<String>,
    },
    RefreshToken {
        client_id: String,
        client_secret: Option<String>,
        refresh_token: String,
        scope: Option<String>,
    },
    AuthorizationCode {
        client_id: String,
        client_secret: Option<String>,
        code: String,
        redirect_uri: String,
        code_verifier: Option<String>,
        scope: Option<String>,
    },
    Browser {
        authorize_url: String,
        client_id: String,
        client_secret: Option<String>,
        scope: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Assertion {
    /// Directive text after `@assert `, trimmed, as written.
    pub expr: String,
    /// The named WebSocket message this is about; otherwise the response.
    pub message: Option<String>,
    pub target: AssertTarget,
    /// Set when a value with templates is resolved, to show if the assertion fails.
    pub expected: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AssertTarget {
    Status {
        op: CmpOp,
        code: u16,
    },
    /// `status == 2xx` or `status != 5xx`; `class` is the leading digit.
    StatusClass {
        op: CmpOp,
        class: u16,
    },
    Jsonpath {
        expr: String,
        op: JsonOp,
        literal: String,
    },
    JsonpathMatches {
        expr: String,
        regex: AssertRegex,
    },
    /// Ordering comparison against a JSON number.
    JsonpathNumber {
        expr: String,
        op: CmpOp,
        number: Number,
    },
    /// Item, character, or key count of an array, string, or object.
    JsonpathLength {
        expr: String,
        op: CmpOp,
        length: u64,
    },
    JsonpathExists {
        expr: String,
    },
    JsonpathType {
        expr: String,
        expected: JsonType,
    },
    Schema {
        schema: Value,
    },
    Header {
        name: String,
        op: JsonOp,
        literal: String,
    },
    HeaderMatches {
        name: String,
        regex: AssertRegex,
    },
    BodyContains {
        literal: String,
    },
    BodyMatches {
        regex: AssertRegex,
    },
    Duration {
        op: CmpOp,
        ms: u64,
    },
    /// An assertion whose value has `{{...}}` templates. A run resolves them into one of the other
    /// targets before it sends the request.
    Template {
        subject: AssertSubject,
        value: String,
    },
}

/// The part of an assertion before its value, for the forms whose value may have templates.
#[derive(Debug, Clone, PartialEq)]
pub enum AssertSubject {
    Status(CmpOp),
    Jsonpath { expr: String, op: JsonOp },
    JsonpathNumber { expr: String, op: CmpOp },
    JsonpathLength { expr: String, op: CmpOp },
    Header { name: String, op: JsonOp },
    BodyContains,
    Duration(CmpOp),
}

impl AssertSubject {
    /// What the value must be, or `None` when any text will do.
    pub(crate) fn needs(&self) -> Option<&'static str> {
        match self {
            Self::Status(op) if op.is_ordering() => Some("a status code"),
            Self::Status(_) => Some("a status code or a class such as 2xx"),
            Self::JsonpathNumber { .. } => Some("a number"),
            Self::JsonpathLength { .. } | Self::Duration(_) => Some("a non-negative integer"),
            Self::Jsonpath { .. } | Self::Header { .. } | Self::BodyContains => None,
        }
    }

    /// The assertion for a value without templates; `None` if it is not what the subject needs.
    pub(crate) fn target(&self, value: &str) -> Option<AssertTarget> {
        let count = || {
            let digits = value.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| value.parse::<u64>().ok()).flatten()
        };
        let literal = || value.to_string();
        Some(match self.clone() {
            Self::Status(op) => match value.as_bytes() {
                [digit @ b'1'..=b'5', b'x', b'x'] if !op.is_ordering() => {
                    AssertTarget::StatusClass {
                        op,
                        class: u16::from(digit - b'0'),
                    }
                }
                _ => AssertTarget::Status {
                    op,
                    code: match value.parse() {
                        Ok(code) => code,
                        Err(_) => crate::grpc::status_code(value)?,
                    },
                },
            },
            Self::Jsonpath { expr, op } => AssertTarget::Jsonpath {
                expr,
                op,
                literal: literal(),
            },
            Self::JsonpathNumber { expr, op } => AssertTarget::JsonpathNumber {
                expr,
                op,
                number: serde_json::from_str(value).ok()?,
            },
            Self::JsonpathLength { expr, op } => AssertTarget::JsonpathLength {
                expr,
                op,
                length: count()?,
            },
            Self::Header { name, op } => AssertTarget::Header {
                name,
                op,
                literal: literal(),
            },
            Self::BodyContains => AssertTarget::BodyContains { literal: literal() },
            Self::Duration(op) => AssertTarget::Duration { op, ms: count()? },
        })
    }

    /// The assertion for a value as written in the file.
    fn parse_value(self, raw: &str) -> Option<AssertTarget> {
        let value = match self.needs() {
            Some(_) => raw,
            None => strip_one_pair_of_quotes(raw),
        };
        if template_ranges(value).is_empty() {
            return self.target(value);
        }
        Some(AssertTarget::Template {
            subject: self,
            value: value.to_string(),
        })
    }
}

impl Assertion {
    /// Whether this needs the body as parsed JSON.
    pub(crate) fn reads_json(&self) -> bool {
        self.is_about_text()
            && !matches!(
                &self.target,
                AssertTarget::BodyContains { .. }
                    | AssertTarget::BodyMatches { .. }
                    | AssertTarget::Template {
                        subject: AssertSubject::BodyContains,
                        ..
                    }
            )
    }

    /// Whether this checks a body or message, not the status, headers, or duration.
    pub(crate) fn is_about_text(&self) -> bool {
        !matches!(
            &self.target,
            AssertTarget::Status { .. }
                | AssertTarget::StatusClass { .. }
                | AssertTarget::Header { .. }
                | AssertTarget::HeaderMatches { .. }
                | AssertTarget::Duration { .. }
                | AssertTarget::Template {
                    subject: AssertSubject::Status(_)
                        | AssertSubject::Header { .. }
                        | AssertSubject::Duration(_),
                    ..
                }
        )
    }

    /// The value, if it has templates to resolve.
    pub(crate) fn template(&self) -> Option<&str> {
        match &self.target {
            AssertTarget::Template { value, .. } => Some(value),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    fn parse(token: &str) -> Option<Self> {
        Some(match token {
            "==" => Self::Eq,
            "!=" => Self::Ne,
            "<" => Self::Lt,
            "<=" => Self::Le,
            ">" => Self::Gt,
            ">=" => Self::Ge,
            _ => return None,
        })
    }

    fn is_ordering(self) -> bool {
        !matches!(self, Self::Eq | Self::Ne)
    }

    /// Whether the operator accepts `actual.cmp(expected)`.
    pub fn accepts(self, ordering: Ordering) -> bool {
        match self {
            Self::Eq => ordering.is_eq(),
            Self::Ne => ordering.is_ne(),
            Self::Lt => ordering.is_lt(),
            Self::Le => ordering.is_le(),
            Self::Gt => ordering.is_gt(),
            Self::Ge => ordering.is_ge(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonOp {
    Eq,
    Ne,
    Contains,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonType {
    String,
    Number,
    Boolean,
    Array,
    Object,
    Null,
}

impl JsonType {
    fn parse(token: &str) -> Option<Self> {
        Some(match token {
            "string" => Self::String,
            "number" => Self::Number,
            "boolean" => Self::Boolean,
            "array" => Self::Array,
            "object" => Self::Object,
            "null" => Self::Null,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Array => "array",
            Self::Object => "object",
            Self::Null => "null",
        }
    }

    pub fn of(value: &Value) -> Self {
        match value {
            Value::String(_) => Self::String,
            Value::Number(_) => Self::Number,
            Value::Bool(_) => Self::Boolean,
            Value::Array(_) => Self::Array,
            Value::Object(_) => Self::Object,
            Value::Null => Self::Null,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AssertRegex {
    pattern: String,
    regex: Regex,
}

impl AssertRegex {
    fn compile(pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            pattern: pattern.to_string(),
            regex: Regex::new(pattern)?,
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.regex.is_match(text)
    }

    pub fn regex(&self) -> &Regex {
        &self.regex
    }
}

impl PartialEq for AssertRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Capture {
    pub name: String,
    /// The named WebSocket message this reads; otherwise the response.
    pub message: Option<String>,
    pub source: CaptureSource,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CaptureSource {
    Status,
    BodyRegex(AssertRegex),
    Jsonpath(String),
    Header(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub file: String,
    pub line: usize,
    pub message: String,
    /// How to fix the line, when that can be told. Never quotes the line.
    pub hint: Option<String>,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

/// Where a request sits in its file, plus what error recovery could not know about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestSpan {
    /// First line after the `###` separator (or the top of the file).
    pub first: usize,
    /// Request line.
    pub line: usize,
    /// Last line before the next `###` separator (or the end of the file).
    pub last: usize,
    /// A rejected directive was, or may have been, an `@assert` or `@snapshot`.
    pub broken_assert: bool,
}

/// Everything one pass over a file found. Requests with errors are kept as far as they parsed, so
/// they are fit for reporting but not for running.
#[derive(Debug, Clone, PartialEq)]
pub struct ParseReport {
    pub file: RequestFile,
    /// One span per entry of `file.requests`.
    pub spans: Vec<RequestSpan>,
    /// Every error, in line order.
    pub errors: Vec<ParseError>,
    /// Names that rejected lines appear to define, such as `token` in `# @capture token jsonpath`.
    pub doubtful_names: BTreeSet<String>,
}

/// Marker that parsing ended at its first error, which is in the sink.
struct Stopped;

/// Receives errors as they are found and decides whether parsing goes on.
struct ErrorSink {
    collect_all: bool,
    errors: Vec<(usize, String)>,
}

impl ErrorSink {
    fn report(&mut self, line: usize, message: impl Into<String>) -> Result<(), Stopped> {
        self.errors.push((line, message.into()));
        if self.collect_all {
            Ok(())
        } else {
            Err(Stopped)
        }
    }
}

pub fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_valid_tag(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_header_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Parse an `.http` file. `path` is used for display, file stem defaults, and errors.
/// Relative file directives resolve from the display path's parent.
pub fn parse_str(path: &str, content: &str) -> Result<RequestFile, ParseError> {
    let base_dir = Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    parse_str_at(path, &base_dir, content)
}

/// Parse an `.http` file with an explicit filesystem base directory for relative file directives.
/// Stops at the first error.
pub fn parse_str_at(path: &str, base_dir: &Path, content: &str) -> Result<RequestFile, ParseError> {
    let mut report = parse_file(path, base_dir, content, false);
    match report.errors.pop() {
        Some(error) => Err(error),
        None => Ok(report.file),
    }
}

/// Like [`parse_str_at`], but recover after each error and report all of them.
pub fn parse_all(path: &str, base_dir: &Path, content: &str) -> ParseReport {
    parse_file(path, base_dir, content, true)
}

fn parse_file(path: &str, base_dir: &Path, content: &str, collect_all: bool) -> ParseReport {
    let stem = Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("request")
        .to_string();
    let lines: Vec<&str> = content
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    // Split into segments at lines starting with `###`.
    struct Segment<'a> {
        separator_name: Option<String>,
        lines: Vec<(usize, &'a str)>,
    }

    let mut segments: Vec<Segment<'_>> = Vec::new();
    let mut current = Segment {
        separator_name: None,
        lines: Vec::new(),
    };
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed_start = line.trim_start();
        if let Some(rest) = trimmed_start.strip_prefix("###") {
            segments.push(current);
            let name = rest.trim();
            current = Segment {
                separator_name: if name.is_empty() {
                    None
                } else {
                    Some(name.to_string())
                },
                lines: Vec::new(),
            };
        } else {
            current.lines.push((line_no, *line));
        }
    }
    segments.push(current);

    let mut file_vars = BTreeMap::new();
    let mut requests = Vec::new();
    let mut spans = Vec::new();
    let mut sink = ErrorSink {
        collect_all,
        errors: Vec::new(),
    };
    for (idx, segment) in segments.into_iter().enumerate() {
        let vars = if idx == 0 { Some(&mut file_vars) } else { None };
        let outcome = parse_segment(
            &stem,
            base_dir,
            &segment.lines,
            segment.separator_name.as_deref(),
            vars,
            &mut requests,
            &mut spans,
            &mut sink,
        );
        if outcome.is_err() {
            break;
        }
    }

    let mut errors = sink.errors;
    // Checks that span a whole request report earlier lines after later ones.
    errors.sort_by_key(|(line, _)| *line);
    let doubtful_names = errors
        .iter()
        .filter_map(|(line, _)| intended_name(lines[line - 1]))
        .collect();
    ParseReport {
        file: RequestFile {
            path: path.to_string(),
            base_dir: base_dir.to_path_buf(),
            file_vars,
            requests,
        },
        spans,
        errors: errors
            .into_iter()
            .map(|(line, message)| ParseError {
                file: path.to_string(),
                line,
                hint: crate::hints::parse_hint(lines[line - 1], &message),
                message,
            })
            .collect(),
        doubtful_names,
    }
}

/// The name a rejected `@name ...` or `# @directive name ...` line was probably meant to define.
fn intended_name(line: &str) -> Option<String> {
    let line = line.trim();
    let rest = match line.strip_prefix("# @") {
        Some(directive) => directive.split_once(char::is_whitespace)?.1.trim_start(),
        None => line.strip_prefix('@')?.trim_start(),
    };
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    is_valid_ident(&rest[..end]).then(|| rest[..end].to_string())
}

/// Whether a malformed request line is a stray line, with the real request line still to come:
/// one follows directly, or after a blank line and at least one directive.
fn request_line_follows(lines: &[(usize, &str)]) -> bool {
    let (mut blank, mut directive) = (false, false);
    for (_, line) in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            blank = true;
        } else if trimmed.starts_with("# @") {
            directive = true;
        } else if (!blank || directive) && parse_request_line(line).is_some() {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn parse_segment(
    stem: &str,
    base_dir: &Path,
    lines: &[(usize, &str)],
    separator_name: Option<&str>,
    mut file_vars: Option<&mut BTreeMap<String, String>>,
    requests: &mut Vec<Request>,
    spans: &mut Vec<RequestSpan>,
    sink: &mut ErrorSink,
) -> Result<(), Stopped> {
    let mut name_directive: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut directives = Directives::default();
    let mut directive_lines = DirectiveLines::default();
    let mut broken_assert = false;
    let mut stray_lines: Option<bool> = None;
    let mut idx = 0;

    // Preamble: directives and comments until the request line.
    let mut request_line: Option<(usize, &str)> = None;
    let mut last_directive_line: Option<usize> = None;
    while idx < lines.len() {
        let (line_no, line) = lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            idx += 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# @") {
            last_directive_line = Some(line_no);
            let outcome = parse_directive(
                rest.trim(),
                base_dir,
                line_no,
                &mut name_directive,
                &mut tags,
                &mut directives,
                &mut directive_lines,
            );
            if let Err((line_no, message)) = outcome {
                broken_assert |= matches!(directive_keyword(rest), "assert" | "snapshot")
                    || message.starts_with("unknown directive");
                sink.report(line_no, message)?;
            }
            idx += 1;
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            // Comment before request line.
            idx += 1;
            continue;
        }
        if trimmed.starts_with('@') {
            let Some(vars) = file_vars.as_deref_mut() else {
                sink.report(
                    line_no,
                    "file variable outside file header: must appear before the first request and before any `###`",
                )?;
                idx += 1;
                continue;
            };
            match parse_file_var(trimmed) {
                Ok((name, value)) => {
                    vars.insert(name, value);
                }
                Err(message) => sink.report(line_no, message)?,
            }
            idx += 1;
            continue;
        }
        if sink.collect_all
            && parse_request_line(line).is_none()
            && *stray_lines.get_or_insert_with(|| request_line_follows(&lines[idx + 1..]))
        {
            sink.report(line_no, MALFORMED_REQUEST_LINE)?;
            idx += 1;
            continue;
        }
        request_line = Some((line_no, line));
        idx += 1;
        break;
    }

    let Some((req_line_no, req_line)) = request_line else {
        if let Some(line_no) = last_directive_line {
            sink.report(line_no, "directive without a request line")?;
        }
        return Ok(());
    };

    if !directives.graphql {
        let missing = match (
            directive_lines.graphql_variables,
            directive_lines.graphql_operation,
        ) {
            (Some(v), Some(o)) if v <= o => Some((v, "@graphql-variables")),
            (Some(_), Some(o)) => Some((o, "@graphql-operation")),
            (Some(v), None) => Some((v, "@graphql-variables")),
            (None, Some(o)) => Some((o, "@graphql-operation")),
            (None, None) => None,
        };
        if let Some((line_no, directive)) = missing {
            sink.report(line_no, format!("{directive} requires @graphql"))?;
        }
    }

    if let Some(line_no) = directive_lines.poll {
        if directives.assertions.is_empty() && !broken_assert {
            sink.report(line_no, "@poll requires at least one @assert to wait for")?;
        }
        if directives.stream || directives.download.is_some() {
            sink.report(
                line_no,
                "@poll cannot be combined with @stream or @download",
            )?;
        }
    }

    if let Some(line_no) = directive_lines.snapshot
        && directives.download.is_some()
    {
        sink.report(line_no, "@snapshot cannot be combined with @download")?;
    }

    let (method, url) = match parse_request_line(req_line) {
        Some(parts) => parts,
        None => {
            sink.report(req_line_no, MALFORMED_REQUEST_LINE)?;
            ("", req_line.trim())
        }
    };

    let name = if let Some(n) = name_directive {
        n
    } else if let Some(n) = separator_name {
        n.to_string()
    } else {
        format!("{}#{}", stem, requests.len() + 1)
    };

    if let Some(line_no) = directive_lines.snapshot
        && requests
            .iter()
            .any(|other| other.directives.snapshot.is_some() && other.name == name)
    {
        sink.report(
            line_no,
            "@snapshot needs a unique request name, and another request with @snapshot has the same one",
        )?;
    }

    // Headers until a blank line, then body until next separator/EOF.
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body_lines: Vec<(usize, &str)> = Vec::new();
    let mut in_body = false;
    while idx < lines.len() {
        let (line_no, line) = lines[idx];
        idx += 1;
        if in_body {
            body_lines.push((line_no, line));
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_body = true;
            continue;
        }
        if let Some(directive) = trimmed.strip_prefix("# @") {
            broken_assert |= matches!(directive_keyword(directive), "assert" | "snapshot");
            sink.report(line_no, "directive after request line")?;
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let Some((header_name, header_value)) = line.split_once(':') else {
            sink.report(line_no, "malformed header: expected `Name: value`")?;
            if starts_like_body(trimmed) {
                in_body = true;
                body_lines.push((line_no, line));
            }
            continue;
        };
        let header_name = header_name.trim();
        if header_name.is_empty() {
            sink.report(line_no, "malformed header: empty header name")?;
            continue;
        }
        if !is_valid_header_name(header_name) {
            sink.report(line_no, "malformed header: invalid header name")?;
            if starts_like_body(trimmed) {
                in_body = true;
                body_lines.push((line_no, line));
            }
            continue;
        }
        if !header_value
            .bytes()
            .all(|b| b == b'\t' || (32..=126).contains(&b))
        {
            sink.report(line_no, "malformed header: invalid header value")?;
            continue;
        }
        headers.push((header_name.to_string(), header_value.trim().to_string()));
    }

    let steps = if method == WEBSOCKET {
        Some(parse_steps(&body_lines, base_dir, sink)?)
    } else {
        None
    };
    for &(line_no, line) in &body_lines {
        if is_jetbrains_handler(line) {
            sink.report(
                line_no,
                "unsupported JetBrains response handler syntax: handler lines would be sent as the request body",
            )?;
        }
    }
    if let Some((line_no, line)) = body_lines.iter().find(|(_, line)| !line.trim().is_empty())
        && !is_jetbrains_handler(line)
        && is_jetbrains_file_body(line)
    {
        sink.report(
            *line_no,
            "unsupported JetBrains file body syntax: a body line starting with `<` would be sent as text",
        )?;
    }
    if let Some(message) = websocket_problem(method, url, &headers, steps.as_deref(), &directives) {
        sink.report(req_line_no, message)?;
    }
    if let Some(message) = grpc_problem(method, url, &headers, &directives) {
        sink.report(req_line_no, message)?;
    }
    let body = if steps.is_some() {
        None
    } else {
        let text: Vec<&str> = body_lines.iter().map(|(_, line)| *line).collect();
        trim_blank_lines(&text)
    };

    if directives.graphql && steps.is_none() && body.as_deref().is_none_or(|b| b.trim().is_empty())
    {
        sink.report(req_line_no, "empty @graphql query body")?;
    }

    if body.is_some() {
        if let Some(line_no) = directive_lines.body_file {
            sink.report(
                line_no,
                "@body-file cannot be combined with a literal request body",
            )?;
        }
        if let Some(line_no) = directive_lines.form {
            sink.report(
                line_no,
                "form directives cannot be combined with a literal request body",
            )?;
        }
    }

    spans.push(RequestSpan {
        first: lines[0].0,
        line: req_line_no,
        last: lines[lines.len() - 1].0,
        broken_assert,
    });
    requests.push(Request {
        name,
        method: method.to_string(),
        url_template: url.to_string(),
        headers,
        body,
        steps,
        tags,
        directives,
    });
    Ok(())
}

/// A body line that uses JetBrains HTTP Client request-body file syntax (`< path` or `<@ path`).
fn is_jetbrains_file_body(line: &str) -> bool {
    let line = line.trim_start();
    if let Some(rest) = line.strip_prefix("<@") {
        return rest.starts_with(char::is_whitespace);
    }
    line.strip_prefix('<')
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

/// A body line that uses JetBrains HTTP Client response-handler syntax.
fn is_jetbrains_handler(line: &str) -> bool {
    let line = line.trim_start();
    if let Some(rest) = line.strip_prefix(">>") {
        return rest.is_empty() || rest.starts_with(char::is_whitespace);
    }
    if let Some(rest) = line.strip_prefix('>')
        && rest.starts_with(char::is_whitespace)
    {
        let rest = rest.trim();
        if rest.starts_with("{%") {
            return true;
        }
        return !rest.is_empty() && !rest.contains(char::is_whitespace) && rest.ends_with(".js");
    }
    line.strip_prefix('<')
        .and_then(|rest| {
            (rest.starts_with(char::is_whitespace)).then(|| rest.trim_start().starts_with("{%"))
        })
        .unwrap_or(false)
}

const MALFORMED_REQUEST_LINE: &str = "malformed request line: expected uppercase METHOD and URL";

/// The first word of a directive, given the text after `# @`.
pub(crate) fn directive_keyword(directive: &str) -> &str {
    directive.split_whitespace().next().unwrap_or("")
}

/// A rejected header that opens JSON or markup means the blank line before the body is missing,
/// so the lines after it are not worth reporting as headers.
fn starts_like_body(line: &str) -> bool {
    line.starts_with(['{', '[', '<', '"'])
}

/// Parse a file-level `@name = value` line. Values are literal (no template resolution).
fn parse_file_var(line: &str) -> Result<(String, String), String> {
    let Some(rest) = line.strip_prefix('@') else {
        return Err("malformed file variable: expected `@name = value`".to_string());
    };
    let Some((name, value)) = rest.split_once('=') else {
        return Err("malformed file variable: expected `@name = value`".to_string());
    };
    let name = name.trim();
    if !is_valid_ident(name) {
        return Err(format!("invalid file variable name `{name}`"));
    }
    Ok((name.to_string(), value.trim().to_string()))
}

/// Non-overlapping outer `{{...}}` ranges (byte offsets, end exclusive), supporting nested
/// templates such as `{{base64:{{secret:TOKEN}}}}`. Linear even for unclosed inputs.
pub(crate) fn template_ranges(input: &str) -> Vec<(usize, usize)> {
    template_scan(input).0
}

/// Like `template_ranges`, but reject an unclosed opener when another template range would
/// resolve — otherwise `{{base64:{{secret:TOKEN}}` would resolve the inner secret and leave
/// mangled credentials as literal text.
pub(crate) fn template_ranges_checked(input: &str) -> Result<Vec<(usize, usize)>, String> {
    let (ranges, unclosed) = template_scan(input);
    if unclosed && !ranges.is_empty() {
        return Err("malformed template: unclosed `{{`".to_string());
    }
    Ok(ranges)
}

fn template_scan(input: &str) -> (Vec<(usize, usize)>, bool) {
    let mut stack = Vec::new();
    let mut pairs = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with("{{") {
            stack.push(i);
            i += 2;
        } else if input[i..].starts_with("}}") {
            if let Some(start) = stack.pop()
                && i + 2 > start + 4
            {
                pairs.push((start, i + 2));
            }
            i += 2;
        } else {
            let ch = input[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
    }
    let unclosed = !stack.is_empty();
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut out: Vec<(usize, usize)> = Vec::new();
    for pair in pairs {
        if out.last().is_none_or(|last| pair.0 >= last.1) {
            out.push(pair);
        }
    }
    (out, unclosed)
}

fn split_template_aware(input: &str) -> Vec<&str> {
    let ranges = template_ranges(input);
    let mut parts = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0;
    let mut range_index = 0;
    while i < input.len() {
        if ranges.get(range_index).is_some_and(|range| range.0 == i) {
            if start.is_none() {
                start = Some(i);
            }
            i = ranges[range_index].1;
            range_index += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            if let Some(s) = start.take() {
                parts.push(&input[s..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
        i += ch.len_utf8();
    }
    if let Some(s) = start {
        parts.push(&input[s..]);
    }
    parts
}

fn parse_request_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = split_template_aware(line).into_iter();
    let method = parts.next()?;
    let url = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !is_valid_header_name(method) || method.bytes().any(|b| b.is_ascii_lowercase()) {
        return None;
    }
    Some((method, url))
}

#[derive(Default)]
struct DirectiveLines {
    poll: Option<usize>,
    graphql_variables: Option<usize>,
    graphql_operation: Option<usize>,
    body_file: Option<usize>,
    form: Option<usize>,
    snapshot: Option<usize>,
}

fn parse_directive(
    body: &str,
    base_dir: &Path,
    line_no: usize,
    name_directive: &mut Option<String>,
    tags: &mut Vec<String>,
    directives: &mut Directives,
    directive_lines: &mut DirectiveLines,
) -> Result<(), (usize, String)> {
    let (keyword, rest) = match body.split_once(char::is_whitespace) {
        Some((keyword, rest)) => (keyword, rest.trim()),
        None => (body, ""),
    };
    match keyword {
        "name" => {
            if rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @name directive: expected a name".to_string(),
                ));
            }
            *name_directive = Some(rest.to_string());
        }
        "tag" => {
            if rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @tag directive: expected a tag name".to_string(),
                ));
            }
            if !is_valid_tag(rest) {
                return Err((line_no, format!("invalid @tag directive: `{rest}`")));
            }
            if !tags.iter().any(|tag| tag == rest) {
                tags.push(rest.to_string());
            }
        }
        "assert" => {
            let assertion = parse_assert(rest, base_dir).map_err(|message| (line_no, message))?;
            directives.assertions.push(assertion);
        }
        "capture" => {
            let capture = parse_capture(rest).map_err(|message| (line_no, message))?;
            directives.captures.push(capture);
        }
        "oauth" => {
            if directives.token_directive.is_some() {
                return Err((line_no, "duplicate @oauth directive".to_string()));
            }
            let directive = parse_token_directive(rest)
                .ok_or_else(|| (line_no, "malformed @oauth directive".to_string()))?;
            directives.token_directive = Some(directive);
        }
        "auth" => {
            if directives.auth.is_some() {
                return Err((line_no, "duplicate @auth directive".to_string()));
            }
            let auth = parse_auth(rest)
                .ok_or_else(|| (line_no, "malformed @auth directive".to_string()))?;
            directives.auth = Some(auth);
        }
        "timeout" => {
            if directives.timeout.is_some() {
                return Err((line_no, "duplicate @timeout directive".to_string()));
            }
            let timeout = parse_timeout(rest).map_err(|message| (line_no, message))?;
            directives.timeout = Some(timeout);
        }
        "redirects" => {
            if directives.redirects.is_some() {
                return Err((line_no, "duplicate @redirects directive".to_string()));
            }
            let redirects = parse_redirects(rest).map_err(|message| (line_no, message))?;
            directives.redirects = Some(redirects);
        }
        "retry" => {
            if directives.retry.is_some() {
                return Err((line_no, "duplicate @retry directive".to_string()));
            }
            let retry = parse_retry(rest).map_err(|message| (line_no, message))?;
            directives.retry = Some(retry);
        }
        "poll" => {
            if directives.poll.is_some() {
                return Err((line_no, "duplicate @poll directive".to_string()));
            }
            let poll = parse_poll(rest).map_err(|message| (line_no, message))?;
            directives.poll = Some(poll);
            directive_lines.poll = Some(line_no);
        }
        "graphql" => {
            if directives.graphql {
                return Err((line_no, "duplicate @graphql directive".to_string()));
            }
            // Set before the argument check so recovery does not also report "requires @graphql".
            directives.graphql = true;
            if !rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @graphql directive: expected no arguments".to_string(),
                ));
            }
        }
        "graphql-variables" => {
            if directives.graphql_variables.is_some() {
                return Err((
                    line_no,
                    "duplicate @graphql-variables directive".to_string(),
                ));
            }
            if rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @graphql-variables directive: expected JSON object".to_string(),
                ));
            }
            directives.graphql_variables = Some(rest.to_string());
            directive_lines.graphql_variables = Some(line_no);
        }
        "graphql-operation" => {
            if directives.graphql_operation.is_some() {
                return Err((
                    line_no,
                    "duplicate @graphql-operation directive".to_string(),
                ));
            }
            if rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @graphql-operation directive: expected an operation name"
                        .to_string(),
                ));
            }
            directives.graphql_operation = Some(rest.to_string());
            directive_lines.graphql_operation = Some(line_no);
        }
        "proto" => {
            if directives.proto.is_some() {
                return Err((line_no, "duplicate @proto directive".to_string()));
            }
            let mut paths = rest.split_whitespace().map(str::to_string);
            let Some(path) = paths.next().filter(|path| path.ends_with(".proto")) else {
                return Err((
                    line_no,
                    "malformed @proto directive: expected a .proto file".to_string(),
                ));
            };
            let imports: Vec<String> = paths.collect();
            for path in imports.iter().chain([&path]) {
                validate_relative_path(path, "@proto").map_err(|message| (line_no, message))?;
            }
            directives.proto = Some(ProtoDirective { path, imports });
        }
        "body-file" => {
            if directives.body_file.is_some() {
                return Err((line_no, "duplicate @body-file directive".to_string()));
            }
            if !directives.form.is_empty() {
                return Err((
                    line_no,
                    "@body-file cannot be combined with form directives".to_string(),
                ));
            }
            if rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @body-file directive: expected a path".to_string(),
                ));
            }
            validate_relative_path(rest, "@body-file").map_err(|message| (line_no, message))?;
            directives.body_file = Some(rest.to_string());
            directive_lines.body_file = Some(line_no);
        }
        "download" => {
            if directives.download.is_some() {
                return Err((line_no, "duplicate @download directive".to_string()));
            }
            if rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @download directive: expected a path".to_string(),
                ));
            }
            if rest.contains('\0') {
                return Err((line_no, format!("invalid @download path `{rest}`")));
            }
            directives.download = Some(rest.to_string());
        }
        "stream" => {
            if directives.stream {
                return Err((line_no, "duplicate @stream directive".to_string()));
            }
            if !rest.is_empty() {
                return Err((
                    line_no,
                    "malformed @stream directive: expected no arguments".to_string(),
                ));
            }
            directives.stream = true;
        }
        "redact" => {
            if directives.redactions.len() >= crate::redact::MAX_REDACTION_RULES {
                return Err((
                    line_no,
                    format!(
                        "at most {} @redact directives are allowed",
                        crate::redact::MAX_REDACTION_RULES
                    ),
                ));
            }
            let (kind, value) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            let value = value.trim();
            match kind {
                "jsonpath" => {
                    if value.is_empty() {
                        return Err((
                            line_no,
                            "malformed @redact jsonpath directive: expected a JSONPath".to_string(),
                        ));
                    }
                    crate::redact::validate_jsonpath(value).map_err(|problem| {
                        (line_no, format!("invalid @redact jsonpath: {problem}"))
                    })?;
                    directives
                        .redactions
                        .push(RedactDirective::JsonPath(value.to_string()));
                }
                "header" => {
                    if value.is_empty() {
                        return Err((
                            line_no,
                            "malformed @redact header directive: expected a header name"
                                .to_string(),
                        ));
                    }
                    crate::redact::validate_header_pattern(value).map_err(|problem| {
                        (line_no, format!("invalid @redact header: {problem}"))
                    })?;
                    directives
                        .redactions
                        .push(RedactDirective::Header(value.to_string()));
                }
                "regex" => {
                    if value.is_empty() {
                        return Err((
                            line_no,
                            "malformed @redact regex directive: expected a pattern".to_string(),
                        ));
                    }
                    crate::redact::validate_regex_pattern(value).map_err(|problem| {
                        (line_no, format!("invalid @redact regex: {problem}"))
                    })?;
                    directives
                        .redactions
                        .push(RedactDirective::Regex(value.to_string()));
                }
                _ => {
                    return Err((
                        line_no,
                        "malformed @redact directive: expected `jsonpath <expr>`, `header <name>`, or `regex <pattern>`".to_string(),
                    ));
                }
            }
        }
        "snapshot" => {
            if directives.snapshot.is_some() {
                return Err((line_no, "duplicate @snapshot directive".to_string()));
            }
            directive_lines.snapshot = Some(line_no);
            directives.snapshot = Some(parse_snapshot(rest).map_err(|message| (line_no, message))?);
        }
        "form-field" => {
            if directives.body_file.is_some() {
                return Err((
                    line_no,
                    "@form-field cannot be combined with @body-file".to_string(),
                ));
            }
            let Some((name, value)) = rest.split_once('=') else {
                return Err((
                    line_no,
                    // The value may be a credential, so it is never quoted.
                    "malformed @form-field directive: expected `name=value`".to_string(),
                ));
            };
            if !is_valid_header_name(name) {
                return Err((line_no, "invalid @form-field name".to_string()));
            }
            directives.form.push(FormPart::Field {
                name: name.to_string(),
                value: value.to_string(),
            });
            directive_lines.form.get_or_insert(line_no);
        }
        "form-file" => {
            if directives.body_file.is_some() {
                return Err((
                    line_no,
                    "@form-file cannot be combined with @body-file".to_string(),
                ));
            }
            let Some((name, path)) = rest.split_once('=') else {
                return Err((
                    line_no,
                    format!("malformed @form-file directive: expected `name=path`, got `{rest}`"),
                ));
            };
            if !is_valid_header_name(name) {
                return Err((line_no, format!("invalid @form-file name `{name}`")));
            }
            if path.is_empty() {
                return Err((
                    line_no,
                    "malformed @form-file directive: expected a path".to_string(),
                ));
            }
            validate_relative_path(path, "@form-file").map_err(|message| (line_no, message))?;
            directives.form.push(FormPart::File {
                name: name.to_string(),
                path: path.to_string(),
            });
            directive_lines.form.get_or_insert(line_no);
        }
        _ => {
            // `# @token=value` is one word, so quote only the part before `=`.
            let name = keyword.split('=').next().unwrap_or(keyword);
            return Err((line_no, format!("unknown directive: `# @{name}`")));
        }
    }
    Ok(())
}

pub(crate) fn validate_relative_path(path: &str, directive: &str) -> Result<(), String> {
    if path.contains('\0') {
        return Err(format!("invalid {directive} path `{path}`"));
    }
    if Path::new(path).is_absolute() {
        return Err(format!("{directive} path must be relative: `{path}`"));
    }
    let mut depth = 0usize;
    for component in Path::new(path).components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(format!(
                        "{directive} path escapes the request directory: `{path}`"
                    ));
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!("{directive} path must be relative: `{path}`"));
            }
        }
    }
    Ok(())
}

fn parse_timeout(rest: &str) -> Result<u64, String> {
    let malformed = || format!("malformed @timeout directive: `{rest}`");
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 1 || !tokens[0].bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let secs: u64 = tokens[0].parse().map_err(|_| malformed())?;
    if secs == 0
        || std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(secs))
            .is_none()
    {
        return Err(malformed());
    }
    Ok(secs)
}

fn parse_redirects(rest: &str) -> Result<u8, String> {
    let malformed = || format!("malformed @redirects directive: `{rest}`");
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 1 || !tokens[0].bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let limit: u8 = tokens[0].parse().map_err(|_| malformed())?;
    if limit > 100 {
        return Err(malformed());
    }
    Ok(limit)
}

fn parse_retry(rest: &str) -> Result<RetryDirective, String> {
    let malformed = || format!("malformed @retry directive: `{rest}`");
    let mut tokens = rest.split_whitespace();
    let attempts_token = tokens.next().ok_or_else(malformed)?;
    if !attempts_token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let attempts: u32 = attempts_token.parse().map_err(|_| malformed())?;
    if !(2..=10).contains(&attempts) {
        return Err(malformed());
    }
    let mut delay_ms: Option<u64> = None;
    let mut backoff: Option<u32> = None;
    for token in tokens {
        let (key, value) = token.split_once('=').ok_or_else(malformed)?;
        match key {
            "delay" => {
                if delay_ms.is_some() {
                    return Err(malformed());
                }
                delay_ms = Some(parse_retry_delay(value).ok_or_else(malformed)?);
            }
            "backoff" => {
                if backoff.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(malformed());
                }
                let factor: u32 = value.parse().map_err(|_| malformed())?;
                if !(1..=10).contains(&factor) {
                    return Err(malformed());
                }
                backoff = Some(factor);
            }
            _ => return Err(malformed()),
        }
    }
    Ok(RetryDirective {
        attempts,
        delay_ms: delay_ms.unwrap_or(250),
        backoff: backoff.unwrap_or(1),
    })
}

fn parse_poll(rest: &str) -> Result<PollDirective, String> {
    let malformed = || {
        format!(
            "malformed @poll directive: `{rest}` (expected <2..100> [interval=<N>ms|<N>s], interval at most 60s)"
        )
    };
    let mut tokens = rest.split_whitespace();
    let attempts = tokens
        .next()
        .filter(|token| token.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|token| token.parse::<u32>().ok())
        .filter(|attempts| (2..=100).contains(attempts))
        .ok_or_else(malformed)?;
    let interval_ms = match tokens.next() {
        None => 1_000,
        Some(token) => token
            .strip_prefix("interval=")
            .and_then(parse_retry_delay)
            .filter(|ms| *ms <= 60_000)
            .ok_or_else(malformed)?,
    };
    if tokens.next().is_some() {
        return Err(malformed());
    }
    Ok(PollDirective {
        attempts,
        interval_ms,
    })
}

fn parse_retry_delay(value: &str) -> Option<u64> {
    if let Some(number) = value.strip_suffix("ms") {
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ms: u64 = number.parse().ok()?;
        return (ms > 0).then_some(ms);
    }
    let number = value.strip_suffix('s')?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: u64 = number.parse().ok()?;
    let ms = secs.checked_mul(1000)?;
    (ms > 0).then_some(ms)
}

fn parse_auth(rest: &str) -> Option<AuthDirective> {
    let mut tokens = split_template_aware(rest).into_iter();
    if tokens.next()? != "basic" {
        return None;
    }
    let mut user = None;
    let mut password = None;
    for token in tokens {
        let (key, value) = token.split_once('=')?;
        if value.is_empty() {
            return None;
        }
        match key {
            "user" => {
                if user.replace(value.to_string()).is_some() {
                    return None;
                }
            }
            "password" => {
                if password.replace(value.to_string()).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(AuthDirective {
        user: user?,
        password: password?,
    })
}

fn parse_token_directive(rest: &str) -> Option<OAuthDirective> {
    let mut tokens = split_template_aware(rest).into_iter();
    let flow = tokens.next()?;
    let token_url = tokens.next()?.to_string();
    let allowed: &[&str] = match flow {
        "client_credentials" => &["client_id", "client_secret", "scope"],
        "refresh_token" => &["client_id", "client_secret", "refresh_token", "scope"],
        "authorization_code" => &[
            "client_id",
            "client_secret",
            "code",
            "redirect_uri",
            "code_verifier",
            "scope",
        ],
        "browser" => &["authorize_url", "client_id", "client_secret", "scope"],
        _ => return None,
    };
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for token in tokens {
        let (key, value) = token.split_once('=')?;
        if key.is_empty() || value.is_empty() || !allowed.contains(&key) {
            return None;
        }
        if fields.insert(key.to_string(), value.to_string()).is_some() {
            return None;
        }
    }
    let mut take = |key: &str| fields.remove(key);
    let grant = match flow {
        "client_credentials" => OAuthGrant::ClientCredentials {
            client_id: take("client_id")?,
            client_secret: take("client_secret")?,
            scope: take("scope"),
        },
        "refresh_token" => OAuthGrant::RefreshToken {
            client_id: take("client_id")?,
            client_secret: take("client_secret"),
            refresh_token: take("refresh_token")?,
            scope: take("scope"),
        },
        "authorization_code" => OAuthGrant::AuthorizationCode {
            client_id: take("client_id")?,
            client_secret: take("client_secret"),
            code: take("code")?,
            redirect_uri: take("redirect_uri")?,
            code_verifier: take("code_verifier"),
            scope: take("scope"),
        },
        "browser" => {
            let authorize_url = take("authorize_url")?;
            if !is_valid_oauth_url(&token_url) || !is_valid_oauth_url(&authorize_url) {
                return None;
            }
            OAuthGrant::Browser {
                authorize_url,
                client_id: take("client_id")?,
                client_secret: take("client_secret"),
                scope: take("scope"),
            }
        }
        _ => return None,
    };
    Some(OAuthDirective { token_url, grant })
}

/// Validate an OAuth URL token: literal URLs must be absolute http(s) with a host;
/// templated URLs are accepted when the fixed structure stays sensible.
fn is_valid_oauth_url(raw: &str) -> bool {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    if raw.starts_with("http://") || raw.starts_with("https://") {
        let Some(candidate) = template_safe_url(raw) else {
            return false;
        };
        let Ok(url) = url::Url::parse(&candidate) else {
            return false;
        };
        return matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some_and(|host| !host.is_empty());
    }
    if raw.starts_with("{{") {
        let Some(close) = raw.find("}}") else {
            return false;
        };
        if raw[2..close].trim().is_empty() || template_safe_url(raw).is_none() {
            return false;
        }
        let rest = &raw[close + 2..];
        return rest.is_empty()
            || rest.starts_with('/')
            || rest.starts_with('?')
            || rest.starts_with('#');
    }
    false
}

fn template_safe_url(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}")?;
        if after[..end].trim().is_empty() {
            return None;
        }
        out.push('1');
        rest = &after[end + 2..];
    }
    if rest.contains("}}") {
        return None;
    }
    out.push_str(rest);
    Some(out)
}

fn parse_assert(rest: &str, base_dir: &Path) -> Result<Assertion, String> {
    let expr = rest.trim();
    let malformed = || format!("malformed @assert directive: `{}`", expr);
    if expr.is_empty() {
        return Err(malformed());
    }
    let compile = |pattern: &str| -> Result<AssertRegex, String> {
        AssertRegex::compile(pattern)
            .map_err(|err| format!("invalid regex in @assert directive: `{pattern}`: {err}"))
    };
    if let Some((name, condition)) = split_message(expr).ok_or_else(malformed)? {
        let inner = parse_assert(condition, base_dir)?;
        if inner.message.is_some() || !inner.is_about_text() {
            return Err(malformed());
        }
        return Ok(Assertion {
            expr: expr.to_string(),
            message: Some(name.to_string()),
            ..inner
        });
    }
    let target = if let Some(schema_rest) = expr.strip_prefix("schema") {
        if !schema_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let spec = schema_rest.trim();
        if spec.is_empty() {
            return Err(malformed());
        }
        let schema = load_schema_spec(spec, base_dir)
            .map_err(|err| format!("invalid @assert schema directive: {err}"))?;
        jsonschema::check_schema(&schema)
            .map_err(|err| format!("invalid @assert schema directive: {err}"))?;
        AssertTarget::Schema { schema }
    } else if let Some(status_rest) = expr.strip_prefix("status") {
        if !status_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let (op, value) = split_first_token(status_rest).ok_or_else(malformed)?;
        AssertSubject::Status(CmpOp::parse(op).ok_or_else(malformed)?)
            .parse_value(value.trim())
            .ok_or_else(malformed)?
    } else if let Some(duration_rest) = expr.strip_prefix("duration") {
        if !duration_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let (op, value) = split_first_token(duration_rest).ok_or_else(malformed)?;
        let op = CmpOp::parse(op)
            .filter(|op| op.is_ordering())
            .ok_or_else(malformed)?;
        AssertSubject::Duration(op)
            .parse_value(value.trim())
            .ok_or_else(malformed)?
    } else if let Some(body_rest) = expr.strip_prefix("body") {
        if !body_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let body_rest = body_rest.trim_start();
        let (op_token, arg_rest) = split_first_token(body_rest).ok_or_else(malformed)?;
        let arg = arg_rest.trim();
        if arg.is_empty() {
            return Err(malformed());
        }
        match op_token {
            "contains" => AssertSubject::BodyContains
                .parse_value(arg)
                .ok_or_else(malformed)?,
            "matches" => AssertTarget::BodyMatches {
                regex: compile(arg)?,
            },
            _ => return Err(malformed()),
        }
    } else if let Some(json_rest) = expr.strip_prefix("jsonpath") {
        if !json_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let json_rest = json_rest.trim_start();
        let (path_expr, after_expr) = split_jsonpath(json_rest).ok_or_else(malformed)?;
        if path_expr.is_empty() {
            return Err(malformed());
        }
        let after_expr = after_expr.trim();
        if after_expr.is_empty() {
            return Err(malformed());
        }
        if after_expr == "exists" {
            AssertTarget::JsonpathExists {
                expr: path_expr.to_string(),
            }
        } else if let Some(type_rest) = after_expr.strip_prefix("type") {
            if !type_rest.starts_with(char::is_whitespace) {
                return Err(malformed());
            }
            let tokens: Vec<&str> = type_rest.split_whitespace().collect();
            if tokens.len() != 1 {
                return Err(malformed());
            }
            let expected = JsonType::parse(tokens[0]).ok_or_else(malformed)?;
            AssertTarget::JsonpathType {
                expr: path_expr.to_string(),
                expected,
            }
        } else {
            let (op_token, literal_rest) = split_first_token(after_expr).ok_or_else(malformed)?;
            let literal_raw = literal_rest.trim();
            if literal_raw.is_empty() {
                return Err(malformed());
            }
            if op_token == "matches" {
                AssertTarget::JsonpathMatches {
                    expr: path_expr.to_string(),
                    regex: compile(literal_raw)?,
                }
            } else if op_token == "length" {
                let (op_token, count) = split_first_token(literal_raw).ok_or_else(malformed)?;
                AssertSubject::JsonpathLength {
                    expr: path_expr.to_string(),
                    op: CmpOp::parse(op_token).ok_or_else(malformed)?,
                }
                .parse_value(count.trim())
                .ok_or_else(malformed)?
            } else {
                let expr = path_expr.to_string();
                let subject = match CmpOp::parse(op_token).filter(|op| op.is_ordering()) {
                    Some(op) => AssertSubject::JsonpathNumber { expr, op },
                    None => AssertSubject::Jsonpath {
                        expr,
                        op: parse_op(op_token).ok_or_else(malformed)?,
                    },
                };
                subject.parse_value(literal_raw).ok_or_else(malformed)?
            }
        }
    } else if let Some(header_rest) = expr.strip_prefix("header") {
        if !header_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let header_rest = header_rest.trim_start();
        let (name, after_name) = split_first_token(header_rest).ok_or_else(malformed)?;
        if !is_valid_header_name(name) {
            return Err(malformed());
        }
        let after_name = after_name.trim_start();
        let (op_token, literal_rest) = split_first_token(after_name).ok_or_else(malformed)?;
        let literal_raw = literal_rest.trim();
        if literal_raw.is_empty() {
            return Err(malformed());
        }
        if op_token == "matches" {
            AssertTarget::HeaderMatches {
                name: name.to_string(),
                regex: compile(literal_raw)?,
            }
        } else {
            AssertSubject::Header {
                name: name.to_string(),
                op: parse_op(op_token).ok_or_else(malformed)?,
            }
            .parse_value(literal_raw)
            .ok_or_else(malformed)?
        }
    } else {
        return Err(malformed());
    };
    Ok(Assertion {
        expr: expr.to_string(),
        message: None,
        target,
        expected: None,
    })
}

fn load_schema_spec(spec: &str, base_dir: &Path) -> Result<Value, String> {
    let inline =
        spec.starts_with('{') || spec.starts_with('[') || spec == "true" || spec == "false";
    if inline {
        serde_json::from_str(spec).map_err(|err| format!("invalid inline JSON schema: {err}"))
    } else {
        let (_, size) = confined_file_metadata(base_dir, spec, "schema file")?;
        if size > MAX_SCHEMA_FILE_BYTES {
            return Err(format!(
                "schema file `{spec}` exceeds {MAX_SCHEMA_FILE_BYTES} bytes"
            ));
        }
        let content = read_confined_file(base_dir, spec, "schema file")?;
        serde_json::from_slice(&content)
            .map_err(|err| format!("invalid JSON schema file `{spec}`: {err}"))
    }
}

pub(crate) fn confined_file_metadata(
    base_dir: &Path,
    relative: &str,
    label: &str,
) -> Result<(PathBuf, u64), String> {
    let base = fs::canonicalize(base_dir)
        .map_err(|err| format!("failed to read {label} `{relative}`: {err}"))?;
    let joined = base_dir.join(relative);
    let target = fs::canonicalize(&joined)
        .map_err(|err| format!("failed to read {label} `{relative}`: {err}"))?;
    if !target.starts_with(&base) {
        return Err(format!(
            "{label} `{relative}` escapes the request directory"
        ));
    }
    let metadata = fs::metadata(&target)
        .map_err(|err| format!("failed to read {label} `{relative}`: {err}"))?;
    if !metadata.is_file() {
        return Err(format!("{label} `{relative}` is not a regular file"));
    }
    Ok((target, metadata.len()))
}

pub(crate) fn read_confined_file(
    base_dir: &Path,
    relative: &str,
    label: &str,
) -> Result<Vec<u8>, String> {
    let (target, _) = confined_file_metadata(base_dir, relative, label)?;
    fs::read(&target).map_err(|err| format!("failed to read {label} `{relative}`: {err}"))
}

fn parse_capture(rest: &str) -> Result<Capture, String> {
    let malformed = || format!("malformed @capture directive: `{}`", rest.trim());
    let (name, after_name) = split_first_token(rest.trim()).ok_or_else(malformed)?;
    if !is_valid_ident(name) {
        return Err(malformed());
    }
    let after_name = after_name.trim_start();
    let after_eq = after_name.strip_prefix('=').ok_or_else(malformed)?;
    let after_eq = after_eq.trim_start();
    let (message, after_eq) = match split_message(after_eq).ok_or_else(malformed)? {
        Some((message, source)) => (Some(message.to_string()), source),
        None => (None, after_eq),
    };
    let source = if after_eq == "status" {
        CaptureSource::Status
    } else if let Some(header_rest) = after_eq.strip_prefix("header") {
        if !header_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let header_name = header_rest.trim();
        if !is_valid_header_name(header_name) {
            return Err(malformed());
        }
        CaptureSource::Header(header_name.to_string())
    } else if let Some(jsonpath_rest) = after_eq.strip_prefix("jsonpath") {
        if !jsonpath_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let expr = jsonpath_rest.trim();
        if expr.is_empty() {
            return Err(malformed());
        }
        CaptureSource::Jsonpath(expr.to_string())
    } else if let Some(body_rest) = after_eq.strip_prefix("body") {
        if !body_rest.starts_with(char::is_whitespace) {
            return Err(malformed());
        }
        let (op, pattern_rest) = split_first_token(body_rest).ok_or_else(malformed)?;
        if op != "regex" {
            return Err(malformed());
        }
        let pattern = pattern_rest.trim();
        if pattern.is_empty() {
            return Err(malformed());
        }
        let regex = AssertRegex::compile(pattern)
            .map_err(|err| format!("invalid regex in @capture directive: `{pattern}`: {err}"))?;
        CaptureSource::BodyRegex(regex)
    } else {
        return Err(malformed());
    };
    if message.is_some() && matches!(source, CaptureSource::Status | CaptureSource::Header(_)) {
        return Err(malformed());
    }
    Ok(Capture {
        name: name.to_string(),
        message,
        source,
    })
}

/// Split `message <name> <rest>`. `Some(None)` when the text does not start with `message`, `None`
/// when it does but is malformed.
fn split_message(text: &str) -> Option<Option<(&str, &str)>> {
    let Some(rest) = text.strip_prefix("message") else {
        return Some(None);
    };
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let (name, rest) = split_first_token(rest)?;
    let rest = rest.trim();
    (is_valid_ident(name) && !rest.is_empty()).then_some(Some((name, rest)))
}

/// Parse the part of a `WEBSOCKET` request after its headers.
fn parse_steps(
    lines: &[(usize, &str)],
    base_dir: &Path,
    sink: &mut ErrorSink,
) -> Result<Vec<Step>, Stopped> {
    let mut steps: Vec<Step> = Vec::new();
    let mut names: BTreeSet<&str> = BTreeSet::new();
    let mut text: Vec<&str> = Vec::new();
    let flush = |text: &mut Vec<&str>, steps: &mut Vec<Step>| {
        if let Some(message) = trim_blank_lines(text) {
            steps.push(Step::Send(message));
        }
        text.clear();
    };
    for &(line_no, line) in lines {
        let after_close = matches!(steps.last(), Some(Step::ExpectClose(_)));
        if after_close && !line.trim().is_empty() {
            sink.report(line_no, "`=== expect-close` must be the last step")?;
            break;
        }
        let Some(marker) = line.strip_prefix("===") else {
            text.push(line);
            continue;
        };
        flush(&mut text, &mut steps);
        let marker = marker.trim();
        let (keyword, rest) = marker
            .split_once(char::is_whitespace)
            .unwrap_or((marker, ""));
        let rest = rest.trim();
        match keyword {
            "" => {}
            "wait-for-server" if rest.is_empty() => steps.push(Step::Wait),
            "expect" => {
                let Some((name, condition)) =
                    split_first_token(rest).filter(|(name, _)| is_valid_ident(name))
                else {
                    sink.report(line_no, MALFORMED_STEP)?;
                    continue;
                };
                if !names.insert(name) {
                    sink.report(line_no, format!("message name `{name}` is already used"))?;
                }
                match parse_assert(condition, base_dir) {
                    Ok(condition) if condition.message.is_none() && condition.is_about_text() => {
                        steps.push(Step::Expect {
                            name: name.to_string(),
                            condition,
                        });
                    }
                    Ok(_) => sink.report(
                        line_no,
                        "`=== expect` needs a `jsonpath`, `body`, or `schema` condition",
                    )?,
                    Err(message) => sink.report(
                        line_no,
                        message.replace("@assert directive", "`=== expect` condition"),
                    )?,
                }
            }
            "expect-close" if rest.is_empty() => steps.push(Step::ExpectClose(None)),
            "expect-close" => match rest.parse::<u16>() {
                Ok(code @ 1000..=4999) => steps.push(Step::ExpectClose(Some(code))),
                _ => sink.report(line_no, "`=== expect-close` needs a code from 1000 to 4999")?,
            },
            _ => sink.report(line_no, MALFORMED_STEP)?,
        }
    }
    flush(&mut text, &mut steps);
    Ok(steps)
}

const MALFORMED_STEP: &str = "malformed WebSocket step: expected `===`, `=== wait-for-server`, `=== expect <name> <condition>`, or `=== expect-close [code]`";

/// Why a request with these parts cannot be a WebSocket exchange, or refers to messages it has not.
fn websocket_problem(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    steps: Option<&[Step]>,
    directives: &Directives,
) -> Option<String> {
    let mut messages = (directives.assertions.iter().map(|a| a.message.as_deref()))
        .chain(directives.captures.iter().map(|c| c.message.as_deref()));
    let Some(steps) = steps else {
        if messages.any(|message| message.is_some()) {
            return Some("`message` needs a WEBSOCKET request".to_string());
        }
        let lower = url.to_ascii_lowercase();
        return (lower.starts_with("ws://") || lower.starts_with("wss://"))
            .then(|| format!("use {WEBSOCKET} instead of {method} for a ws:// or wss:// URL"));
    };
    let unsupported = [
        ("@body-file", directives.body_file.is_some()),
        ("form directives", !directives.form.is_empty()),
        ("@download", directives.download.is_some()),
        ("@graphql", directives.graphql),
        ("@stream", directives.stream),
        ("@redirects", directives.redirects.is_some()),
        ("@poll", directives.poll.is_some()),
        ("@snapshot", directives.snapshot.is_some()),
    ];
    if let Some((directive, _)) = unsupported.iter().find(|(_, used)| *used) {
        return Some(format!("{directive} cannot be used with {WEBSOCKET}"));
    }
    const OWN_HEADERS: [&str; 6] = [
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-accept",
        "sec-websocket-extensions",
    ];
    if let Some((name, _)) = headers
        .iter()
        .find(|(name, _)| OWN_HEADERS.contains(&name.to_ascii_lowercase().as_str()))
    {
        return Some(format!(
            "suzi sets the `{name}` header of a {WEBSOCKET} request"
        ));
    }
    let known = |name: &str| {
        steps
            .iter()
            .any(|step| matches!(step, Step::Expect { name: known, .. } if known == name))
    };
    if let Some(name) = messages.flatten().find(|name| !known(name)) {
        return Some(format!("no `=== expect {name}` step names this message"));
    }
    let about_body = directives
        .assertions
        .iter()
        .any(|a| a.message.is_none() && a.is_about_text())
        || directives.captures.iter().any(|c| {
            c.message.is_none()
                && matches!(
                    c.source,
                    CaptureSource::BodyRegex(_) | CaptureSource::Jsonpath(_)
                )
        });
    (about_body && !steps.is_empty()).then(|| {
        "a WebSocket exchange has no body: use `message <name>` before `jsonpath`, `body`, or `schema`"
            .to_string()
    })
}

/// Why a request with these parts cannot be a gRPC call, or needs one.
fn grpc_problem(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    directives: &Directives,
) -> Option<String> {
    if method != GRPC {
        if directives.proto.is_some() {
            return Some("@proto needs a GRPC request".to_string());
        }
        let named = |assertion: &Assertion| {
            matches!(assertion.target, AssertTarget::Status { .. })
                && assertion.expr.ends_with(|c: char| !c.is_ascii_digit())
        };
        return directives
            .assertions
            .iter()
            .any(named)
            .then(|| "status names such as NOT_FOUND need a GRPC request".to_string());
    }
    if directives.proto.is_none() {
        return Some("a GRPC request needs `# @proto <file.proto>`".to_string());
    }
    let unsupported = [
        ("@body-file", directives.body_file.is_some()),
        ("form directives", !directives.form.is_empty()),
        ("@download", directives.download.is_some()),
        ("@graphql", directives.graphql),
        ("@stream", directives.stream),
        ("@redirects", directives.redirects.is_some()),
    ];
    if let Some((directive, _)) = unsupported.iter().find(|(_, used)| *used) {
        return Some(format!("{directive} cannot be used with {GRPC}"));
    }
    let lower = url.to_ascii_lowercase();
    if !["http://", "https://", "{{"]
        .iter()
        .any(|start| lower.starts_with(start))
    {
        return Some(
            "a GRPC URL must start with http:// (plaintext) or https:// (TLS)".to_string(),
        );
    }
    const OWN_HEADERS: [&str; 5] = [
        "content-type",
        "te",
        "grpc-timeout",
        "grpc-encoding",
        "grpc-accept-encoding",
    ];
    if let Some((name, _)) = headers
        .iter()
        .find(|(name, _)| OWN_HEADERS.contains(&name.to_ascii_lowercase().as_str()))
    {
        return Some(format!("suzi sets the `{name}` header of a {GRPC} request"));
    }
    let http_status = |assertion: &Assertion| match assertion.target {
        AssertTarget::Status { code, .. } => code > crate::grpc::UNAUTHENTICATED,
        AssertTarget::StatusClass { .. } => true,
        _ => false,
    };
    directives.assertions.iter().any(http_status).then(|| {
        "the status of a GRPC request is a gRPC code: 0 to 16, or a name such as OK or NOT_FOUND"
            .to_string()
    })
}

/// The lines without blank ones at the start and end; `None` if nothing is left.
fn trim_blank_lines(lines: &[&str]) -> Option<String> {
    let start = lines.iter().position(|line| !line.trim().is_empty())?;
    let end = lines.iter().rposition(|line| !line.trim().is_empty())?;
    Some(lines[start..=end].join("\n"))
}

fn parse_snapshot(rest: &str) -> Result<SnapshotDirective, String> {
    let malformed = || {
        "malformed @snapshot directive: expected no arguments or `ignore` and JSONPaths".to_string()
    };
    if rest.is_empty() {
        return Ok(SnapshotDirective::default());
    }
    // The space ends the last path, so that whitespace inside its brackets does not.
    let paths = format!("{} ", rest.strip_prefix("ignore").ok_or_else(malformed)?);
    if !paths.starts_with(char::is_whitespace) {
        return Err(malformed());
    }
    let mut paths = paths.as_str();
    let mut ignore = Vec::new();
    while let Some((path, after)) = split_jsonpath(paths) {
        if jsonpath_rust::parser::parse_json_path(path).is_err() {
            return Err(format!("invalid JSONPath in @snapshot directive: `{path}`"));
        }
        ignore.push(path.to_string());
        paths = after;
    }
    if ignore.is_empty() {
        return Err(malformed());
    }
    Ok(SnapshotDirective { ignore })
}

fn parse_op(token: &str) -> Option<JsonOp> {
    match token {
        "==" => Some(JsonOp::Eq),
        "!=" => Some(JsonOp::Ne),
        "contains" => Some(JsonOp::Contains),
        _ => None,
    }
}

/// Split a JSONPath from what follows it. Whitespace inside `[...]` belongs to the path, so
/// filters such as `$.items[?(@.price > 10)]` stay whole. An unclosed bracket or quote is never
/// a valid path and falls back to the first whitespace.
fn split_jsonpath(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let mut depth = 0usize;
    let mut quote = None;
    let mut chars = s.char_indices();
    while let Some((pos, c)) = chars.next() {
        match (quote, c) {
            (Some(_), '\\') => {
                chars.next();
            }
            (Some(open), _) if c == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') if depth > 0 => quote = Some(c),
            (None, '[') => depth += 1,
            (None, ']') => depth = depth.saturating_sub(1),
            (None, _) if depth == 0 && c.is_whitespace() => return Some((&s[..pos], &s[pos..])),
            _ => {}
        }
    }
    split_first_token(s)
}

fn split_first_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(pos) => Some((&s[..pos], &s[pos..])),
        None => Some((s, "")),
    }
}

fn strip_one_pair_of_quotes(s: &str) -> &str {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_request_file() {
        let src = "\
# @name login
POST {{base_url}}/auth/login
Content-Type: application/json

{\"user\": \"me\"}

###
# @name get-users
# @assert status == 200
GET {{base_url}}/api/users
Authorization: Bearer {{token}}
";
        let file = parse_str("dir/api.http", src).unwrap();
        assert_eq!(file.path, "dir/api.http");
        assert_eq!(file.requests.len(), 2);
        let r1 = &file.requests[0];
        assert_eq!(r1.name, "login");
        assert_eq!(r1.method, "POST");
        assert_eq!(r1.url_template, "{{base_url}}/auth/login");
        assert_eq!(
            r1.headers,
            vec![("Content-Type".to_string(), "application/json".to_string())]
        );
        assert_eq!(r1.body.as_deref(), Some("{\"user\": \"me\"}"));
        let r2 = &file.requests[1];
        assert_eq!(r2.name, "get-users");
        assert_eq!(r2.method, "GET");
        assert_eq!(
            r2.headers,
            vec![("Authorization".to_string(), "Bearer {{token}}".to_string())]
        );
        assert_eq!(r2.body, None);
        assert_eq!(r2.directives.assertions.len(), 1);
        assert_eq!(r2.directives.assertions[0].expr, "status == 200");
        assert!(matches!(
            r2.directives.assertions[0].target,
            AssertTarget::Status {
                op: CmpOp::Eq,
                code: 200
            }
        ));
    }

    fn all_errors(src: &str) -> Vec<(usize, String)> {
        let report = parse_all("all.http", Path::new("."), src);
        assert_eq!(report.spans.len(), report.file.requests.len());
        if report.errors.is_empty() {
            assert_eq!(parse_str("all.http", src).unwrap(), report.file);
        } else {
            let first = parse_str("all.http", src).unwrap_err();
            assert!(report.errors.contains(&first), "{first}: {src}");
        }
        report
            .errors
            .into_iter()
            .map(|error| (error.line, error.message))
            .collect()
    }

    #[test]
    fn parse_all_reports_every_error_once() {
        let errors = all_errors(
            "\
@bad-name = x
# @assert status = 200
# @nope
# @timeout zero
GET https://a.example/
Bad Header: x
no colon

###
get https://a.example/
X-Ok: yes
: empty

###
# @name fine
GET https://a.example/
###
# @tag orphan
",
        );
        let lines: Vec<usize> = errors.iter().map(|(line, _)| *line).collect();
        assert_eq!(lines, [1, 2, 3, 4, 6, 7, 10, 12, 18], "{errors:?}");
    }

    #[test]
    fn parse_all_does_not_report_consequences_of_an_error() {
        for (src, expected) in [
            // A broken @assert or @graphql still counts as present.
            ("# @poll 3\n# @assert status\nGET https://x\n", vec![2]),
            (
                "# @graphql yes\n# @graphql-operation Q\nPOST https://x\n\nquery Q { a }\n",
                vec![1],
            ),
            // A stray line does not turn the real request line into a header.
            ("assert status == 200\nGET https://x\nA: b\n", vec![1]),
            ("oops\n\n# @name a\nGET https://x\n", vec![1]),
            // A missing blank line before the body is one mistake.
            ("POST https://x\nA: b\n{\"a\": 1,\n\"b\": 2}\n", vec![3]),
            ("# @graphql\nPOST https://x\n{ viewer { id } }\n", vec![3]),
            // Text after the blank line is a body, even when the request line is wrong.
            ("GET https://x HTTP/1.1\nA: b\n\nGET /y\n", vec![1]),
        ] {
            let lines: Vec<usize> = all_errors(src).iter().map(|(line, _)| *line).collect();
            assert_eq!(lines, expected, "{src}");
        }
    }

    #[test]
    fn parse_all_matches_strict_parsing_and_keeps_doubtful_names() {
        assert!(all_errors("@a = 1\n# @assert status == 200\nGET https://x/{{a}}\n").is_empty());
        assert!(all_errors("").is_empty());
        let report = parse_all(
            "d.http",
            Path::new("."),
            "@base https://x\n# @capture token jsonpath $.t\n# @asert status == 200\nGET https://x\n",
        );
        assert_eq!(report.errors.len(), 3);
        assert!(report.doubtful_names.contains("base"));
        assert!(report.doubtful_names.contains("token"));
        assert!(report.spans[0].broken_assert);
    }

    #[test]
    fn name_precedence_and_defaults() {
        let src = "\
GET https://a.example/one
###
### from-separator
GET https://a.example/two
###
### ignored
# @name from-directive
GET https://a.example/three
###
GET https://a.example/four
";
        let file = parse_str("folder/requests.http", src).unwrap();
        let names: Vec<&str> = file.requests.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "requests#1",
                "from-separator",
                "from-directive",
                "requests#4"
            ]
        );
    }

    #[test]
    fn body_trim_and_method_looking_body_line() {
        let src = "\
POST https://a.example/x
Content-Type: text/plain

   
GET /not-a-request HTTP/1.1
second line
   
###
GET https://a.example/y
";
        let file = parse_str("body.http", src).unwrap();
        assert_eq!(file.requests.len(), 2);
        assert_eq!(
            file.requests[0].body.as_deref(),
            Some("GET /not-a-request HTTP/1.1\nsecond line")
        );
        assert_eq!(file.requests[1].body, None);
        assert_eq!(file.requests[1].method, "GET");
    }

    #[test]
    fn body_trim_many_blank_lines_quickly() {
        use std::time::{Duration, Instant};

        let blanks = "\n".repeat(200_000);
        let src = format!(
            "POST https://a.example/x\nContent-Type: text/plain\n\n{blanks}payload\n{blanks}"
        );
        let started = Instant::now();
        let file = parse_str("stress.http", &src).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(file.requests[0].body.as_deref(), Some("payload"));
        assert!(
            elapsed < Duration::from_secs(2),
            "body parsing took {elapsed:?}"
        );
    }

    #[test]
    fn unclosed_template_scan_is_linear() {
        use std::time::{Duration, Instant};

        let input = "{{ ".repeat(300_000);
        let started = Instant::now();
        let parts = split_template_aware(&input);
        let elapsed = started.elapsed();
        assert_eq!(parts.len(), 300_000);
        assert!(
            elapsed < Duration::from_secs(2),
            "template scan took {elapsed:?}"
        );
        assert_eq!(parse_request_line("GET /{{ {{"), None);
        assert_eq!(parse_request_line("GET /{{x}}"), Some(("GET", "/{{x}}")));
    }

    #[test]
    fn checked_template_ranges_rejects_unclosed_nested_template() {
        assert!(template_ranges_checked("{{unclosed").unwrap().is_empty());
        let err = template_ranges_checked("{{base64:{{secret:TOKEN}}").unwrap_err();
        assert!(err.contains("unclosed `{{`"), "{err}");
        assert_eq!(
            template_ranges_checked("{{base64:{{secret:TOKEN}}}}")
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn body_to_eof_without_trailing_newline() {
        let src = "PUT https://a.example/put\n\nline1\nline2\n";
        let file = parse_str("eof.http", src).unwrap();
        assert_eq!(file.requests[0].body.as_deref(), Some("line1\nline2"));
    }

    #[test]
    fn rejects_jetbrains_file_body_and_handler_lines() {
        for (body, line, expected_hint) in [
            ("< ./body.json", 4, "# @body-file"),
            ("<@ ./body.json", 4, "# @body-file"),
            ("> {% client.test(\"x\", function() {}); %}", 4, "# @assert"),
            ("> ./handlers/auth.js", 4, "# @capture"),
            ("> ./handlers/auth.js ", 4, "# @capture"),
            ("> ./handlers/auth.js\t", 4, "# @capture"),
            (">> ./saved-response.txt", 4, "# @assert"),
            (
                "< {% client.test(\"x\", function() {}); %}",
                4,
                "# @capture",
            ),
        ] {
            let source =
                format!("POST https://x.example/upload\nContent-Type: text/plain\n\n{body}\n");
            let err = parse_str("bad.http", &source).unwrap_err();
            assert_eq!(err.line, line, "{body}: {err}");
            assert!(err.message.contains("JetBrains"), "{body}: {err}");
            let hint = err.hint.as_deref().unwrap_or("");
            assert!(hint.contains(expected_hint), "{body}: {hint}");
            assert!(
                hint.contains("# @body-file") || hint.contains("# @assert"),
                "{body}: {hint}"
            );
        }

        let source = "POST https://x.example/upload\n\nplain body\n> ./handler.js\n";
        let err = parse_str("bad.http", source).unwrap_err();
        assert_eq!(err.line, 4);
        assert!(err.message.contains("response handler"), "{err}");

        let report = parse_all(
            "bad.http",
            Path::new("."),
            "POST https://x.example/one\n\n< ./body.json\n###\nPOST https://x.example/two\n\n> {% x(); %}\n",
        );
        assert_eq!(report.errors.len(), 2, "{:?}", report.errors);
        assert!(
            report.errors[0]
                .hint
                .as_deref()
                .is_some_and(|hint| hint.contains("# @body-file"))
        );
        assert!(
            report.errors[1]
                .hint
                .as_deref()
                .is_some_and(|hint| hint.contains("# @assert"))
        );
    }

    #[test]
    fn keeps_xml_and_markdown_quotes_as_valid_bodies() {
        for body in [
            "<root><item>text</item></root>",
            "<tag attr=\"value\">text</tag>\n<child />",
            "> quoted markdown text\n> second line",
            "> this sentence mentions file.js without being a handler",
            "plain body\n< ./not-first.txt",
        ] {
            let source =
                format!("POST https://x.example/upload\nContent-Type: text/plain\n\n{body}\n");
            let file = parse_str("ok.http", &source).unwrap_or_else(|err| panic!("{body}: {err}"));
            assert_eq!(file.requests[0].body.as_deref(), Some(body), "{body}");
        }
    }

    #[test]
    fn slash_comments_ignored_where_hash_comments_are() {
        let src = "\
// top comment
  // indented comment
// @name ignored
@base = https://a.example
// comment after a file variable
# @name ping
# hash comment still works
// @assert status == 200
GET {{base}}/ping
// comment in headers
X-Test: yes

// body comment stays body
";
        let file = parse_str("comments.http", src).unwrap();
        let r = &file.requests[0];
        assert_eq!(r.name, "ping");
        assert_eq!(r.headers, vec![("X-Test".to_string(), "yes".to_string())]);
        assert_eq!(r.body.as_deref(), Some("// body comment stays body"));
        assert!(r.directives.assertions.is_empty());
    }

    #[test]
    fn comments_ignored() {
        let src = "\
# top comment
# @name ping
# another comment
GET https://a.example/ping
# comment in headers
X-Test: yes

# body hash is body
";
        let file = parse_str("comments.http", src).unwrap();
        let r = &file.requests[0];
        assert_eq!(r.name, "ping");
        assert_eq!(r.headers, vec![("X-Test".to_string(), "yes".to_string())]);
        assert_eq!(r.body.as_deref(), Some("# body hash is body"));
    }

    #[test]
    fn directives_asserts_and_captures() {
        let src = "\
# @capture token = jsonpath $.access_token
# @assert status != 404
# @assert jsonpath $.data[0].id == \"u1\"
# @assert jsonpath $.data[0].id contains \"u\"
# @assert jsonpath $.x == \"\"
GET https://a.example/x
";
        let file = parse_str("dirs.http", src).unwrap();
        let d = &file.requests[0].directives;
        assert_eq!(
            d.captures,
            vec![Capture {
                name: "token".into(),
                message: None,
                source: CaptureSource::Jsonpath("$.access_token".into()),
            }]
        );
        assert_eq!(d.assertions.len(), 4);
        assert_eq!(d.assertions[0].expr, "status != 404");
        assert!(matches!(
            d.assertions[0].target,
            AssertTarget::Status {
                op: CmpOp::Ne,
                code: 404
            }
        ));
        assert_eq!(d.assertions[1].expr, "jsonpath $.data[0].id == \"u1\"");
        assert!(matches!(
            &d.assertions[1].target,
            AssertTarget::Jsonpath { expr, op: JsonOp::Eq, literal } if expr == "$.data[0].id" && literal == "u1"
        ));
        assert!(matches!(
            &d.assertions[2].target,
            AssertTarget::Jsonpath { op: JsonOp::Contains, literal, .. } if literal == "u"
        ));
        assert!(matches!(
            &d.assertions[3].target,
            AssertTarget::Jsonpath { op: JsonOp::Eq, literal, .. } if literal.is_empty()
        ));
    }

    #[test]
    fn jsonpath_exists_type_and_schema_assertions_parse() {
        let src = r#"# @assert jsonpath $.data exists
# @assert jsonpath $.nil exists
# @assert jsonpath $.str type string
# @assert jsonpath $.num type number
# @assert jsonpath $.bool type boolean
# @assert jsonpath $.arr type array
# @assert jsonpath $.obj type object
# @assert jsonpath $.nil type null
# @assert schema {"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}}
GET https://x
"#;
        let file = parse_str("asserts.http", src).unwrap();
        let d = &file.requests[0].directives;
        assert_eq!(d.assertions.len(), 9);
        assert_eq!(d.assertions[0].expr, "jsonpath $.data exists");
        assert!(matches!(
            &d.assertions[0].target,
            AssertTarget::JsonpathExists { expr } if expr == "$.data"
        ));
        assert!(matches!(
            &d.assertions[2].target,
            AssertTarget::JsonpathType { expr, expected: JsonType::String } if expr == "$.str"
        ));
        assert!(matches!(
            &d.assertions[7].target,
            AssertTarget::JsonpathType { expr, expected: JsonType::Null } if expr == "$.nil"
        ));
        assert!(matches!(
            &d.assertions[8].target,
            AssertTarget::Schema { schema }
                if schema["required"] == serde_json::json!(["id"])
                    && schema["properties"]["id"]["type"] == "integer"
        ));
    }

    #[test]
    fn numeric_assertions_parse() {
        let parse = |expr: &str| parse_assert(expr, Path::new(".")).unwrap().target;
        for (token, op) in [
            ("==", CmpOp::Eq),
            ("!=", CmpOp::Ne),
            ("<", CmpOp::Lt),
            ("<=", CmpOp::Le),
            (">", CmpOp::Gt),
            (">=", CmpOp::Ge),
        ] {
            assert_eq!(
                parse(&format!("status {token} 300")),
                AssertTarget::Status { op, code: 300 }
            );
            assert_eq!(
                parse(&format!("jsonpath $.a length {token} 3")),
                AssertTarget::JsonpathLength {
                    expr: "$.a".into(),
                    op,
                    length: 3
                }
            );
            let compared = parse(&format!("jsonpath $.a {token} -1.5"));
            if op.is_ordering() {
                assert_eq!(
                    compared,
                    AssertTarget::JsonpathNumber {
                        expr: "$.a".into(),
                        op,
                        number: Number::from_f64(-1.5).unwrap()
                    }
                );
            } else {
                assert!(
                    matches!(compared, AssertTarget::Jsonpath { literal, .. } if literal == "-1.5")
                );
            }
        }
        assert_eq!(
            parse("status == 2xx"),
            AssertTarget::StatusClass {
                op: CmpOp::Eq,
                class: 2
            }
        );
        assert_eq!(
            parse("status != 5xx"),
            AssertTarget::StatusClass {
                op: CmpOp::Ne,
                class: 5
            }
        );
    }

    #[test]
    fn jsonpath_operators_inside_brackets_and_quotes_stay_in_the_path() {
        for path in [
            "$.items[?(@.n > 3)].n",
            "$.items[?(@.n >= 3 && @.m < 9)].n",
            "$.items[?(@.name == 'a')].n",
            "$.items[?(@.tags[0] == 'a ] > b')].n",
            r#"$.items[?(@.name == "it's ] < 5")].n"#,
            r"$.items[?(@.name == 'it\'s ] < 5')].n",
            "$['a > 1']",
            "$['x == y'].n",
            "$['size length > 2']",
        ] {
            for rest in [
                "> 3",
                "== 5",
                "!= \"a > b\"",
                "contains [",
                "matches ^[0-9]+$",
                "length >= 2",
                "exists",
                "type number",
            ] {
                let target = parse_assert(&format!("jsonpath {path} {rest}"), Path::new("."))
                    .unwrap_or_else(|err| panic!("{path} {rest}: {err}"))
                    .target;
                let (expr, kind) = match target {
                    AssertTarget::JsonpathNumber { expr, .. } => (expr, ">"),
                    AssertTarget::Jsonpath { expr, op, .. } => (
                        expr,
                        match op {
                            JsonOp::Eq => "==",
                            JsonOp::Ne => "!=",
                            JsonOp::Contains => "contains",
                        },
                    ),
                    AssertTarget::JsonpathMatches { expr, .. } => (expr, "matches"),
                    AssertTarget::JsonpathLength { expr, .. } => (expr, "length"),
                    AssertTarget::JsonpathExists { expr } => (expr, "exists"),
                    AssertTarget::JsonpathType { expr, .. } => (expr, "type"),
                    other => panic!("{other:?}"),
                };
                assert_eq!(expr, path, "{rest}");
                assert_eq!(kind, rest.split(' ').next().unwrap(), "{path}");
            }
        }
        // An unclosed bracket still parses as before; the path matches nothing at run time.
        assert!(matches!(
            parse_assert("jsonpath $.x[ == y", Path::new(".")).unwrap().target,
            AssertTarget::Jsonpath { expr, literal, .. } if expr == "$.x[" && literal == "y"
        ));
    }

    #[test]
    fn malformed_numeric_assertions_are_rejected() {
        for expr in [
            "status 2xx",
            "status < 2xx",
            "status >= 5xx",
            "status == 0xx",
            "status == 6xx",
            "status == 2XX",
            "status == 20x",
            "status < abc",
            "status < -1",
            "status <300",
            "status => 300",
            "duration == 5",
            "duration != 5",
            "jsonpath $.n >",
            "jsonpath $.n >3",
            "jsonpath $.n > abc",
            "jsonpath $.n > \"3\"",
            "jsonpath $.n > 3 4",
            "jsonpath $.n > true",
            "jsonpath $.n > NaN",
            "jsonpath $.n > 1e999",
            "jsonpath $.n => 3",
            "jsonpath $.n length",
            "jsonpath $.n length 3",
            "jsonpath $.n length >",
            "jsonpath $.n length > -1",
            "jsonpath $.n length > 1.5",
            "jsonpath $.n length > 1 2",
            "jsonpath $.n length contains 3",
        ] {
            let err = parse_assert(expr, Path::new(".")).expect_err(expr);
            assert_eq!(err, format!("malformed @assert directive: `{expr}`"));
        }
    }

    #[test]
    fn malformed_new_assertions_report_line() {
        for (directive, expected) in [
            ("# @assert schema", "malformed @assert"),
            ("# @assert schema {", "invalid inline JSON schema"),
            (
                "# @assert schema [1]",
                "schema root must be a JSON object or boolean",
            ),
            ("# @assert schema {\"type\":\"bogus\"}", "unknown type"),
            (
                "# @assert schema {\"type\":123}",
                "`type` must be a type string",
            ),
            ("# @assert jsonpath $.x type", "malformed @assert"),
            ("# @assert jsonpath $.x type bogus", "malformed @assert"),
            (
                "# @assert jsonpath $.x type string extra",
                "malformed @assert",
            ),
            ("# @assert jsonpath $.x exists extra", "malformed @assert"),
        ] {
            let src = format!("# comment\n{directive}\nGET https://x\n");
            let err = parse_str("bad.http", &src).unwrap_err();
            assert_eq!(err.line, 2, "{directive}: {err}");
            assert!(err.message.contains(expected), "{directive}: {err}");
        }
    }

    #[test]
    fn header_asserts_and_captures_parse() {
        let src = "\
# @assert header X-Request-Id == \"abc\"
# @assert header set-cookie != \"\"
# @assert header x-token contains tok
# @capture session = header Set-Cookie
# @capture token = jsonpath $.token
GET https://x
";
        let file = parse_str("headers.http", src).unwrap();
        let d = &file.requests[0].directives;
        assert_eq!(d.assertions.len(), 3);
        assert_eq!(d.assertions[0].expr, "header X-Request-Id == \"abc\"");
        assert!(matches!(
            &d.assertions[0].target,
            AssertTarget::Header { name, op: JsonOp::Eq, literal }
                if name == "X-Request-Id" && literal == "abc"
        ));
        assert!(matches!(
            &d.assertions[1].target,
            AssertTarget::Header { name, op: JsonOp::Ne, literal }
                if name == "set-cookie" && literal.is_empty()
        ));
        assert!(matches!(
            &d.assertions[2].target,
            AssertTarget::Header { name, op: JsonOp::Contains, literal }
                if name == "x-token" && literal == "tok"
        ));
        assert_eq!(
            d.captures,
            vec![
                Capture {
                    name: "session".into(),
                    message: None,
                    source: CaptureSource::Header("Set-Cookie".into()),
                },
                Capture {
                    name: "token".into(),
                    message: None,
                    source: CaptureSource::Jsonpath("$.token".into()),
                },
            ]
        );
    }

    #[test]
    fn status_and_body_regex_captures_parse() {
        let src = "\
# @capture code = status
# @capture token = body regex token=([^;]+)
# @capture phrase = body regex hello\\s+world
GET https://x
";
        let file = parse_str("captures.http", src).unwrap();
        let d = &file.requests[0].directives;
        assert_eq!(d.captures.len(), 3);
        assert_eq!(
            d.captures[0],
            Capture {
                name: "code".into(),
                message: None,
                source: CaptureSource::Status,
            }
        );
        assert!(matches!(
            &d.captures[1].source,
            CaptureSource::BodyRegex(regex) if regex.pattern() == "token=([^;]+)"
        ));
        assert!(matches!(
            &d.captures[2].source,
            CaptureSource::BodyRegex(regex) if regex.pattern() == r"hello\s+world"
        ));
    }

    #[test]
    fn invalid_regex_captures_report_line() {
        for directive in [
            "# @capture tok = body regex (",
            "# @capture tok = body regex [",
        ] {
            let src = format!("# comment\n{directive}\nGET https://x\n");
            let err = parse_str("bad.http", &src).unwrap_err();
            assert_eq!(err.line, 2, "{directive}: {err}");
            assert!(
                err.to_string()
                    .starts_with("bad.http:2: invalid regex in @capture directive"),
                "{directive}: {err}"
            );
        }
    }

    #[test]
    fn malformed_status_and_body_regex_captures_report_line() {
        for directive in [
            "# @capture tok = status extra",
            "# @capture tok = body regex",
            "# @capture tok = body nope x",
            "# @capture tok = bodyregex x",
        ] {
            let src = format!("# comment\n{directive}\nGET https://x\n");
            let err = parse_str("bad.http", &src).unwrap_err();
            assert_eq!(err.line, 2, "{directive}: {err}");
            assert!(
                err.to_string()
                    .starts_with("bad.http:2: malformed @capture directive"),
                "{directive}: {err}"
            );
        }
    }

    #[test]
    fn body_duration_and_matches_assertions_parse() {
        let src = r#"# @assert body contains "hello world"
# @assert body contains plain text
# @assert body matches ^ok\s+$
# @assert jsonpath $.id matches ^u[0-9]+$
# @assert header X-Token matches (?i)tok
# @assert duration < 50
# @assert duration <= 0
# @assert duration > 10
# @assert duration >= 20
GET https://x
"#;
        let file = parse_str("asserts.http", src).unwrap();
        let d = &file.requests[0].directives;
        assert_eq!(d.assertions.len(), 9);
        assert_eq!(d.assertions[0].expr, "body contains \"hello world\"");
        assert!(matches!(
            &d.assertions[0].target,
            AssertTarget::BodyContains { literal } if literal == "hello world"
        ));
        assert!(matches!(
            &d.assertions[1].target,
            AssertTarget::BodyContains { literal } if literal == "plain text"
        ));
        assert_eq!(d.assertions[2].expr, r"body matches ^ok\s+$");
        assert!(matches!(
            &d.assertions[2].target,
            AssertTarget::BodyMatches { regex } if regex.pattern() == r"^ok\s+$"
        ));
        assert!(matches!(
            &d.assertions[3].target,
            AssertTarget::JsonpathMatches { expr, regex }
                if expr == "$.id" && regex.pattern() == "^u[0-9]+$"
        ));
        assert!(matches!(
            &d.assertions[4].target,
            AssertTarget::HeaderMatches { name, regex }
                if name == "X-Token" && regex.pattern() == "(?i)tok"
        ));
        assert!(matches!(
            d.assertions[5].target,
            AssertTarget::Duration {
                op: CmpOp::Lt,
                ms: 50
            }
        ));
        assert!(matches!(
            d.assertions[6].target,
            AssertTarget::Duration {
                op: CmpOp::Le,
                ms: 0
            }
        ));
        assert!(matches!(
            d.assertions[7].target,
            AssertTarget::Duration {
                op: CmpOp::Gt,
                ms: 10
            }
        ));
        assert!(matches!(
            d.assertions[8].target,
            AssertTarget::Duration {
                op: CmpOp::Ge,
                ms: 20
            }
        ));
    }

    #[test]
    fn malformed_body_and_duration_assertions_report_line() {
        let cases = [
            "# @assert body\nGET https://x\n",
            "# @assert body contains\nGET https://x\n",
            "# @assert body matches\nGET https://x\n",
            "# @assert body nope x\nGET https://x\n",
            "# @assert bodyguard contains x\nGET https://x\n",
            "# @assert duration\nGET https://x\n",
            "# @assert duration <\nGET https://x\n",
            "# @assert duration < -1\nGET https://x\n",
            "# @assert duration < +1\nGET https://x\n",
            "# @assert duration <= 1.5\nGET https://x\n",
            "# @assert duration = 5\nGET https://x\n",
            "# @assert duration < 5 extra\nGET https://x\n",
            "# @assert duration < 999999999999999999999999999999\nGET https://x\n",
        ];
        for src in cases {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, 1, "{src}: {err}");
            assert!(
                err.to_string()
                    .starts_with("bad.http:1: malformed @assert directive"),
                "{src}: {err}"
            );
        }
    }

    #[test]
    fn invalid_regex_assertions_report_line() {
        for directive in [
            "# @assert body matches (",
            "# @assert jsonpath $.x matches [",
            "# @assert header X-Token matches *",
        ] {
            let src = format!("# comment\n{directive}\nGET https://x\n");
            let err = parse_str("bad.http", &src).unwrap_err();
            assert_eq!(err.line, 2, "{directive}: {err}");
            assert!(
                err.to_string()
                    .starts_with("bad.http:2: invalid regex in @assert directive"),
                "{directive}: {err}"
            );
        }
    }

    #[test]
    fn malformed_header_directives_report_line() {
        let cases = [
            "# @assert header X-Token\nGET https://x\n",
            "# @assert header X-Token ==\nGET https://x\n",
            "# @assert header X-Token nope value\nGET https://x\n",
            "# @assert header bad:name == value\nGET https://x\n",
            "# @capture tok = header\nGET https://x\n",
            "# @capture tok = header X Token\nGET https://x\n",
            "# @capture 9tok = header X-Token\nGET https://x\n",
        ];
        for src in cases {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, 1, "{err}");
            assert!(
                err.to_string().starts_with("bad.http:1: malformed @"),
                "{err}"
            );
        }
    }

    #[test]
    fn oauth_directive_browser_flow_validates_urls_and_options() {
        let src = "\
# @oauth browser {{base}}/oauth/token authorize_url=https://id.example/authorize?foo=bar client_id={{client}} client_secret={{secret:s}} scope=read\n\
GET https://x\n";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "{{base}}/oauth/token".into(),
                grant: OAuthGrant::Browser {
                    authorize_url: "https://id.example/authorize?foo=bar".into(),
                    client_id: "{{client}}".into(),
                    client_secret: Some("{{secret:s}}".into()),
                    scope: Some("read".into()),
                },
            })
        );
        let src = "\
# @oauth browser https://{{host}}/oauth/token authorize_url={{base}}/authorize client_id=c\n\
GET https://x\n";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "https://{{host}}/oauth/token".into(),
                grant: OAuthGrant::Browser {
                    authorize_url: "{{base}}/authorize".into(),
                    client_id: "c".into(),
                    client_secret: None,
                    scope: None,
                },
            })
        );
        let src = "\
# @oauth browser http://127.0.0.1:{{port}}/oauth/token authorize_url=http://127.0.0.1:{{port}}/authorize client_id=c\n\
GET https://x\n";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0]
                .directives
                .token_directive
                .as_ref()
                .map(|oauth| oauth.token_url.as_str()),
            Some("http://127.0.0.1:{{port}}/oauth/token")
        );
    }

    #[test]
    fn oauth_directive_parses_all_flows_and_reports_errors() {
        let src = "\
# @oauth client_credentials {{base_url}}/oauth/token client_id={{client}} client_secret={{secret:oauth_secret}} scope=read write
# @name token
POST https://a.example/protected
";
        let err = parse_str("bad.http", src).unwrap_err();
        assert_eq!(err.line, 1);
        assert!(
            err.to_string()
                .starts_with("bad.http:1: malformed @oauth directive")
        );

        let src = "\
# @oauth client_credentials {{base_url}}/oauth/token client_id={{client}} client_secret={{secret:oauth_secret}} scope=read
POST https://a.example/protected
";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "{{base_url}}/oauth/token".into(),
                grant: OAuthGrant::ClientCredentials {
                    client_id: "{{client}}".into(),
                    client_secret: "{{secret:oauth_secret}}".into(),
                    scope: Some("read".into()),
                },
            })
        );

        let src = "\
# @oauth client_credentials https://a.example/token client_secret=s client_id=c
GET https://a.example/x
";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "https://a.example/token".into(),
                grant: OAuthGrant::ClientCredentials {
                    client_id: "c".into(),
                    client_secret: "s".into(),
                    scope: None,
                },
            })
        );

        let src = "\
# @oauth refresh_token https://a.example/token refresh_token={{refresh}} client_id={{client}}
GET https://a.example/x
";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "https://a.example/token".into(),
                grant: OAuthGrant::RefreshToken {
                    client_id: "{{client}}".into(),
                    client_secret: None,
                    refresh_token: "{{refresh}}".into(),
                    scope: None,
                },
            })
        );

        let src = "\
# @oauth refresh_token https://a.example/token scope=read client_secret={{secret:s}} refresh_token={{refresh}} client_id={{client}}
GET https://a.example/x
";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "https://a.example/token".into(),
                grant: OAuthGrant::RefreshToken {
                    client_id: "{{client}}".into(),
                    client_secret: Some("{{secret:s}}".into()),
                    refresh_token: "{{refresh}}".into(),
                    scope: Some("read".into()),
                },
            })
        );

        let src = "\
# @oauth authorization_code https://a.example/token redirect_uri={{redirect}} code={{code}} client_id={{client}}
GET https://a.example/x
";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "https://a.example/token".into(),
                grant: OAuthGrant::AuthorizationCode {
                    client_id: "{{client}}".into(),
                    client_secret: None,
                    code: "{{code}}".into(),
                    redirect_uri: "{{redirect}}".into(),
                    code_verifier: None,
                    scope: None,
                },
            })
        );

        let src = "\
# @oauth authorization_code https://a.example/token scope=read code_verifier={{verifier}} redirect_uri={{redirect}} client_secret={{secret:s}} code={{code}} client_id={{client}}
GET https://a.example/x
";
        let file = parse_str("oauth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.token_directive,
            Some(OAuthDirective {
                token_url: "https://a.example/token".into(),
                grant: OAuthGrant::AuthorizationCode {
                    client_id: "{{client}}".into(),
                    client_secret: Some("{{secret:s}}".into()),
                    code: "{{code}}".into(),
                    redirect_uri: "{{redirect}}".into(),
                    code_verifier: Some("{{verifier}}".into()),
                    scope: Some("read".into()),
                },
            })
        );

        let cases = [
            "# @oauth\nGET https://x\n",
            "# @oauth client_credentials\nGET https://x\n",
            "# @oauth password https://a.example/token client_id=c client_secret=s\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_id=c\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_secret=s\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_id=c client_secret=s extra=1\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_id=c client_id=d client_secret=s\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_id=c client_secret=s scope=a scope=b\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_id=c client_secret=s bogus\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_id= client_secret=s\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token =c client_secret=s\nGET https://x\n",
            "# @oauth client_credentials https://a.example/token client_id=c client_secret=s refresh_token=r\nGET https://x\n",
            "# @oauth refresh_token\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token refresh_token=r\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token client_id=c\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token client_id=c refresh_token=r code=x\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token client_id=c refresh_token=r refresh_token=r2\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token client_id=c refresh_token=r scope=a scope=b\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token client_id=c refresh_token=r client_secret=\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token client_id=c refresh_token=\nGET https://x\n",
            "# @oauth refresh_token https://a.example/token client_id=c refresh_token=r bogus\nGET https://x\n",
            "# @oauth authorization_code\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token client_id=c code=x\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token client_id=c redirect_uri=u\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token code=x redirect_uri=u\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token client_id=c code=x redirect_uri=u refresh_token=r\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token client_id=c code=x redirect_uri=u code_verifier=v code_verifier=w\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token client_id=c code=x redirect_uri=u client_secret=a client_secret=b\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token client_id=c code= redirect_uri=u\nGET https://x\n",
            "# @oauth authorization_code https://a.example/token client_id=c code=x redirect_uri=u scope=\nGET https://x\n",
            "# @oauth browser https://a.example/token client_id=c\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url=https://a.example/auth\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url=https://a.example/auth authorize_url=https://b.example/auth client_id=c\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url=https://a.example/auth client_id=c extra=1\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url=https://a.example/auth client_id=c scope=\nGET https://x\n",
            "# @oauth browser /token authorize_url=https://a.example/auth client_id=c\nGET https://x\n",
            "# @oauth browser ftp://a.example/token authorize_url=https://a.example/auth client_id=c\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url=/auth client_id=c\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url=ftp://a.example/auth client_id=c\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url=https:// client_id=c\nGET https://x\n",
            "# @oauth browser https://a.example/token authorize_url={{base}}auth client_id=c\nGET https://x\n",
        ];
        for src in cases {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, 1, "{src}");
            assert!(
                err.message.starts_with("malformed @oauth directive")
                    || err.message == "malformed directive: `# @oauth`",
                "{src}: {err}"
            );
        }

        let src = "\
# @name first
GET https://x
###
# @name second
# @oauth refresh_token https://a.example/token client_id=c
GET https://x
";
        let err = parse_str("bad.http", src).unwrap_err();
        assert_eq!(err.line, 5);
        assert!(
            err.to_string()
                .starts_with("bad.http:5: malformed @oauth directive")
        );

        let src = "\
# @oauth client_credentials https://a.example/token client_id=c client_secret=s
# @oauth client_credentials https://a.example/token client_id=c client_secret=s
GET https://x
";
        let err = parse_str("bad.http", src).unwrap_err();
        assert_eq!(err.line, 2);
        assert_eq!(err.message, "duplicate @oauth directive");

        let src = "\
# @oauth refresh_token https://a.example/token client_id=c refresh_token=r
# @oauth authorization_code https://a.example/token client_id=c code=x redirect_uri=u
GET https://x
";
        let err = parse_str("bad.http", src).unwrap_err();
        assert_eq!(err.line, 2);
        assert_eq!(err.message, "duplicate @oauth directive");

        let src = "\
# @oauth browser https://a.example/token authorize_url=https://a.example/auth client_id=c
# @oauth client_credentials https://a.example/token client_id=c client_secret=s
GET https://x
";
        let err = parse_str("bad.http", src).unwrap_err();
        assert_eq!(err.line, 2);
        assert_eq!(err.message, "duplicate @oauth directive");
    }

    #[test]
    fn graphql_directives_parse_and_preserve_raw_values() {
        let src = "\
# @graphql
# @graphql-variables { \"id\": {{id}}, \"filter\": { \"a\": 1, \"b\": [2, 3] } }
# @graphql-operation GetUser_{{suffix}}
# @name get-user
POST https://a.example/graphql
Content-Type: application/json

  query GetUser($id: ID!) { user(id: $id) { name } }  \n";
        let file = parse_str("gql.http", src).unwrap();
        let request = &file.requests[0];
        assert_eq!(request.name, "get-user");
        assert!(request.directives.graphql);
        assert_eq!(
            request.directives.graphql_variables.as_deref(),
            Some(r#"{ "id": {{id}}, "filter": { "a": 1, "b": [2, 3] } }"#)
        );
        assert_eq!(
            request.directives.graphql_operation.as_deref(),
            Some("GetUser_{{suffix}}")
        );
        assert_eq!(
            request.body.as_deref(),
            Some("  query GetUser($id: ID!) { user(id: $id) { name } }  ")
        );

        let src = "# @graphql\nPOST https://a.example/graphql\n\nquery { ping }\n";
        let file = parse_str("minimal.http", src).unwrap();
        let directives = &file.requests[0].directives;
        assert!(directives.graphql);
        assert_eq!(directives.graphql_variables, None);
        assert_eq!(directives.graphql_operation, None);
    }

    #[test]
    fn graphql_supporting_directives_are_order_independent() {
        let src = "\
# @graphql-variables {\"id\": 1}
# @graphql
POST https://a.example/graphql

query { ping }
";
        let file = parse_str("vars-first.http", src).unwrap();
        assert!(file.requests[0].directives.graphql);
        assert_eq!(
            file.requests[0].directives.graphql_variables.as_deref(),
            Some("{\"id\": 1}")
        );

        let src = "\
# @graphql-operation Ping
# @graphql
POST https://a.example/graphql

query Ping { ping }
";
        let file = parse_str("op-first.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.graphql_operation.as_deref(),
            Some("Ping")
        );
    }

    #[test]
    fn graphql_without_graphql_marker_is_a_parse_error() {
        for (src, line, message) in [
            (
                "# @graphql-variables {\"a\": 1}\nPOST https://x\n\nquery { a }\n",
                1,
                "@graphql-variables requires @graphql",
            ),
            (
                "# @graphql-operation Ping\nPOST https://x\n\nquery { a }\n",
                1,
                "@graphql-operation requires @graphql",
            ),
            (
                "# @graphql-operation Ping\n# @graphql-variables {\"a\": 1}\nGET https://x\n",
                1,
                "@graphql-operation requires @graphql",
            ),
            (
                "# @graphql-variables {\"a\": 1}\n# @graphql-operation Ping\nGET https://x\n",
                1,
                "@graphql-variables requires @graphql",
            ),
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, line, "{src}");
            assert_eq!(err.message, message, "{src}");
        }
    }

    #[test]
    fn graphql_directives_reject_duplicates_and_bad_arguments() {
        for (src, line, message) in [
            (
                "# @graphql\n# @graphql\nPOST https://x\n\nquery { a }\n",
                2,
                "duplicate @graphql directive",
            ),
            (
                "# @graphql\n# @graphql-variables {\"a\": 1}\n# @graphql-variables {}\nPOST https://x\n\nquery { a }\n",
                3,
                "duplicate @graphql-variables directive",
            ),
            (
                "# @graphql\n# @graphql-operation One\n# @graphql-operation Two\nPOST https://x\n\nquery { a }\n",
                3,
                "duplicate @graphql-operation directive",
            ),
            (
                "# @graphql extra\nPOST https://x\n\nquery { a }\n",
                1,
                "malformed @graphql directive: expected no arguments",
            ),
            (
                "# @graphql\n# @graphql-variables\nPOST https://x\n\nquery { a }\n",
                2,
                "malformed @graphql-variables directive: expected JSON object",
            ),
            (
                "# @graphql\n# @graphql-operation\nPOST https://x\n\nquery { a }\n",
                2,
                "malformed @graphql-operation directive: expected an operation name",
            ),
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, line, "{src}");
            assert_eq!(err.message, message, "{src}");
        }
    }

    #[test]
    fn graphql_requires_non_empty_body() {
        for src in [
            "# @graphql\nPOST https://x\n",
            "# @graphql\nPOST https://x\n\n",
            "# @graphql\nPOST https://x\n\n   \n\t\n",
            "# @graphql\nPOST https://x\nContent-Type: application/json\n\n  \n",
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(
                err.line,
                src.lines().position(|l| l.starts_with("POST")).unwrap() + 1,
                "{src}"
            );
            assert_eq!(err.message, "empty @graphql query body", "{src}");
        }
    }

    #[test]
    fn malformed_errors_include_file_and_line() {
        let err = parse_str("bad.http", "GET\n").unwrap_err();
        assert_eq!(
            err.to_string(),
            "bad.http:1: malformed request line: expected uppercase METHOD and URL"
        );

        let err = parse_str("bad.http", "get https://x\n").unwrap_err();
        assert_eq!(err.line, 1);

        let err = parse_str("bad.http", "# @assert status == nope\nGET https://x\n").unwrap_err();
        assert!(
            err.to_string()
                .starts_with("bad.http:1: malformed @assert directive")
        );

        let err = parse_str("bad.http", "GET https://x\nNot-A-Header\n").unwrap_err();
        assert!(err.to_string().starts_with("bad.http:2: malformed header"));
    }

    #[test]
    fn token_methods_like_m_search_parse_and_lowercase_methods_rejected() {
        let file = parse_str("msearch.http", "M-SEARCH https://a.example/x\n").unwrap();
        assert_eq!(file.requests[0].method, "M-SEARCH");

        for src in [
            "get https://x\n",
            "Get https://x\n",
            "M-SEARCH/1 https://x\n",
            "M SEARCH https://x\n",
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(
                err.to_string(),
                "bad.http:1: malformed request line: expected uppercase METHOD and URL",
                "{src}"
            );
        }
    }

    #[test]
    fn template_whitespace_is_kept_in_request_url_and_oauth_tokens() {
        let file = parse_str(
            "t.http",
            "GET https://x/{{$randomInt 1 10}}/{{name ?? fallback}}\n",
        )
        .unwrap();
        assert_eq!(
            file.requests[0].url_template,
            "https://x/{{$randomInt 1 10}}/{{name ?? fallback}}"
        );
        let err = parse_str("bad.http", "GET https://x/{{$randomInt 1 10}} extra\n").unwrap_err();
        assert_eq!(
            err.to_string(),
            "bad.http:1: malformed request line: expected uppercase METHOD and URL"
        );

        let file = parse_str(
            "o.http",
            "# @oauth client_credentials https://x/oauth/{{$uuid}} client_id={{$randomInt 1 10}} client_secret=s\nPOST https://x\n",
        )
        .unwrap();
        let oauth = file.requests[0]
            .directives
            .token_directive
            .as_ref()
            .unwrap();
        assert_eq!(oauth.token_url, "https://x/oauth/{{$uuid}}");
        match &oauth.grant {
            OAuthGrant::ClientCredentials {
                client_id,
                client_secret,
                scope,
            } => {
                assert_eq!(client_id, "{{$randomInt 1 10}}");
                assert_eq!(client_secret, "s");
                assert_eq!(scope, &None);
            }
            other => panic!("unexpected grant: {other:?}"),
        }
    }

    #[test]
    fn request_headers_validate_name_token_and_value_bytes() {
        let file = parse_str("ok.http", "GET https://x\nX-Custom: a\tb\nEmpty:\n").unwrap();
        assert_eq!(
            file.requests[0].headers,
            vec![
                ("X-Custom".to_string(), "a\tb".to_string()),
                ("Empty".to_string(), "".to_string()),
            ]
        );

        let err = parse_str("bad.http", "GET https://x\nBad Name: x\n").unwrap_err();
        assert_eq!(err.line, 2);
        assert_eq!(
            err.to_string(),
            "bad.http:2: malformed header: invalid header name"
        );

        for src in [
            "GET https://x\nX-Bad: a\x01b\n",
            "GET https://x\nX-Bad: a\x01\n",
            "GET https://x\nX-Bad: a\u{b}\n",
            "GET https://x\nX-Bad: caf\u{e9}\n",
            "GET https://x\nX-Bad: \u{a0}lead\n",
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, 2);
            assert_eq!(
                err.to_string(),
                "bad.http:2: malformed header: invalid header value"
            );
        }
    }

    #[test]
    fn directive_in_body_is_body_text() {
        let file = parse_str(
            "ok.http",
            "GET https://x\n\nbody\n# @assert status == 200\n",
        )
        .unwrap();
        assert_eq!(
            file.requests[0].body.as_deref(),
            Some("body\n# @assert status == 200")
        );
        assert!(file.requests[0].directives.assertions.is_empty());
    }

    #[test]
    fn directive_after_request_line_errors() {
        let err = parse_str("bad.http", "GET https://x\n# @assert status == 200\n").unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.message.contains("directive after request line"));
    }

    #[test]
    fn capture_ident_validation() {
        let err = parse_str(
            "bad.http",
            "# @capture 9token = jsonpath $.x\nGET https://x\n",
        )
        .unwrap_err();
        assert_eq!(err.line, 1);
        let ok = parse_str(
            "ok.http",
            "# @capture _tok1 = jsonpath $.x\nGET https://x\n",
        )
        .unwrap();
        assert_eq!(ok.requests[0].directives.captures[0].name, "_tok1");
    }

    #[test]
    fn directive_without_request_errors() {
        let err = parse_str("bad.http", "# @name nothing\n").unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.message.contains("directive without a request line"));
    }

    #[test]
    fn crlf_and_empty_file() {
        let file = parse_str("crlf.http", "GET https://x/a\r\nX-A: b\r\n\r\nbody\r\n").unwrap();
        assert_eq!(file.requests[0].headers, vec![("X-A".into(), "b".into())]);
        assert_eq!(file.requests[0].body.as_deref(), Some("body"));
        let empty = parse_str("empty.http", "\n\n# only comment\n").unwrap();
        assert!(empty.requests.is_empty());
    }

    #[test]
    fn separator_alone_leaves_default_name() {
        let file = parse_str("sep.http", "GET https://x/1\n###\nGET https://x/2\n").unwrap();
        assert_eq!(file.requests[0].name, "sep#1");
        assert_eq!(file.requests[1].name, "sep#2");
    }

    #[test]
    fn file_vars_apply_to_every_request_and_duplicates_last_win() {
        let src = "\
# header comment
@base = http://localhost:3000
@base = http://localhost:4000
@_tok = literal-{{base}}-{{secret:x}}

GET {{base}}/one
X-Base: {{base}}

body {{base}}
###
POST {{base}}/two
";
        let file = parse_str("api.http", src).unwrap();
        assert_eq!(
            file.file_vars,
            BTreeMap::from([
                (
                    "_tok".to_string(),
                    "literal-{{base}}-{{secret:x}}".to_string()
                ),
                ("base".to_string(), "http://localhost:4000".to_string()),
            ])
        );
        assert_eq!(file.requests.len(), 2);
        assert_eq!(file.requests[0].url_template, "{{base}}/one");
        assert_eq!(file.requests[0].body.as_deref(), Some("body {{base}}"));
        assert_eq!(file.requests[1].url_template, "{{base}}/two");
    }

    #[test]
    fn file_var_errors_report_line() {
        let err = parse_str(
            "bad.http",
            "GET https://x\n###\n@base = http://x\nGET https://x/2\n",
        )
        .unwrap_err();
        assert_eq!(err.line, 3);
        assert!(
            err.message.contains("file variable outside file header"),
            "{}",
            err
        );

        let err = parse_str(
            "bad.http",
            "@base = http://x\nGET https://x/1\n###\n@late = 1\nGET https://x/2\n",
        )
        .unwrap_err();
        assert_eq!(err.line, 4);

        let err = parse_str("bad.http", "@9bad = x\nGET https://x\n").unwrap_err();
        assert_eq!(err.line, 1);
        assert!(
            err.message.contains("invalid file variable name `9bad`"),
            "{}",
            err
        );

        let err = parse_str("bad.http", "@base\nGET https://x\n").unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.message.contains("malformed file variable"), "{}", err);
    }

    #[test]
    fn tags_parse_repeatable_and_deduplicate() {
        let src = "\
# @tag smoke
# @tag auth_v2
# @tag smoke
# @tag A.b-c_9
GET https://x/one

###
# @tag second
GET https://x/two

###
GET https://x/three
";
        let file = parse_str("tags.http", src).unwrap();
        assert_eq!(file.requests[0].tags, vec!["smoke", "auth_v2", "A.b-c_9"]);
        assert_eq!(file.requests[1].tags, vec!["second"]);
        assert!(file.requests[2].tags.is_empty());
    }

    #[test]
    fn invalid_or_empty_tag_is_a_parse_error_with_line() {
        for (src, line) in [
            ("# @tag\nGET https://x\n", 1),
            ("# @tag   \nGET https://x\n", 1),
            ("# @tag bad tag\nGET https://x\n", 1),
            ("# @tag bad/tag\nGET https://x\n", 1),
            ("# @tag ok\n# @tag bad!\nGET https://x\n", 2),
            ("GET https://x\n###\n# @tag bad!\nGET https://x\n", 3),
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, line, "{src:?} -> {err}");
            assert!(err.message.contains("@tag"), "{src:?} -> {err}");
            assert!(
                err.to_string().starts_with(&format!("bad.http:{line}: ")),
                "{err}"
            );
        }
    }

    #[test]
    fn timeout_and_retry_directives_parse() {
        let src = "\
# @timeout 7
# @retry 3 delay=250ms backoff=2
GET https://x/one

###
# @retry 2
# @timeout 1
GET https://x/two

###
GET https://x/three
";
        let file = parse_str("directives.http", src).unwrap();
        assert_eq!(file.requests[0].directives.timeout, Some(7));
        assert_eq!(
            file.requests[0].directives.retry,
            Some(RetryDirective {
                attempts: 3,
                delay_ms: 250,
                backoff: 2,
            })
        );
        assert_eq!(file.requests[1].directives.timeout, Some(1));
        assert_eq!(
            file.requests[1].directives.retry,
            Some(RetryDirective {
                attempts: 2,
                delay_ms: 250,
                backoff: 1,
            })
        );
        assert_eq!(file.requests[2].directives.timeout, None);
        assert_eq!(file.requests[2].directives.retry, None);
    }

    #[test]
    fn retry_delay_units_and_option_order_parse() {
        for (directive, delay_ms, backoff) in [
            ("# @retry 2 delay=1s", 1000, 1),
            ("# @retry 2 delay=2s backoff=10", 2000, 10),
            ("# @retry 2 backoff=3 delay=1500ms", 1500, 3),
            ("# @retry 10 delay=999999999ms", 999999999, 1),
        ] {
            let src = format!("{directive}\nGET https://x\n");
            let file = parse_str("ok.http", &src).unwrap();
            let retry = file.requests[0].directives.retry.as_ref().unwrap();
            assert_eq!(
                (retry.delay_ms, retry.backoff),
                (delay_ms, backoff),
                "{directive}"
            );
        }
    }

    #[test]
    fn invalid_timeout_and_retry_directives_are_parse_errors() {
        for (src, line, needle) in [
            ("# @timeout\nGET https://x\n", 1, "@timeout"),
            ("# @timeout 0\nGET https://x\n", 1, "@timeout"),
            ("# @timeout -1\nGET https://x\n", 1, "@timeout"),
            ("# @timeout 5s\nGET https://x\n", 1, "@timeout"),
            ("# @timeout 5 extra\nGET https://x\n", 1, "@timeout"),
            (
                "# @timeout 18446744073709551616\nGET https://x\n",
                1,
                "@timeout",
            ),
            (
                "# @timeout 5\n# @timeout 6\nGET https://x\n",
                2,
                "duplicate @timeout",
            ),
            ("# @retry\nGET https://x\n", 1, "@retry"),
            ("# @retry 1\nGET https://x\n", 1, "@retry"),
            ("# @retry 11\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 delay=0ms\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 delay=0s\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 delay=ms\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 delay=2\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 delay=-1s\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 delay=1m\nGET https://x\n", 1, "@retry"),
            (
                "# @retry 2 delay=9223372036854775808s\nGET https://x\n",
                1,
                "@retry",
            ),
            ("# @retry 2 backoff=0\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 backoff=11\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 backoff=x\nGET https://x\n", 1, "@retry"),
            (
                "# @retry 2 delay=10ms delay=20ms\nGET https://x\n",
                1,
                "@retry",
            ),
            (
                "# @retry 2 backoff=2 backoff=3\nGET https://x\n",
                1,
                "@retry",
            ),
            ("# @retry 2 bogus=1\nGET https://x\n", 1, "@retry"),
            ("# @retry 2 extra\nGET https://x\n", 1, "@retry"),
            (
                "# @retry 2\n# @retry 3\nGET https://x\n",
                2,
                "duplicate @retry",
            ),
            (
                "GET https://x\n###\n# @retry 0\nGET https://x\n",
                3,
                "@retry",
            ),
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, line, "{src:?} -> {err}");
            assert!(err.message.contains(needle), "{src:?} -> {err}");
            assert!(
                err.to_string().starts_with(&format!("bad.http:{line}: ")),
                "{err}"
            );
        }
    }

    #[test]
    fn redirects_directives_parse() {
        let src = "\
# @redirects 0
GET https://x/zero

###
# @redirects 1
GET https://x/one

###
# @redirects 100
GET https://x/hundred

###
GET https://x/default
";
        let file = parse_str("redirects.http", src).unwrap();
        assert_eq!(file.requests[0].directives.redirects, Some(0));
        assert_eq!(file.requests[1].directives.redirects, Some(1));
        assert_eq!(file.requests[2].directives.redirects, Some(100));
        assert_eq!(file.requests[3].directives.redirects, None);
    }

    #[test]
    fn invalid_redirects_directives_are_parse_errors() {
        for (src, line, needle) in [
            ("# @redirects\nGET https://x\n", 1, "@redirects"),
            ("# @redirects -1\nGET https://x\n", 1, "@redirects"),
            ("# @redirects 1.5\nGET https://x\n", 1, "@redirects"),
            ("# @redirects x\nGET https://x\n", 1, "@redirects"),
            ("# @redirects 101\nGET https://x\n", 1, "@redirects"),
            ("# @redirects 999\nGET https://x\n", 1, "@redirects"),
            ("# @redirects 1 extra\nGET https://x\n", 1, "@redirects"),
            (
                "# @redirects 1\n# @redirects 2\nGET https://x\n",
                2,
                "duplicate @redirects",
            ),
            (
                "GET https://x\n###\n# @redirects 101\nGET https://x\n",
                3,
                "@redirects",
            ),
        ] {
            let err = parse_str("bad.http", src).unwrap_err();
            assert_eq!(err.line, line, "{src:?} -> {err}");
            assert!(err.message.contains(needle), "{src:?} -> {err}");
            assert!(
                err.to_string().starts_with(&format!("bad.http:{line}: ")),
                "{err}"
            );
        }
    }

    #[test]
    fn basic_auth_directive_parses_nested_templates_and_rejects_bad_forms() {
        let src = "\
# @auth basic user={{base64:{{secret:USER}}}} password={{secret:PASS}}
GET https://x/login
";
        let file = parse_str("auth.http", src).unwrap();
        assert_eq!(
            file.requests[0].directives.auth,
            Some(AuthDirective {
                user: "{{base64:{{secret:USER}}}}".to_string(),
                password: "{{secret:PASS}}".to_string(),
            })
        );

        for (src, line, needle) in [
            ("# @auth basic user=a\nGET https://x\n", 1, "@auth"),
            (
                "# @auth basic user=a password=b\n# @auth basic user=c password=d\nGET https://x\n",
                2,
                "duplicate @auth directive",
            ),
            (
                "# @auth digest user=a password=b\nGET https://x\n",
                1,
                "malformed @auth directive",
            ),
            (
                "# @auth basic user=a user=b password=c\nGET https://x\n",
                1,
                "malformed @auth directive",
            ),
            (
                "# @auth basic user=a password= extra=c\nGET https://x\n",
                1,
                "malformed @auth directive",
            ),
            (
                "# @auth basic user= password=a\nGET https://x\n",
                1,
                "malformed @auth directive",
            ),
            (
                "GET https://x\n###\n# @auth basic user=a password=b\n# @auth basic user=a password=b\nGET https://x\n",
                4,
                "duplicate @auth directive",
            ),
        ] {
            let err = parse_str("bad-auth.http", src).unwrap_err();
            assert_eq!(err.line, line, "{src:?} -> {err}");
            assert!(err.message.contains(needle), "{src:?} -> {err}");
            assert!(
                err.to_string()
                    .starts_with(&format!("bad-auth.http:{line}: ")),
                "{err}"
            );
        }
    }

    const EXCHANGE: &str = "\
### updates
# @assert message update jsonpath $.status == PAID
# @capture id = message update jsonpath $.id
WEBSOCKET wss://example.com/feed
Sec-WebSocket-Protocol: json

{\"type\": \"init\"}

=== expect ack jsonpath $.type == ack
first line

second line
===
again
=== wait-for-server
=== expect update body contains {{word}}
=== expect-close 1000
";

    #[test]
    fn websocket_steps() {
        let file = parse_str("a.http", EXCHANGE).unwrap();
        let request = &file.requests[0];
        assert_eq!(request.body, None);
        let steps: Vec<String> = request
            .steps
            .as_ref()
            .unwrap()
            .iter()
            .map(|step| match step {
                Step::Send(text) => format!("send {text}"),
                Step::Wait => "wait".to_string(),
                Step::Expect { name, condition } => format!("expect {name}: {}", condition.expr),
                Step::ExpectClose(code) => format!("close {code:?}"),
            })
            .collect();
        assert_eq!(
            steps,
            [
                "send {\"type\": \"init\"}",
                "expect ack: jsonpath $.type == ack",
                "send first line\n\nsecond line",
                "send again",
                "wait",
                "expect update: body contains {{word}}",
                "close Some(1000)",
            ]
        );
        let assertion = &request.directives.assertions[0];
        assert_eq!(assertion.message.as_deref(), Some("update"));
        assert_eq!(assertion.expr, "message update jsonpath $.status == PAID");
        assert_eq!(
            request.directives.captures[0].message.as_deref(),
            Some("update")
        );
    }

    #[test]
    fn websocket_needs_no_steps_and_http_bodies_keep_separators() {
        let file = parse_str("a.http", "# @assert body contains no\nWEBSOCKET ws://h/\n").unwrap();
        assert_eq!(file.requests[0].steps.as_deref(), Some(&[][..]));
        let file = parse_str("a.http", "POST http://h/\n\na\n=== expect\nb\n").unwrap();
        assert_eq!(file.requests[0].body.as_deref(), Some("a\n=== expect\nb"));
        assert_eq!(file.requests[0].steps, None);
    }

    #[test]
    fn grpc_requests() {
        let source = "# @proto a/b.proto third_party vendor\n# @assert status == NOT_FOUND\n# @assert status != 0\nGRPC {{host}}/p.S/M\n\n{\"a\": 1}\n";
        let file = parse_str("a.http", source).unwrap();
        let directives = &file.requests[0].directives;
        let proto = directives.proto.as_ref().unwrap();
        assert_eq!(proto.path, "a/b.proto");
        assert_eq!(proto.imports, ["third_party", "vendor"]);
        assert_eq!(
            directives.assertions[0].target,
            AssertTarget::Status {
                op: CmpOp::Eq,
                code: 5
            }
        );
        assert_eq!(file.requests[0].body.as_deref(), Some("{\"a\": 1}"));

        const URL: &str = "GRPC http://h/p.S/M\n";
        for (source, line, expected) in [
            (URL.to_string(), 1, "needs `# @proto"),
            (
                "# @proto a.proto\nGET http://h/\n".to_string(),
                2,
                "needs a GRPC request",
            ),
            (
                "# @assert status == OK\nGET http://h/\n".to_string(),
                2,
                "need a GRPC request",
            ),
            (
                format!("# @proto notes.env\n{URL}"),
                1,
                "expected a .proto file",
            ),
            (format!("# @proto\n{URL}"), 1, "expected a .proto file"),
            (
                format!("# @proto ../a.proto\n{URL}"),
                1,
                "escapes the request directory",
            ),
            (
                format!("# @proto a.proto /usr\n{URL}"),
                1,
                "must be relative",
            ),
            (
                format!("# @proto a.proto\n# @proto b.proto\n{URL}"),
                2,
                "duplicate @proto",
            ),
            (
                format!("# @proto a.proto\n# @stream\n{URL}"),
                3,
                "@stream cannot be used",
            ),
            (
                format!("# @proto a.proto\n# @assert status == 200\n{URL}"),
                3,
                "0 to 16",
            ),
            (
                format!("# @proto a.proto\n# @assert status == 2xx\n{URL}"),
                3,
                "0 to 16",
            ),
            (
                "# @proto a.proto\nGRPC h:1/p.S/M\n".to_string(),
                2,
                "must start with http://",
            ),
            (
                format!("# @proto a.proto\n{URL}TE: x\n"),
                2,
                "suzi sets the `TE` header",
            ),
        ] {
            let report = parse_all("a.http", Path::new("."), &source);
            assert!(
                report
                    .errors
                    .iter()
                    .any(|error| error.line == line && error.message.contains(expected)),
                "{source}{:?}",
                report.errors
            );
        }
    }

    #[test]
    fn websocket_errors_name_the_line() {
        for (source, line, expected) in [
            (
                "WEBSOCKET ws://h/\n\n=== nope\n",
                3,
                "malformed WebSocket step",
            ),
            (
                "WEBSOCKET ws://h/\n\n=== expect 1a body contains x\n",
                3,
                "malformed WebSocket step",
            ),
            (
                "WEBSOCKET ws://h/\n\n=== expect a status == 200\n",
                3,
                "needs a `jsonpath`",
            ),
            (
                "WEBSOCKET ws://h/\n\n=== expect a jsonpath\n",
                3,
                "malformed `=== expect` condition",
            ),
            (
                "WEBSOCKET ws://h/\n\n=== expect-close 99\n",
                3,
                "1000 to 4999",
            ),
            (
                "WEBSOCKET ws://h/\n\n=== expect-close\n\nlate\n",
                5,
                "must be the last step",
            ),
            (
                "WEBSOCKET ws://h/\n\n=== expect a body contains x\n=== expect a body contains y\n",
                4,
                "already used",
            ),
            (
                "# @assert message a body contains x\nWEBSOCKET ws://h/\n",
                2,
                "no `=== expect a` step",
            ),
            (
                "# @assert message a body contains x\nGET http://h/\n",
                2,
                "needs a WEBSOCKET request",
            ),
            (
                "# @assert message a status == 1\nWEBSOCKET ws://h/\n",
                1,
                "malformed @assert",
            ),
            (
                "# @capture x = message a status\nWEBSOCKET ws://h/\n",
                1,
                "malformed @capture",
            ),
            (
                "# @assert body contains x\nWEBSOCKET ws://h/\n\nhi\n",
                2,
                "has no body",
            ),
            (
                "# @stream\nWEBSOCKET ws://h/\n",
                2,
                "@stream cannot be used",
            ),
            (
                "# @graphql\nWEBSOCKET ws://h/\n",
                2,
                "@graphql cannot be used",
            ),
            (
                "WEBSOCKET ws://h/\nUpgrade: x\n",
                1,
                "suzi sets the `Upgrade` header",
            ),
            ("GET wss://h/\n", 1, "use WEBSOCKET instead of GET"),
        ] {
            let error = parse_str("a.http", source).unwrap_err();
            assert!(
                error.message.contains(expected),
                "{source}: {}",
                error.message
            );
            assert_eq!(error.line, line, "{source}");
        }
    }
}

//! OpenAPI coverage (`suzi coverage`) and response checks (`suzi run --spec`).
//!
//! Coverage is static: it sends nothing and resolves no secrets. Remote `$ref`s are never fetched.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::errors::SuziError;
use crate::import::{HTTP_METHODS, parse_openapi, percent_decode, substitute_server_vars};
use crate::jsonschema::{Dialect, resolve_ref, validate_openapi};
use crate::parser::{GRPC, Request, RequestFile, template_ranges};
use crate::redact::Redactor;
use crate::run::{AssertionResult, RequestResult};

/// Stands for a template whose value is only known when the request runs.
const UNKNOWN: char = '\u{E000}';
const MAX_EXPANSION_DEPTH: usize = 8;
const MAX_REF_DEPTH: usize = 16;

#[derive(Debug, clap::Args)]
pub struct CoverageArgs {
    /// File or directory to read, or `-` to read .http source from stdin (default: current directory)
    #[arg(default_value = ".")]
    path: String,
    /// OpenAPI document (YAML or JSON) that lists the operations
    #[arg(long, value_name = "FILE")]
    spec: PathBuf,
    /// Also read .http files in hidden folders, node_modules, target, and .gitignore matches
    #[arg(long)]
    no_ignore: bool,
    /// Exit 1 when less than this percentage of operations is tested
    #[arg(long, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
    fail_under: Option<u8>,
    /// Print the report as a single JSON document
    #[arg(long)]
    pub json: bool,
}

impl CoverageArgs {
    /// Why the report misses `--fail-under`, if it does.
    pub fn shortfall(&self, report: &CoverageReport) -> Option<String> {
        let minimum = self.fail_under?;
        let summary = &report.summary;
        (summary.tested * 100 < summary.operations * usize::from(minimum)).then(|| {
            format!(
                "coverage {:.1}% is below --fail-under {minimum}",
                summary.percent
            )
        })
    }
}

// --- Operations and matching ---

#[derive(Debug, Clone)]
enum Segment {
    Literal(String),
    /// Text around parameters, such as `{name}.json`.
    Mixed(Regex),
    Param,
}

impl Segment {
    fn parse(raw: &str) -> Self {
        let mut pattern = String::from("(?s)^");
        let mut literals = 0;
        let mut params = 0;
        let mut rest = raw;
        while let Some((before, name_and_rest)) = rest.split_once('{') {
            let Some((_, after)) = name_and_rest.split_once('}') else {
                break;
            };
            literals += before.len();
            params += 1;
            pattern.push_str(&regex::escape(&percent_decode(before)));
            pattern.push_str(".+");
            rest = after;
        }
        if params == 0 {
            return Self::Literal(percent_decode(raw));
        }
        if literals + rest.len() == 0 {
            return Self::Param;
        }
        pattern.push_str(&regex::escape(&percent_decode(rest)));
        pattern.push('$');
        Regex::new(&pattern).map_or(Self::Param, Self::Mixed)
    }

    fn matches(&self, actual: &str) -> bool {
        match self {
            Self::Literal(text) => text == actual,
            Self::Mixed(regex) => regex.is_match(actual),
            Self::Param => !actual.is_empty(),
        }
    }

    /// Higher is more specific.
    fn rank(&self) -> u8 {
        match self {
            Self::Literal(_) => 2,
            Self::Mixed(_) => 1,
            Self::Param => 0,
        }
    }
}

fn segments(path: &str) -> Vec<Segment> {
    let path = path.trim_matches('/');
    if path.is_empty() {
        return Vec::new();
    }
    path.split('/').map(Segment::parse).collect()
}

#[derive(Debug)]
struct Operation {
    method: String,
    path: String,
    id: Option<String>,
    responses: Option<Value>,
    segments: Vec<Segment>,
    /// The path ends with `/`, which requests must then have too.
    trailing_slash: bool,
    /// Base path of each server that applies to the operation.
    bases: Vec<Vec<Segment>>,
}

/// How the server's base path was found in a request path, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Base {
    /// A variable may stand for it, as in `{{host}}/{{version}}/users`.
    Assumed,
    /// Not there: it may be inside `{{base}}`, or differ in the environment being called.
    Absent,
    Present,
}

/// How well a request path fits an operation, the greatest being best: the base path, then how
/// specific each segment is from left to right.
type Fit = (Base, Vec<u8>);

impl Operation {
    fn fit(&self, path: &RequestPath) -> Option<Fit> {
        // `{{base}}` often has no trailing slash, so the root path matches with or without one.
        if self.trailing_slash != path.trailing_slash && !self.segments.is_empty() {
            return None;
        }
        self.bases
            .iter()
            .map(Vec::as_slice)
            .chain([&[][..]])
            .filter_map(|base| self.fit_under(base, &path.segments))
            .max()
    }

    fn fit_under(&self, base: &[Segment], actual: &[String]) -> Option<Fit> {
        if actual.len() != base.len() + self.segments.len() {
            return None;
        }
        let (prefix, rest) = actual.split_at(base.len());
        if !self
            .segments
            .iter()
            .zip(rest)
            .all(|(segment, actual)| segment.matches(actual))
        {
            return None;
        }
        let mut found = if base.is_empty() {
            Base::Absent
        } else {
            Base::Present
        };
        for (segment, actual) in base.iter().zip(prefix) {
            if !segment.matches(actual) {
                if !actual.contains(UNKNOWN) {
                    return None;
                }
                found = Base::Assumed;
            }
        }
        Some((
            found,
            base.iter()
                .chain(&self.segments)
                .map(Segment::rank)
                .collect(),
        ))
    }
}

/// Path of a request URL without scheme, host, query, or fragment.
#[derive(Debug, PartialEq, Eq)]
struct RequestPath {
    segments: Vec<String>,
    trailing_slash: bool,
}

impl RequestPath {
    /// `None` when not even the shape of the path is known.
    fn parse(url: &str, file_vars: &BTreeMap<String, String>) -> Option<Self> {
        let mut expanded = String::new();
        expand(url, file_vars, 0, &mut expanded);
        let end = expanded.find(['?', '#']).unwrap_or(expanded.len());
        let url = expanded[..end].trim();
        let after_scheme = match url.split_once("://") {
            Some((scheme, rest)) if !scheme.contains('/') => rest,
            _ => url,
        };
        let path = match after_scheme.find('/') {
            Some(slash) => &after_scheme[slash..],
            None if url.trim_matches(UNKNOWN).is_empty() => return None,
            None => "",
        };
        let inner = path.trim_matches('/');
        Some(Self {
            segments: if inner.is_empty() {
                Vec::new()
            } else {
                inner.split('/').map(percent_decode).collect()
            },
            trailing_slash: path.ends_with('/'),
        })
    }
}

/// Replace file variables with their values and every other template with `UNKNOWN`.
fn expand(input: &str, file_vars: &BTreeMap<String, String>, depth: usize, out: &mut String) {
    let mut last = 0;
    for (start, end) in template_ranges(input) {
        out.push_str(&input[last..start]);
        last = end;
        let inner = &input[start + 2..end - 2];
        let name = inner.split("??").next().unwrap_or(inner).trim();
        match file_vars.get(name) {
            Some(value) if depth < MAX_EXPANSION_DEPTH => expand(value, file_vars, depth + 1, out),
            _ => out.push(UNKNOWN),
        }
    }
    out.push_str(&input[last..]);
}

/// Why a request belongs to no operation.
#[derive(Debug, PartialEq, Eq)]
enum NoMatch {
    UnknownUrl,
    Path,
    Method { path: String, method: String },
}

impl std::fmt::Display for NoMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownUrl => f.write_str("the path is only known when the request runs"),
            Self::Path => f.write_str("no path in the spec matches"),
            Self::Method { path, method } => write!(f, "`{path}` has no {method} operation"),
        }
    }
}

struct Spec {
    doc: Value,
    operations: Vec<Operation>,
    warnings: Vec<String>,
}

impl Spec {
    fn load(path: &Path) -> Result<Self, SuziError> {
        let display = crate::run::normalize_display_path(path);
        let text = std::fs::read_to_string(path)
            .map_err(|err| SuziError::io(format!("failed to read `{display}`: {err}")))?;
        let spec = Self::new(parse_openapi(&text, path)?);
        if spec.operations.is_empty() {
            return Err(SuziError::config(format!(
                "OpenAPI document `{display}` has no operations"
            )));
        }
        Ok(spec)
    }

    fn new(root: Map<String, Value>) -> Self {
        let doc = Value::Object(root);
        let mut operations = Vec::new();
        let mut warnings = Vec::new();
        let document_bases = doc
            .get("servers")
            .and_then(server_bases)
            .or_else(|| Some(vec![segments(doc.get("basePath")?.as_str()?)]))
            .unwrap_or_default();
        for (path, item) in doc["paths"].as_object().into_iter().flatten() {
            if !path.starts_with('/') {
                continue;
            }
            let Some(item) = deref(&doc, item).and_then(Value::as_object) else {
                warnings.push(format!(
                    "path `{path}` was skipped: its `$ref` is external or unresolved"
                ));
                continue;
            };
            for method in HTTP_METHODS {
                let Some(operation) = item.get(method).and_then(Value::as_object) else {
                    continue;
                };
                let bases = [operation.get("servers"), item.get("servers")]
                    .into_iter()
                    .flatten()
                    .find_map(server_bases)
                    .unwrap_or_else(|| document_bases.clone());
                operations.push(Operation {
                    method: method.to_ascii_uppercase(),
                    path: path.clone(),
                    id: operation
                        .get("operationId")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    responses: operation.get("responses").cloned(),
                    segments: segments(path),
                    trailing_slash: path.ends_with('/'),
                    bases,
                });
            }
        }
        Self {
            doc,
            operations,
            warnings,
        }
    }

    fn find(&self, method: &str, path: Option<&RequestPath>) -> Result<usize, NoMatch> {
        let path = path.ok_or(NoMatch::UnknownUrl)?;
        let fits: Vec<(usize, Fit)> = self
            .operations
            .iter()
            .enumerate()
            .filter_map(|(index, operation)| Some((index, operation.fit(path)?)))
            .collect();
        // As in OpenAPI, the path is chosen first and only then the method.
        let (first, best) = fits
            .iter()
            .rev()
            .max_by(|a, b| a.1.cmp(&b.1))
            .ok_or(NoMatch::Path)?;
        let best_path = &self.operations[*first].path;
        fits.iter()
            .filter(|(index, fit)| fit == best || self.operations[*index].path == *best_path)
            .map(|(index, _)| *index)
            .find(|index| self.operations[*index].method.eq_ignore_ascii_case(method))
            .ok_or_else(|| NoMatch::Method {
                path: best_path.clone(),
                method: method.to_ascii_uppercase(),
            })
    }
}

/// Follow local `$ref`s; `None` when one is external, unresolved, or circular.
fn deref<'a>(doc: &'a Value, mut node: &'a Value) -> Option<&'a Value> {
    for _ in 0..MAX_REF_DEPTH {
        match node.get("$ref").and_then(Value::as_str) {
            Some(reference) => node = resolve_ref(doc, reference)?,
            None => return Some(node),
        }
    }
    None
}

/// Base path of each entry in `servers`; `None` when none is listed.
fn server_bases(servers: &Value) -> Option<Vec<Vec<Segment>>> {
    let bases: Vec<_> = servers
        .as_array()?
        .iter()
        .filter_map(|server| {
            let url = server.get("url")?.as_str()?;
            // A leading variable may hold the host, so only its default tells where the path is.
            let url = if url.starts_with('{') {
                let variables = server.get("variables").and_then(Value::as_object);
                substitute_server_vars(url, variables, &mut Vec::new())
            } else {
                url.to_string()
            };
            let url = url.split(['?', '#']).next().unwrap_or_default();
            let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
            Some(match after_scheme.find('/') {
                Some(slash) => segments(&after_scheme[slash..]),
                None => Vec::new(),
            })
        })
        .collect();
    (!bases.is_empty()).then_some(bases)
}

// --- Coverage report ---

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageSummary {
    pub operations: usize,
    pub tested: usize,
    pub untested: usize,
    /// Tested share of the operations, rounded down to one decimal.
    pub percent: f64,
    pub requests: usize,
    pub unmatched: usize,
    pub unasserted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestRef {
    pub file: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoveredOperation {
    pub method: String,
    pub path: String,
    pub operation_id: Option<String>,
    /// Requests that match the operation, in run order.
    pub requests: Vec<RequestRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmatchedRequest {
    pub file: String,
    pub name: String,
    pub method: String,
    /// URL template without its query.
    pub url: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnassertedRequest {
    pub file: String,
    pub name: String,
    pub method: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageReport {
    pub spec: String,
    pub summary: CoverageSummary,
    pub tested: Vec<CoveredOperation>,
    pub untested: Vec<CoveredOperation>,
    /// Requests that match no operation.
    pub unmatched: Vec<UnmatchedRequest>,
    /// Requests that match an operation but have no `# @assert`.
    pub unasserted: Vec<UnassertedRequest>,
    pub warnings: Vec<String>,
}

pub fn report(args: &CoverageArgs) -> Result<CoverageReport, SuziError> {
    let spec = Spec::load(&args.spec)?;
    // Nothing is resolved here, but a value may have been typed into a file by mistake.
    let redactor = Redactor::new(crate::hints::process_secret_values());
    let mut covered: Vec<CoveredOperation> = spec
        .operations
        .iter()
        .map(|operation| CoveredOperation {
            method: operation.method.clone(),
            path: redactor.redact(&operation.path),
            operation_id: operation.id.as_deref().map(|id| redactor.redact(id)),
            requests: Vec::new(),
        })
        .collect();
    let mut requests = 0;
    let mut unmatched = Vec::new();
    let mut unasserted = Vec::new();
    crate::run::visit_selected(
        Path::new(&args.path),
        &[],
        &[],
        args.no_ignore,
        |file, _, file_vars, request| {
            // An OpenAPI document does not describe WebSocket exchanges or gRPC calls.
            if request.steps.is_some() || request.method == GRPC {
                return;
            }
            requests += 1;
            let file = redactor.redact(file);
            let name = redactor.redact(&request.name);
            let path = RequestPath::parse(&request.url_template, file_vars);
            match spec.find(&request.method, path.as_ref()) {
                Ok(index) => {
                    let operation = &mut covered[index];
                    if request.directives.assertions.is_empty()
                        && request.directives.snapshot.is_none()
                    {
                        unasserted.push(UnassertedRequest {
                            file: file.clone(),
                            name: name.clone(),
                            method: operation.method.clone(),
                            path: operation.path.clone(),
                        });
                    }
                    operation.requests.push(RequestRef { file, name });
                }
                Err(reason) => unmatched.push(UnmatchedRequest {
                    file,
                    name,
                    method: redactor.redact(&request.method),
                    url: redactor.redact(&display_url(&request.url_template)),
                    reason: redactor.redact(&reason.to_string()),
                }),
            }
        },
    )
    .map_err(SuziError::from_run_failure)?;
    let (tested, untested): (Vec<_>, Vec<_>) = covered
        .into_iter()
        .partition(|operation| !operation.requests.is_empty());
    let operations = spec.operations.len();
    Ok(CoverageReport {
        spec: redactor.redact(&crate::run::normalize_display_path(&args.spec)),
        summary: CoverageSummary {
            operations,
            tested: tested.len(),
            untested: untested.len(),
            percent: (tested.len() * 1000 / operations) as f64 / 10.0,
            requests,
            unmatched: unmatched.len(),
            unasserted: unasserted.len(),
        },
        tested,
        untested,
        unmatched,
        unasserted,
        warnings: spec
            .warnings
            .iter()
            .map(|warning| redactor.redact(warning))
            .collect(),
    })
}

/// URL template without the parts that hold credentials: secrets, user info, query, and fragment.
fn display_url(template: &str) -> String {
    let templates = template_ranges(template);
    let in_template = |index: usize| {
        templates
            .iter()
            .any(|(start, end)| (*start..*end).contains(&index))
    };
    let end = template
        .match_indices(['?', '#'])
        .map(|(index, _)| index)
        .find(|index| !in_template(*index))
        .unwrap_or(template.len());
    let masked = crate::vars::mask_secret_refs(&template[..end]);
    if let Some((scheme, rest)) = masked.split_once("://") {
        let authority = rest.find('/').unwrap_or(rest.len());
        if let Some(at) = rest[..authority].rfind('@') {
            return format!("{scheme}://***{}", &rest[at..]);
        }
    }
    masked
}

pub fn render_human(report: &CoverageReport) -> String {
    let mut out = String::new();
    let operation_line = |label: &str, operation: &CoveredOperation| {
        let mut line = format!("{label}  {}  {}", operation.method, operation.path);
        if let Some(id) = &operation.operation_id {
            line.push_str(&format!("  {id}"));
        }
        line
    };
    for operation in &report.tested {
        let requests: Vec<String> = operation
            .requests
            .iter()
            .map(|request| format!("{} in {}", request.name, request.file))
            .collect();
        out.push_str(&format!(
            "{}  ({})\n",
            operation_line("tested", operation),
            requests.join(", ")
        ));
    }
    for operation in &report.untested {
        out.push_str(&operation_line("untested", operation));
        out.push('\n');
    }
    for request in &report.unmatched {
        out.push_str(&format!(
            "unmatched  {}  {}  {}  {}  ({})\n",
            request.file, request.name, request.method, request.url, request.reason
        ));
    }
    for request in &report.unasserted {
        out.push_str(&format!(
            "unasserted  {}  {}  {}  {}\n",
            request.file, request.name, request.method, request.path
        ));
    }
    for warning in &report.warnings {
        out.push_str(&format!("warning: {warning}\n"));
    }
    let summary = &report.summary;
    out.push_str(&format!(
        "coverage: {} of {} operations tested ({:.1}%), {} requests, {} unmatched, {} unasserted\n",
        summary.tested,
        summary.operations,
        summary.percent,
        summary.requests,
        summary.unmatched,
        summary.unasserted
    ));
    out
}

// --- Response checks ---

/// Checks responses against a spec and collects what could not be checked.
pub(crate) struct Contract {
    spec: Spec,
    dialect: Dialect,
    warnings: Mutex<BTreeSet<String>>,
}

impl Contract {
    pub(crate) fn load(path: &Path) -> Result<Self, SuziError> {
        let spec = Spec::load(path)?;
        let version = spec.doc.get("openapi").and_then(Value::as_str);
        let dialect = match version {
            Some(version) if version.starts_with("3.0") => Dialect::OpenApi30,
            Some(version) if version.starts_with("3.") => Dialect::OpenApi31,
            _ => {
                return Err(SuziError::config(
                    "--spec needs an OpenAPI 3.x document to check responses",
                ));
            }
        };
        let warnings = spec
            .warnings
            .iter()
            .map(|warning| format!("spec: {warning}"))
            .collect();
        Ok(Self {
            spec,
            dialect,
            warnings: Mutex::new(warnings),
        })
    }

    pub(crate) fn into_warnings(self) -> BTreeSet<String> {
        self.warnings
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn warn(&self, message: String) {
        self.warnings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(message);
    }

    /// Add the outcome for `result.response` to its assertions. Whatever cannot be checked becomes
    /// a warning, never a passed assertion.
    pub(crate) fn check(&self, file: &RequestFile, request: &Request, result: &mut RequestResult) {
        if result.response.is_none() || request.steps.is_some() || request.method == GRPC {
            return;
        }
        let mut assertions = Vec::new();
        if let Err(reason) = self.check_response(file, request, result, &mut assertions) {
            self.warn(format!(
                "spec: response of `{}` in `{}` not checked: {reason}",
                request.name, file.path
            ));
        }
        if !assertions.is_empty() {
            result.unasserted = false;
            result.assertions.append(&mut assertions);
        }
    }

    fn find(
        &self,
        file: &RequestFile,
        request: &Request,
        url: &str,
    ) -> Result<&Operation, NoMatch> {
        let sent = RequestPath::parse(url, &BTreeMap::new());
        let found = self.spec.find(&request.method, sent.as_ref());
        // The environment may add a base path that the spec does not list; the template hides it.
        let found = match found {
            Err(NoMatch::Path | NoMatch::UnknownUrl) => {
                let template = RequestPath::parse(&request.url_template, &file.file_vars);
                self.spec.find(&request.method, template.as_ref())
            }
            found => found,
        };
        found.map(|index| &self.spec.operations[index])
    }

    /// `Err` says what was not checked; assertions made before that still count.
    fn check_response(
        &self,
        file: &RequestFile,
        request: &Request,
        result: &RequestResult,
        assertions: &mut Vec<AssertionResult>,
    ) -> Result<(), String> {
        let Some(response) = &result.response else {
            return Ok(());
        };
        let operation = self
            .find(file, request, &result.url)
            .map_err(|reason| reason.to_string())?;
        let responses = operation
            .responses
            .as_ref()
            .and_then(Value::as_object)
            .filter(|responses| responses.keys().any(|key| !key.starts_with("x-")))
            .ok_or("the operation documents no responses")?;
        let status = response.status;
        let label = format!("spec {} {}", operation.method, operation.path);
        let mut check = |what: &str, passed: bool, actual: String| {
            assertions.push(AssertionResult {
                expr: format!("{label} {what}"),
                passed,
                actual,
                expected: None,
            });
        };

        let range = format!("{}XX", status / 100);
        let documented = responses
            .get(&status.to_string())
            .or_else(|| {
                responses
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(&range))
                    .map(|(_, value)| value)
            })
            .or_else(|| responses.get("default"));
        let Some(documented) = documented else {
            let known: Vec<&str> = responses
                .keys()
                .map(String::as_str)
                .filter(|key| !key.starts_with("x-"))
                .collect();
            check(
                "status",
                false,
                format!("{status}, documented: {}", known.join(", ")),
            );
            return Ok(());
        };
        check("status", true, status.to_string());

        let documented =
            deref(&self.spec.doc, documented).ok_or("its `$ref` is external or unresolved")?;
        let content = documented.get("content").and_then(Value::as_object);
        let Some(content) = content.filter(|content| !content.is_empty()) else {
            return Ok(());
        };
        if request.method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304) {
            return Ok(());
        }
        let content_type = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| essence(value));
        let Some(content_type) = content_type else {
            check(
                &format!("{status} content type"),
                false,
                "<missing>".to_string(),
            );
            return Ok(());
        };
        let Some(media) = find_media(content, &content_type) else {
            let known: Vec<&str> = content.keys().map(String::as_str).collect();
            check(
                &format!("{status} content type"),
                false,
                format!("{content_type}, documented: {}", known.join(", ")),
            );
            return Ok(());
        };
        check(
            &format!("{status} content type"),
            true,
            content_type.clone(),
        );

        let media = deref(&self.spec.doc, media).ok_or("its `$ref` is external or unresolved")?;
        let Some(schema) = media.get("schema") else {
            return Ok(());
        };
        if response.stream.is_some() {
            return Err("the body is a stream".to_string());
        }
        if response.download.is_some() {
            return Err("the body was saved by @download".to_string());
        }
        if !is_json(&content_type) {
            return Err(format!("`{content_type}` bodies are not supported"));
        }
        let what = format!("{status} body");
        let Ok(body) = serde_json::from_str::<Value>(&response.body) else {
            check(&what, false, "not JSON".to_string());
            return Ok(());
        };
        let outcome = validate_openapi(schema, &self.spec.doc, self.dialect, &body);
        if outcome.has_format {
            self.warn("spec: `format` values, such as `uuid`, are not checked".to_string());
        }
        if !outcome.errors.is_empty() {
            check(&what, false, outcome.errors.join("; "));
        } else if outcome.not_checked.is_empty() {
            let actual = if outcome.has_format {
                "valid, `format` not checked"
            } else {
                "valid"
            };
            check(&what, true, actual.to_string());
        }
        if outcome.not_checked.is_empty() {
            Ok(())
        } else {
            let features: Vec<String> = outcome.not_checked.into_iter().collect();
            Err(format!(
                "the {status} body schema of {} {} uses {}",
                operation.method,
                operation.path,
                features.join(", ")
            ))
        }
    }
}

/// Media type without parameters, in lower case.
fn essence(media_type: &str) -> String {
    let essence = media_type.split(';').next().unwrap_or_default();
    essence.trim().to_ascii_lowercase()
}

fn is_json(essence: &str) -> bool {
    matches!(essence, "application/json" | "text/json") || essence.ends_with("+json")
}

/// The most specific documented media type: exact, then `type/*`, then `*/*`.
fn find_media<'a>(content: &'a Map<String, Value>, actual: &str) -> Option<&'a Value> {
    let kind = actual.split('/').next().unwrap_or_default();
    [actual, &format!("{kind}/*"), "*/*"]
        .iter()
        .find_map(|wanted| {
            content
                .iter()
                .find(|(key, _)| essence(key) == **wanted)
                .map(|(_, media)| media)
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn spec(doc: Value) -> Spec {
        Spec::new(doc.as_object().unwrap().clone())
    }

    /// Path of the operation that a request matches, or why it matches none.
    fn matched(spec: &Spec, method: &str, url: &str, vars: &[(&str, &str)]) -> String {
        let vars = vars
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        match spec.find(method, RequestPath::parse(url, &vars).as_ref()) {
            Ok(index) => spec.operations[index].path.clone(),
            Err(reason) => reason.to_string(),
        }
    }

    #[test]
    fn matches_the_most_specific_template() {
        let get = json!({"get": {}});
        let spec = spec(json!({
            "servers": [
                {"url": "https://api.example.com/v1/"},
                {"url": "{host}/{stage}/api", "variables": {
                    "host": {"default": "https://x.example"}, "stage": {"default": "dev"}
                }}
            ],
            "paths": {
                "/": get, "/users": get, "/users/{id}": {"get": {}, "put": {}}, "/users/me": get,
                "/files/{name}": get, "/files/{name}.json": get, "/{kind}/{id}/tags": get,
                "/users/{id}/tags": get, "/slash/": get, "/a b": get,
                "/own": {"servers": [{"url": "/other"}], "get": {}}
            }
        }));
        let none = "no path in the spec matches";
        for (url, expected) in [
            ("https://api.example.com/v1/users", "/users"),
            ("http://localhost:3000/users?x=/users/1#y", "/users"),
            ("https://x.example/dev/api/users/7", "/users/{id}"),
            ("{{base}}/users/{{id ?? 1}}", "/users/{id}"),
            (
                "{{base}}/users/{{base64:{{secret:x}}}}?q={{y}}",
                "/users/{id}",
            ),
            ("{{base}}/v1/users/me", "/users/me"),
            ("{{host}}/{{version}}/users", "/users"),
            ("https://{{host}}/v1/users/{{id}}/tags", "/users/{id}/tags"),
            ("{{base}}/teams/1/tags", "/{kind}/{id}/tags"),
            ("{{base}}/files/{{name}}.json", "/files/{name}.json"),
            ("{{base}}/files/{{name}}", "/files/{name}"),
            ("{{base}}/a%20b", "/a b"),
            ("{{base}}/slash/", "/slash/"),
            ("{{base}}/slash", none),
            ("{{base}}/", "/"),
            ("https://api.example.com/v1", "/"),
            ("/other/own", "/own"),
            ("{{base}}/v2/users", none),
            ("{{base}}/users/", none),
            ("{{url}}", "the path is only known when the request runs"),
        ] {
            assert_eq!(matched(&spec, "GET", url, &[]), expected, "{url}");
        }
        // The path is chosen before the method.
        assert_eq!(
            matched(&spec, "PUT", "{{base}}/users/me", &[]),
            "`/users/me` has no PUT operation"
        );
        // File variables are followed, also through each other.
        let vars = [
            ("base", "{{host}}/v1"),
            ("host", "http://h:1"),
            ("who", "me"),
        ];
        assert_eq!(
            matched(&spec, "GET", "{{base}}/users/{{who}}", &vars),
            "/users/me"
        );
        let endless = [("a", "{{a}}")];
        assert_eq!(matched(&spec, "GET", "{{a}}/users", &endless), "/users");
    }

    #[test]
    fn a_variable_segment_prefers_a_parameter_over_a_base_path() {
        let spec = spec(json!({
            "servers": [{"url": "/v1"}],
            "paths": {"/users": {"get": {}}, "/{tenant}/users": {"get": {}}}
        }));
        assert_eq!(
            matched(&spec, "GET", "{{base}}/{{tenant}}/users", &[]),
            "/{tenant}/users"
        );
        assert_eq!(matched(&spec, "GET", "{{base}}/v1/users", &[]), "/users");
    }

    #[test]
    fn swagger_base_path_and_local_path_refs_are_followed() {
        let spec = spec(json!({
            "swagger": "2.0", "basePath": "/api",
            "shared": {"delete": {"operationId": "drop"}},
            "paths": {
                "/x": {"$ref": "#/shared"}, "/y": {"$ref": "https://example.com/y.json"},
                "x-ignored": {"get": {}}
            }
        }));
        assert_eq!(matched(&spec, "DELETE", "https://h/api/x", &[]), "/x");
        assert_eq!(spec.operations.len(), 1);
        assert_eq!(spec.warnings.len(), 1);
        assert!(spec.warnings[0].contains("`/y`"), "{:?}", spec.warnings);
    }

    #[test]
    fn displayed_urls_drop_credentials() {
        for (url, expected) in [
            ("{{base ?? http://h}}/a?key=abc", "{{base ?? http://h}}/a"),
            ("https://user:pw@h/a#frag", "https://***@h/a"),
            ("https://h/{{secret:token}}/@me", "https://h/***/@me"),
        ] {
            assert_eq!(display_url(url), expected);
        }
    }
}

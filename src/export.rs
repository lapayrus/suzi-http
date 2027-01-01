//! Export one request as a `curl` command for POSIX shells.
//!
//! Templates resolve to text in which every value that must not be copied is a marker pointing at
//! a shell variable. Quoting happens once, in [`Exporter::word`], after all other processing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;

use crate::config::ConfigSettings;
use crate::errors::{ErrorCode, SuziError};
use crate::import::{is_sensitive_key, percent_decode, sanitize_secret_name};
use crate::parser::{
    FormPart, GRPC, Request, RequestFile, confined_file_metadata, is_valid_ident,
    template_ranges_checked,
};
use crate::redact::{Findings, RedactionRules, Redactor, collect_request_credentials};
use crate::run::{self, RunFailure, RunOptions, normalize_display_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ExportFormat {
    Curl,
}

pub struct ExportedCommand {
    pub content: String,
    pub warnings: Vec<String>,
}

/// Delimit a variable's index inside resolved text. Private-use characters, refused in input.
const OPEN: char = '\u{F0000}';
const CLOSE: char = '\u{F0001}';

/// Linux refuses a single argument over 128 KiB.
const MAX_ARGUMENT_BYTES: usize = 128 * 1024 - 1;

/// Variables that shells and most environments set themselves. A secret with such a name would
/// expand to something else, so it gets its `SUZI_SECRET_` name instead.
const SHELL_NAMES: &[&str] = &[
    "_",
    "COLUMNS",
    "EDITOR",
    "ENV",
    "EPOCHSECONDS",
    "EUID",
    "GROUPS",
    "HOME",
    "HOSTNAME",
    "IFS",
    "LANG",
    "LINENO",
    "LINES",
    "LOGNAME",
    "MAIL",
    "OLDPWD",
    "OPTARG",
    "OPTIND",
    "PATH",
    "PPID",
    "PS1",
    "PS2",
    "PS4",
    "PWD",
    "RANDOM",
    "SECONDS",
    "SHELL",
    "SHLVL",
    "TERM",
    "TMPDIR",
    "UID",
    "USER",
];

const BASE64_FUNCTION: &str =
    r#"b64_encode() { set -- "$(printf %s "$1" | base64)" && printf %s "$1" | tr -d '\n'; }"#;
const URLENCODE_FUNCTION: &str = r#"url_encode() { printf %s "$1" | od -An -v -tu1 | awk '{ for (i = 1; i <= NF; i++) { c = $i + 0; if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 45 || c == 46 || c == 95 || c == 126) printf "%c", c; else printf "%%%02X", c } }'; }"#;
/// Works on bytes, so it is independent of the locale: awk writes octal escapes for `printf %b`.
const JSON_FUNCTION: &str = r#"json_escape() { printf %b "$(printf %s "$1" | od -An -v -to1 | awk '{ for (i = 1; i <= NF; i++) { o = $i ""; e = ""; if (o == "042" || o == "134") e = "\\0" o; else if (o == "010") e = "b"; else if (o == "011") e = "t"; else if (o == "012") e = "n"; else if (o == "014") e = "f"; else if (o == "015") e = "r"; else if (o < "040") e = sprintf("u%04x", substr(o, 2, 1) * 8 + substr(o, 3, 1)); printf "%s", (e == "" ? "\\0" o : "\\0134" e) } }')"; }"#;
const UUID_COMMAND: &str = r#"od -An -v -tx1 -N16 /dev/urandom | awk '{ for (i = 1; i <= NF; i++) s = s $i } END { print substr(s, 1, 8) "-" substr(s, 9, 4) "-4" substr(s, 14, 3) "-8" substr(s, 18, 3) "-" substr(s, 21, 12) }'"#;

/// What a shell variable stands for. Equal origins share a variable.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    Plain(String),
    Secret(String),
    /// A credential written in the file, by the name it is given and its text.
    Literal(String, String),
    /// The output of a shell command.
    Computed(String),
}

struct Reference {
    origin: Origin,
    name: String,
    /// The value cannot contain characters that change meaning inside a URL.
    url_safe: bool,
}

/// Export the request called `name` from `path` (a file, a directory, or `-` for stdin).
pub fn export_request(
    format: ExportFormat,
    path: &Path,
    name: &str,
    root: &Path,
    config_path: Option<&Path>,
    discover_config: bool,
    env: Option<&str>,
) -> Result<ExportedCommand, SuziError> {
    let ExportFormat::Curl = format;
    let config = crate::config::load_with_discovery(config_path, root, env, discover_config, false)
        .map_err(|message| {
            let hint = crate::config::environment_hint(
                &message,
                config_path,
                root,
                env,
                discover_config,
                false,
            );
            SuziError::classify(message).with_hint(hint)
        })?;
    let env_file = match &config.env_file {
        Some(path) => {
            let display = normalize_display_path(path);
            let content = fs::read_to_string(path).map_err(|err| {
                SuziError::config(format!("failed to read env file `{display}`: {err}"))
            })?;
            crate::vars::parse_env_file(&display, &content).map_err(SuziError::config)?
        }
        None => BTreeMap::new(),
    };
    // Stored values are read only to keep them out of the output.
    let redactor = crate::hints::redactor(root, &env_file).ok_or_else(|| {
        SuziError::config("cannot read the secret store to keep its values out of the export")
    })?;
    export_selected(path, name, root, &config, &env_file, &redactor)
        .map_err(|err| err.redacted(&redactor))
}

fn export_selected(
    path: &Path,
    name: &str,
    root: &Path,
    config: &ConfigSettings,
    env_file: &BTreeMap<String, String>,
    redactor: &Redactor,
) -> Result<ExportedCommand, SuziError> {
    let mut files = read_files(path)?;
    let captured: BTreeSet<String> = files
        .iter()
        .flat_map(|file| &file.requests)
        .flat_map(run::request_provides)
        .collect();
    let mut options = RunOptions::new(root.to_path_buf());
    options.request_names = vec![name.to_string()];
    run::select_requests(&mut files, &options, env_file, &Default::default())
        .map_err(SuziError::from_run_failure)?;
    let matches: Vec<(&RequestFile, &Request)> = files
        .iter()
        .flat_map(|file| file.requests.iter().map(move |request| (file, request)))
        .collect();
    let [(file, request)] = matches[..] else {
        return Err(SuziError::usage(format!(
            "{} requests are named `{name}`; export one at a time: name its file, or give each request its own `# @name`",
            matches.len()
        )));
    };

    if request.method == GRPC {
        return Err(SuziError::usage(format!(
            "request `{name}` is a gRPC call, which curl commands cannot express"
        ))
        .with_file(file.path.clone())
        .with_request(request.name.clone()));
    }
    if request.steps.is_some() {
        return Err(SuziError::usage(format!(
            "request `{name}` is a WebSocket exchange, which curl commands cannot express"
        ))
        .with_file(file.path.clone())
        .with_request(request.name.clone()));
    }

    let rules = config
        .redaction
        .with_directives(&request.directives.redactions)
        .map_err(|problem| {
            SuziError::config(format!("request `{}`: {problem}", request.name))
                .with_file(file.path.clone())
                .with_request(request.name.clone())
        })?;
    let mut exporter = Exporter {
        file_vars: &file.file_vars,
        config_vars: &config.env_vars,
        env_file,
        captured,
        redactor,
        rules: &rules,
        literals: Findings::with_rules(Arc::new(rules.clone())),
        reserved: BTreeSet::new(),
        references: Vec::new(),
        functions: Vec::new(),
        assignments: Vec::new(),
        used: BTreeSet::new(),
        warnings: Vec::new(),
        masked: false,
    };
    let content = exporter
        .command(file, request, root, config)
        .map_err(|message| {
            SuziError::from_message(classify(&message), message)
                .with_file(file.path.clone())
                .with_request(request.name.clone())
        })?;
    if exporter.masked {
        exporter.warn("a secret value is written out in this request and was replaced with `***`, so the command will not work as is; use {{secret:NAME}} in the .http file".to_string());
    }
    let warnings = exporter
        .warnings
        .iter()
        .map(|warning| redactor.redact(warning))
        .collect();
    Ok(ExportedCommand { content, warnings })
}

fn classify(message: &str) -> ErrorCode {
    if message.starts_with("missing variable") {
        ErrorCode::MissingVar
    } else {
        ErrorCode::Config
    }
}

fn read_files(path: &Path) -> Result<Vec<RequestFile>, SuziError> {
    if path == Path::new("-") {
        let content = std::io::read_to_string(std::io::stdin().lock())
            .map_err(|err| SuziError::io(format!("failed to read stdin: {err}")))?;
        return crate::parser::parse_str(run::INLINE_FILE_NAME, &content)
            .map(|file| vec![file])
            .map_err(SuziError::parse);
    }
    run::collect_http_files(path)
        .and_then(|paths| {
            paths
                .iter()
                .map(|path| {
                    let display = normalize_display_path(path);
                    let content = fs::read_to_string(path).map_err(|err| {
                        RunFailure::Config(format!("failed to read `{display}`: {err}"))
                    })?;
                    crate::parser::parse_str(&display, &content).map_err(RunFailure::Parse)
                })
                .collect()
        })
        .map_err(SuziError::from_run_failure)
}

struct Exporter<'a> {
    file_vars: &'a BTreeMap<String, String>,
    config_vars: &'a BTreeMap<String, String>,
    env_file: &'a BTreeMap<String, String>,
    /// Names captured anywhere in the exported path.
    captured: BTreeSet<String>,
    redactor: &'a Redactor,
    rules: &'a RedactionRules,
    /// Credentials written in the request, which a dry run hides wherever they appear.
    literals: Findings,
    /// Names of plain variables, which keep their name whatever else wants it.
    reserved: BTreeSet<String>,
    references: Vec<Reference>,
    functions: Vec<&'static str>,
    assignments: Vec<String>,
    /// References that appear in the output.
    used: BTreeSet<usize>,
    warnings: Vec<String>,
    /// A known secret value was found in literal text.
    masked: bool,
}

/// A piece of resolved text: literal, or the index of a reference.
enum Piece<'t> {
    Literal(&'t str),
    Reference(usize),
}

fn pieces(text: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    for (index, chunk) in text.split(OPEN).enumerate() {
        let literal = match chunk.split_once(CLOSE) {
            Some((reference, literal)) if index > 0 => {
                out.push(Piece::Reference(
                    reference.parse().expect("marker holds an index"),
                ));
                literal
            }
            _ => chunk,
        };
        if !literal.is_empty() {
            out.push(Piece::Literal(literal));
        }
    }
    out
}

fn marker(index: usize) -> String {
    format!("{OPEN}{index}{CLOSE}")
}

fn has_reference(text: &str) -> bool {
    text.contains(OPEN)
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(header, _)| header.eq_ignore_ascii_case(name))
}

/// Byte offset just past the JSON string that opens at `start`, or `None` when it never closes.
fn json_string_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Some(index + 1),
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    None
}

/// Byte offset just past the JSON value that starts at `start`.
fn json_value_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    match bytes.get(start)? {
        b'"' => json_string_end(text, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut index = start;
            while index < bytes.len() {
                match bytes[index] {
                    b'"' => {
                        index = json_string_end(text, index)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => depth -= 1,
                    _ => {}
                }
                index += 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            None
        }
        _ => Some(
            text[start..]
                .find(|ch: char| ch.is_whitespace() || matches!(ch, ',' | '}' | ']'))
                .map_or(text.len(), |offset| start + offset),
        ),
    }
}

/// Characters every URL parser leaves alone, wherever they are.
fn is_plain_url_text(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._~%:/?#@!$&()*+,;=".contains(&byte))
}

fn parse_url(text: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(text).map_err(|err| format!("invalid request URL: {err}"))?;
    if matches!(url.scheme(), "http" | "https") {
        Ok(url)
    } else {
        Err("invalid request URL: the scheme must be http or https".to_string())
    }
}

impl Exporter<'_> {
    fn warn(&mut self, message: String) {
        if !self.warnings.contains(&message) {
            self.warnings.push(message);
        }
    }

    // --- Templates and shell variables ---

    fn literal(&self, text: &str) -> Result<String, String> {
        if text.contains([OPEN, CLOSE, '\0']) {
            return Err("the request contains a character that cannot be exported".to_string());
        }
        Ok(text.to_string())
    }

    fn resolve(&mut self, input: &str) -> Result<String, String> {
        let mut out = String::new();
        let mut last = 0;
        for (start, end) in template_ranges_checked(input)? {
            out.push_str(&self.literal(&input[last..start])?);
            out.push_str(&self.resolve_template(input[start + 2..end - 2].trim())?);
            last = end;
        }
        out.push_str(&self.literal(&input[last..])?);
        Ok(out)
    }

    /// Mirrors `Vars::resolve_template`, without ever looking up a secret.
    fn resolve_template(&mut self, inner: &str) -> Result<String, String> {
        if let Some(name) = inner.strip_prefix("secret:") {
            let name = name.trim();
            if inner.contains("??") {
                return Err(
                    "unsupported secret template: defaults (`??`) are not allowed for `{{secret:NAME}}`"
                        .to_string(),
                );
            }
            if !crate::secrets::is_valid_name(name) {
                return Err("invalid secret name (must match [A-Za-z_][A-Za-z0-9_]*)".to_string());
            }
            return Ok(self.reference(Origin::Secret(name.to_string()), name, false));
        }
        if inner.is_empty() {
            return Err("empty variable reference `{{}}`".to_string());
        }
        if inner.starts_with('$') {
            return self.builtin(inner);
        }
        if let Some((transform, operand)) = crate::vars::transform_inner(inner)? {
            let operand = self.resolve(operand)?;
            return Ok(if has_reference(&operand) {
                self.transform(transform, &operand)
            } else {
                crate::vars::apply_transform(transform, &operand)
            });
        }
        let (name, fallback) = match inner.split_once("??") {
            Some((name, fallback)) => (name.trim(), Some(fallback.trim())),
            None => (inner, None),
        };
        if name.is_empty() {
            return Err("empty variable name in a template".to_string());
        }
        if fallback.is_some_and(|text| text.contains("{{") || text.contains("}}")) {
            return Err(format!(
                "nested templates are not allowed in the fallback of `{name}`"
            ));
        }
        self.plain(name, fallback)
    }

    /// Values from the file, `suzi.toml`, or a fallback are copied. Anything else stays a shell
    /// variable, in the order `suzi run --request` looks them up.
    fn plain(&mut self, name: &str, fallback: Option<&str>) -> Result<String, String> {
        let from_shell = std::env::var(name).is_ok();
        let value = match self.file_vars.get(name) {
            Some(value) => Some(value.as_str()),
            None if from_shell => None,
            None => match self.config_vars.get(name) {
                Some(value) => Some(value.as_str()),
                None if self.env_file.contains_key(name) => None,
                None => fallback,
            },
        };
        if let Some(value) = value {
            if self.captured.contains(name) {
                self.warn(format!(
                    "`{name}` is also captured by a request; the export uses its value from the file or suzi.toml"
                ));
            }
            let value = self.literal(value)?;
            if (!is_sensitive_key(name) && !self.rules.redacts_variable(name)) || value.is_empty() {
                return Ok(value);
            }
            self.warn(format!(
                "the value of variable `{name}` looks like a credential and was not copied; set {name} in the shell"
            ));
        }
        if !is_valid_ident(name) {
            return Err(format!(
                "missing variable `{name}` (its name cannot be a shell variable, so define it in the .http file or suzi.toml)"
            ));
        }
        if value.is_none() && !from_shell && !self.env_file.contains_key(name) {
            self.warn(if self.captured.contains(name) {
                format!(
                    "`{name}` is captured from another response; set {name} in the shell to that value"
                )
            } else {
                format!("variable `{name}` is not defined; set {name} in the shell")
            });
        }
        Ok(self.reference(Origin::Plain(name.to_string()), name, false))
    }

    fn builtin(&mut self, expr: &str) -> Result<String, String> {
        // Also validates the expression.
        let value = crate::vars::resolve_builtin(expr)?;
        let (name, command) = match expr {
            "$uuid" => ("uuid", UUID_COMMAND),
            "$timestamp" => ("timestamp", "date +%s"),
            "$isoTimestamp" => ("iso_timestamp", "date -u +%Y-%m-%dT%H:%M:%SZ"),
            _ => {
                self.warn(format!(
                    "`{{{{{expr}}}}}` was generated once; the command sends the same number every time"
                ));
                // One value per expression within a request, as in `suzi run`.
                return Ok(self.fixed_builtin(expr, value));
            }
        };
        Ok(self.compute(name, command.to_string(), true))
    }

    fn fixed_builtin(&mut self, expr: &str, value: String) -> String {
        let origin = Origin::Computed(expr.to_string());
        if !self.references.iter().any(|known| known.origin == origin) {
            let name = self.free_name(&["random_int".to_string()]);
            self.assignments.push(format!("{name}={value}"));
            self.references.push(Reference {
                origin: origin.clone(),
                name,
                url_safe: true,
            });
        }
        self.reference(origin, "random_int", true)
    }

    fn transform(&mut self, transform: &str, operand: &str) -> String {
        let (function, definition) = match transform {
            "base64" => ("b64_encode", BASE64_FUNCTION),
            "urlencode" => ("url_encode", URLENCODE_FUNCTION),
            _ => ("json_escape", JSON_FUNCTION),
        };
        if !self.functions.contains(&definition) {
            self.functions.push(definition);
        }
        let command = format!("{function} {}", self.word(operand));
        self.compute("encoded", command, transform != "json")
    }

    fn compute(&mut self, name: &str, command: String, url_safe: bool) -> String {
        let origin = Origin::Computed(command.clone());
        let known = self.references.iter().any(|known| known.origin == origin);
        let marker = self.reference(origin, name, url_safe);
        if !known {
            let name = &self.references[self.references.len() - 1].name;
            self.assignments.push(format!("{name}=$({command})"));
        }
        marker
    }

    /// A credential written in the file: never copied, as in `suzi import`.
    fn credential(&mut self, key: &str, value: &str, place: &str) -> String {
        let want = sanitize_secret_name(key);
        let origin = Origin::Literal(want.clone(), value.to_string());
        let marker = self.reference(origin.clone(), &want, is_plain_url_text(value));
        let name = self
            .references
            .iter()
            .find(|known| known.origin == origin)
            .map_or(want, |known| known.name.clone());
        self.warn(format!(
            "the credential in {place} was not copied; set {name} in the shell to its text in the file, or use {{{{secret:{name}}}}} there"
        ));
        marker
    }

    fn reference(&mut self, origin: Origin, want: &str, url_safe: bool) -> String {
        if let Some(index) = self
            .references
            .iter()
            .position(|known| known.origin == origin)
        {
            return marker(index);
        }
        let name = match &origin {
            Origin::Plain(name) => name.clone(),
            Origin::Secret(name) => {
                self.free_name(&[want.to_string(), crate::secrets::env_var_name(name)])
            }
            _ => self.free_name(&[want.to_string()]),
        };
        self.references.push(Reference {
            origin,
            name,
            url_safe,
        });
        marker(self.references.len() - 1)
    }

    /// The first wanted name no other value uses, else the last one with a number.
    fn free_name(&self, wanted: &[String]) -> String {
        let free = |name: &String| {
            !SHELL_NAMES.contains(&name.as_str())
                && !self.reserved.contains(name)
                && !self.references.iter().any(|known| known.name == *name)
        };
        let last = &wanted[wanted.len() - 1];
        wanted
            .iter()
            .cloned()
            .chain((2..).map(|number| format!("{last}_{number}")))
            .find(free)
            .expect("an unused name exists")
    }

    /// Quote resolved text as one shell word.
    fn word(&mut self, text: &str) -> String {
        let literals = Redactor::new(self.literals.iter().cloned());
        let mut parts = Vec::new();
        for piece in pieces(text) {
            match piece {
                Piece::Literal(literal) => {
                    let safe = literals.redact(&self.redactor.redact(literal));
                    self.masked |= safe != literal;
                    parts.push((safe, false));
                }
                Piece::Reference(index) => {
                    self.used.insert(index);
                    parts.push((format!("${{{}}}", self.references[index].name), true));
                }
            }
        }
        let single = |text: &str| format!("'{}'", text.replace('\'', r"'\''"));
        if !parts.iter().any(|(_, reference)| *reference) {
            let text: String = parts.into_iter().map(|(text, _)| text).collect();
            let bare = !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:@%+,=".contains(&byte));
            return if bare { text } else { single(&text) };
        }
        // `!` inside double quotes starts history expansion when pasted into interactive bash.
        if parts
            .iter()
            .any(|(text, reference)| !reference && text.contains('!'))
        {
            return parts
                .iter()
                .map(|(text, reference)| match reference {
                    true => format!("\"{text}\""),
                    false => single(text),
                })
                .collect();
        }
        let mut out = String::from("\"");
        for (text, reference) in parts {
            if reference {
                out.push_str(&text);
                continue;
            }
            for ch in text.chars() {
                if matches!(ch, '"' | '\\' | '$' | '`') {
                    out.push('\\');
                }
                out.push(ch);
            }
        }
        out.push('"');
        out
    }

    // --- Credentials written in the file ---

    /// Learn what a dry run would hide in these parts of the request.
    fn learn(&mut self, url: &str, headers: &[(String, String)], body: Option<&str>) {
        collect_request_credentials(url, headers, body, &mut self.literals);
        // A value with a variable in it is not a credential written in the file.
        self.literals.retain(|value| !value.contains([OPEN, CLOSE]));
    }

    /// Replace learned credentials that the rules for names did not find.
    fn redact_literals(&mut self, mut text: String, key: &str, place: &str) -> String {
        let mut values: Vec<String> = self.literals.iter().cloned().collect();
        values.sort_by_key(|value| std::cmp::Reverse(value.len()));
        for value in values {
            if !text.contains(&value) {
                continue;
            }
            let known = self.references.iter().position(
                |known| matches!(&known.origin, Origin::Literal(_, literal) if *literal == value),
            );
            let secret = match known {
                Some(index) => marker(index),
                None => self.credential(key, &value, place),
            };
            text = text.replace(&value, &secret);
        }
        text
    }

    fn redact_header(&mut self, name: &str, value: String) -> String {
        if !is_sensitive_key(name) && !self.rules.header_matches(name) {
            return self.redact_url_text(value);
        }
        if value.is_empty() {
            return value;
        }
        let place = format!("header `{name}`");
        if has_reference(&value) {
            if !name.eq_ignore_ascii_case("cookie") {
                return value;
            }
            // The variable covers one cookie; the others are still literal.
            let pairs: Vec<String> = value
                .split(';')
                .map(|pair| match pair.split_once('=') {
                    Some((cookie, text)) if !has_reference(pair) && !text.trim().is_empty() => {
                        let key = format!("COOKIE_{}", cookie.trim());
                        format!("{cookie}={}", self.credential(&key, text, &place))
                    }
                    _ => pair.to_string(),
                })
                .collect();
            return pairs.join(";");
        }
        for scheme in ["Bearer ", "Basic "] {
            if let Some(head) = value.get(..scheme.len())
                && head.eq_ignore_ascii_case(scheme)
            {
                let credential = value[scheme.len()..].trim();
                return format!("{head}{}", self.credential(name, credential, &place));
            }
        }
        self.credential(name, &value, &place)
    }

    /// `key=value` pairs joined with `&`, as in a query string or a form body.
    fn redact_pairs(&mut self, text: &str, place: &str) -> String {
        let pairs: Vec<String> = text
            .split('&')
            .map(|pair| {
                if let Some((key, value)) = pair.split_once('=')
                    && !value.is_empty()
                    && !has_reference(pair)
                {
                    let name = percent_decode(key);
                    if is_sensitive_key(&name) || self.rules.key_matches(&name) {
                        let place = format!("{place} `{name}`");
                        return format!("{key}={}", self.credential(&name, value, &place));
                    }
                }
                pair.to_string()
            })
            .collect();
        pairs.join("&")
    }

    fn redact_query(&mut self, url: &str) -> String {
        let (before, fragment) = match url.split_once('#') {
            Some((before, fragment)) => (before, Some(fragment)),
            None => (url, None),
        };
        let mut out = match before.split_once('?') {
            Some((base, query)) => {
                format!("{base}?{}", self.redact_pairs(query, "URL parameter"))
            }
            None => before.to_string(),
        };
        if let Some(fragment) = fragment {
            out.push('#');
            out.push_str(&self.redact_pairs(fragment, "URL parameter"));
        }
        out
    }

    /// Credentials of a URL that is a header or JSON value.
    fn redact_url_text(&mut self, text: String) -> String {
        let lower = text.trim_start().to_ascii_lowercase();
        if !["http://", "https://", "//"]
            .iter()
            .any(|prefix| lower.starts_with(prefix))
        {
            return text;
        }
        let text = self.redact_query(&text);
        let start = text.find("//").map_or(0, |index| index + 2);
        let end = text[start..]
            .find(['/', '?', '#'])
            .map_or(text.len(), |offset| start + offset);
        let Some(at) = text[start..end].rfind('@').map(|offset| start + offset) else {
            return text;
        };
        let userinfo = &text[start..at];
        if userinfo.is_empty() || has_reference(userinfo) {
            return text;
        }
        let secret = self.credential("URL_USERINFO", userinfo, "a URL");
        format!("{}{secret}{}", &text[..start], &text[at..])
    }

    /// Replace the values of sensitive JSON fields in place, so the rest is sent as written.
    fn redact_json(&mut self, text: &str) -> String {
        let mut out = String::new();
        let mut index = 0;
        while let Some(offset) = text[index..].find('"') {
            let start = index + offset;
            out.push_str(&text[index..start]);
            let Some(end) = json_string_end(text, start) else {
                index = start;
                break;
            };
            let after = &text[end..];
            let trimmed = after.trim_start();
            let Some(rest) = trimmed.strip_prefix(':') else {
                let value = self.redact_url_text(text[start + 1..end - 1].to_string());
                out.push('"');
                out.push_str(&value);
                out.push('"');
                index = end;
                continue;
            };
            let value_start = text.len() - rest.trim_start().len();
            out.push_str(&text[start..value_start]);
            index = value_start;
            let key = serde_json::from_str::<String>(&text[start..end])
                .unwrap_or_else(|_| text[start + 1..end - 1].to_string());
            let Some(value_end) = json_value_end(text, value_start) else {
                continue;
            };
            let value = &text[value_start..value_end];
            if (!is_sensitive_key(&key) && !self.rules.key_matches(&key))
                || has_reference(value)
                || matches!(value, "" | "null" | "\"\"")
            {
                continue;
            }
            let place = format!("JSON field `{key}`");
            if value.starts_with('"') {
                let secret = self.credential(&key, &value[1..value.len() - 1], &place);
                out.push_str(&format!("\"{secret}\""));
            } else {
                out.push_str(&self.credential(&key, value, &place));
            }
            index = value_end;
        }
        out.push_str(&text[index..]);
        out
    }

    fn redact_body(&mut self, content_type: &str, text: &str) -> String {
        let json = content_type.to_ascii_lowercase().contains("json");
        if json || text.trim_start().starts_with(['{', '[']) {
            self.redact_json(text)
        } else {
            self.redact_pairs(text, "form field")
        }
    }

    // --- Request parts ---

    /// `--user` value for basic auth; keeps a simple user name, as `suzi import` does.
    fn basic_auth(&mut self, user: String, password: String) -> String {
        let simple = user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@+-".contains(&byte));
        let user = if simple || has_reference(&user) {
            user
        } else {
            self.credential("BASIC_AUTH_USER", &user, "the basic auth user")
        };
        let password = if password.is_empty() || has_reference(&password) {
            password
        } else {
            self.credential("BASIC_AUTH_PASSWORD", &password, "the basic auth password")
        };
        format!("{user}:{password}")
    }

    /// The URL as `suzi run` would send it, and the credentials it contains.
    fn url(&mut self, text: &str) -> Result<(String, Option<(String, String)>), String> {
        let text = self.redact_query(text);
        let (url, userinfo, first_checked) = if text.starts_with(OPEN) {
            // The variable holds at least the scheme, so only what follows the host can be parsed.
            let authority = text
                .find("://")
                .filter(|index| !text[..*index].contains(['/', '?', '#']))
                .map_or(0, |index| index + 3);
            let tail = text[authority..]
                .find(['/', '?', '#'])
                .map_or(text.len(), |offset| authority + offset);
            let head = &text[..tail];
            let tail_url = self.encode_tail(&text[tail..])?;
            (format!("{head}{tail_url}"), None, tail)
        } else if has_reference(&text) {
            self.parse_marked_url(&text)?
        } else {
            let (url, userinfo) = split_userinfo(parse_url(&text)?);
            (url, userinfo, 0)
        };
        let mut unsafe_names = Vec::new();
        for piece in pieces(&url[first_checked.min(url.len())..]) {
            if let Piece::Reference(index) = piece
                && !self.references[index].url_safe
            {
                unsafe_names.push(self.references[index].name.clone());
            }
        }
        for name in unsafe_names {
            self.warn(format!(
                "{name} goes into the URL as is; if its value has spaces, quotes, or non-ASCII characters, percent-encode it first or use {{{{urlencode:...}}}} in the .http file"
            ));
        }
        Ok((url, userinfo))
    }

    /// Percent-encode a path and query that follow an unknown base URL.
    fn encode_tail(&mut self, tail: &str) -> Result<String, String> {
        let tail = tail.split('#').next().unwrap_or("");
        if tail.is_empty() {
            return Ok(String::new());
        }
        let path = tail.split('?').next().unwrap_or("");
        let dots = path.split(['/', '\\']).any(|segment| {
            let segment = segment.to_ascii_lowercase().replace("%2e", ".");
            segment == "." || segment == ".."
        });
        if dots {
            // Dot segments may climb into the base's path; curl resolves them after expansion.
            let odd = pieces(tail)
                .iter()
                .any(|piece| matches!(piece, Piece::Literal(text) if !is_plain_url_text(text)));
            if odd {
                self.warn("the URL has characters that need percent-encoding; curl may refuse it or send them differently".to_string());
            }
            return Ok(tail.to_string());
        }
        let (url, _, _) = self.parse_marked_url(&format!("http://h{tail}"))?;
        let encoded = &url["http://h".len()..];
        Ok(match tail.starts_with('/') {
            true => encoded.to_string(),
            false => encoded.trim_start_matches('/').to_string(),
        })
    }

    /// Parse a URL with stand-ins for its variables. Also returns where its path starts.
    #[allow(clippy::type_complexity)]
    fn parse_marked_url(
        &self,
        text: &str,
    ) -> Result<(String, Option<(String, String)>, usize), String> {
        let mut standins = Vec::new();
        let mut plain = String::new();
        for piece in pieces(text) {
            match piece {
                Piece::Literal(literal) => plain.push_str(literal),
                Piece::Reference(index) => {
                    // After a colon the variable may be a port, which must be a number.
                    let standin = if plain.ends_with(':') {
                        (40_000..60_000)
                            .map(|port: u32| port.to_string())
                            .find(|port| {
                                !text.contains(port.as_str())
                                    && !standins.iter().any(|(known, _)| known == port)
                            })
                            .ok_or("too many variables in the request URL")?
                    } else {
                        format!("suziref{index}x")
                    };
                    plain.push_str(&standin);
                    standins.push((standin, marker(index)));
                }
            }
        }
        if text.contains("suziref") {
            return Err("the request URL contains the reserved text `suziref`".to_string());
        }
        let restore = |text: &str| {
            standins
                .iter()
                .fold(text.to_string(), |text, (standin, marker)| {
                    text.replace(standin, marker)
                })
        };
        let (url, userinfo) = split_userinfo(parse_url(&plain)?);
        let url = restore(&url);
        let path = url
            .find("://")
            .and_then(|scheme| url[scheme + 3..].find('/').map(|path| scheme + 3 + path))
            .unwrap_or(url.len());
        let userinfo = userinfo.map(|(user, password)| (restore(&user), restore(&password)));
        Ok((url, userinfo, path))
    }

    /// The JSON body `suzi run` builds for `# @graphql`.
    fn graphql_body(&mut self, request: &Request, query: &str) -> Result<String, String> {
        let query = query.trim();
        if query.is_empty() {
            return Err("empty @graphql query body".to_string());
        }
        let mut json = format!("{{\"query\":{}", self.json_string(query));
        if let Some(raw) = &request.directives.graphql_variables {
            let variables = self.resolve(raw)?;
            json.push_str(",\"variables\":");
            json.push_str(&compact_json(&variables)?);
        }
        if let Some(raw) = &request.directives.graphql_operation {
            let operation = self.resolve(raw)?;
            json.push_str(",\"operationName\":");
            json.push_str(&self.json_string(&operation));
        }
        json.push('}');
        Ok(json)
    }

    fn json_string(&mut self, text: &str) -> String {
        let mut out = String::from("\"");
        for piece in pieces(text) {
            match piece {
                Piece::Literal(literal) => {
                    out.push_str(&crate::vars::apply_transform("json", literal));
                }
                Piece::Reference(index) => out.push_str(&self.transform("json", &marker(index))),
            }
        }
        out.push('"');
        out
    }

    /// A file next to the `.http` file, as a path from the working directory.
    fn file_path(&self, file: &RequestFile, path: &str, label: &str) -> Result<String, String> {
        confined_file_metadata(&file.base_dir, path, label)?;
        let joined = normalize_display_path(&file.base_dir.join(path));
        // curl reads `-` as stdin.
        let joined = if joined == "-" {
            "./-".to_string()
        } else {
            joined
        };
        self.literal(&joined)
    }

    fn command(
        &mut self,
        file: &RequestFile,
        request: &Request,
        root: &Path,
        config: &ConfigSettings,
    ) -> Result<String, String> {
        let directives = &request.directives;
        run::for_each_request_template(request, |input| {
            for (name, secret) in crate::vars::template_refs(input) {
                if !secret
                    && (!self.file_vars.contains_key(&name)
                        || is_sensitive_key(&name)
                        || self.rules.redacts_variable(&name))
                {
                    self.reserved.insert(name);
                }
            }
        });

        let url = self.resolve(&request.url_template)?;
        self.learn(&url, &[], None);
        let (url, userinfo) = self.url(&url)?;
        let mut headers = Vec::new();
        for (name, value) in &request.headers {
            let value = self.resolve(value)?;
            for piece in pieces(&value) {
                if let Piece::Literal(text) = piece {
                    reqwest::header::HeaderValue::from_str(text)
                        .map_err(|err| format!("invalid header value for `{name}`: {err}"))?;
                }
            }
            self.learn("", &[(name.clone(), value.clone())], None);
            headers.push((name.clone(), self.redact_header(name, value)));
        }

        let mut user = None;
        if has_header(&headers, "authorization") {
            if userinfo.is_some() {
                self.warn("the credentials in the URL were left out because the request has an Authorization header".to_string());
            }
        } else if let Some(auth) = &directives.auth {
            let name = self.resolve(&auth.user)?;
            let password = self.resolve(&auth.password)?;
            user = Some(self.basic_auth(name, password));
        } else if directives.token_directive.is_some() {
            let token = self.reference(
                Origin::Literal("ACCESS_TOKEN".to_string(), String::new()),
                "ACCESS_TOKEN",
                false,
            );
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
            self.warn("curl does not run the @oauth login; get an access token yourself and set the variable used in the Authorization header".to_string());
        } else if let Some((name, password)) = userinfo {
            user = Some(self.basic_auth(name, password));
        }

        let mut data = Vec::new();
        let mut form = false;
        if let Some(path) = &directives.body_file {
            if !has_header(&headers, "content-type") {
                headers.push((
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                ));
            }
            let path = self.file_path(file, path, "body file")?;
            data.push(format!("--data-binary {}", self.word(&format!("@{path}"))));
        } else if !directives.form.is_empty() {
            form = true;
            // Both suzi and curl write this header themselves, with the boundary.
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
            for part in &directives.form {
                data.push(self.form_part(file, part)?);
            }
        } else {
            let mut body = match &request.body {
                Some(body) => Some(self.resolve(body)?),
                None => None,
            };
            if directives.graphql {
                body = Some(self.graphql_body(request, body.as_deref().unwrap_or(""))?);
                if !has_header(&headers, "content-type") {
                    headers.push(("Content-Type".to_string(), "application/json".to_string()));
                }
            }
            if let Some(body) = body {
                let content_type = headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    .map_or("", |(_, value)| value.as_str())
                    .to_string();
                self.learn("", &[], Some(&body));
                let body = self.redact_body(&content_type, &body);
                let body = self.redact_literals(body, "BODY_TOKEN", "the body");
                if body.len() > MAX_ARGUMENT_BYTES {
                    self.warn("the body is too long for a command-line argument on some systems; move it to a file with `# @body-file`".to_string());
                }
                // Unlike --data and --data-binary, this never reads a file for a leading `@`.
                data.push(format!("--data-raw {}", self.word(&body)));
            }
        }

        // Only now is everything known that the request contains.
        let url = self.redact_literals(url, "URL_TOKEN", "the URL");
        for (name, value) in &mut headers {
            let text = std::mem::take(value);
            *value = self.redact_literals(text, name, &format!("header `{name}`"));
        }
        let mut args = vec![format!("curl {}", self.word(&url))];
        let default_method = if data.is_empty() { "GET" } else { "POST" };
        if request.method == "HEAD" {
            if !data.is_empty() {
                return Err("curl cannot send a HEAD request with a body".to_string());
            }
            args.push("--head".to_string());
        } else if request.method != default_method {
            args.push(format!("--request {}", self.word(&request.method)));
            if request.method != "GET" && directives.redirects != Some(0) {
                self.warn(format!(
                    "after some redirects curl repeats {} where suzi switches to GET; `# @redirects 0` exports the request without following any",
                    request.method
                ));
            }
        }
        // curl expands [] and {} in URLs unless told not to.
        if has_reference(&url) || url.contains(['[', ']', '{', '}']) {
            args.push("--globoff".to_string());
        }
        if let Some(user) = user {
            args.push(format!("--user {}", self.word(&user)));
        }
        for (name, value) in &headers {
            // `Name:` removes a header; `Name;` sends an empty one.
            let header = match value.is_empty() {
                true => format!("{name};"),
                false => format!("{name}: {value}"),
            };
            args.push(format!("--header {}", self.word(&header)));
        }
        if !data.is_empty() && !form && !has_header(&headers, "content-type") {
            args.push("--header Content-Type:".to_string());
        }
        args.extend(data);
        if !has_header(&headers, "accept-encoding") {
            args.push("--compressed".to_string());
        }
        match directives.redirects {
            Some(0) => {}
            Some(limit) => args.push(format!("--location --max-redirs {limit}")),
            None => args.push("--location".to_string()),
        }
        if let Some(secs) = directives.timeout {
            args.push(format!("--max-time {secs}"));
        }
        if directives.stream {
            args.push("--no-buffer".to_string());
        }
        if !url.starts_with("http://") {
            self.tls_args(root, config, &mut args)?;
        }
        self.warn_not_exported(request, config);

        let mut out = String::new();
        for function in &self.functions {
            out.push_str(function);
            out.push('\n');
        }
        // Chained with `&&` so that nothing is sent when a variable is missing.
        let checks: Vec<String> = self
            .used
            .iter()
            .filter_map(|&index| {
                let Reference { origin, name, .. } = &self.references[index];
                match origin {
                    Origin::Computed(_) => None,
                    // `suzi run` accepts an empty plain variable.
                    Origin::Plain(_) => Some(format!("\"${{{name}?}}\"")),
                    _ => Some(format!("\"${{{name}:?}}\"")),
                }
            })
            .collect();
        if !checks.is_empty() {
            out.push_str(&format!(": {} &&\n", checks.join(" ")));
        }
        for assignment in &self.assignments {
            out.push_str(&format!("{assignment} &&\n"));
        }
        out.push_str(&args.join(" \\\n  "));
        out.push('\n');
        Ok(out)
    }

    fn form_part(&mut self, file: &RequestFile, part: &FormPart) -> Result<String, String> {
        match part {
            FormPart::Field { name, value } => {
                let mut value = self.resolve(value)?;
                self.learn("", &[], Some(&format!("{name}={value}")));
                if (is_sensitive_key(name) || self.rules.key_matches(name))
                    && !value.is_empty()
                    && !has_reference(&value)
                {
                    value = self.credential(name, &value, &format!("form field `{name}`"));
                }
                value = self.redact_literals(value, name, &format!("form field `{name}`"));
                // Unlike --form, this never interprets `@`, `<`, or `;type=` in the value.
                Ok(format!(
                    "--form-string {}",
                    self.word(&format!("{name}={value}"))
                ))
            }
            FormPart::File { name, path } => {
                let filename = run::sanitize_form_filename(path);
                let path = self.file_path(file, path, "form file")?;
                let quoted = path.replace('\\', r"\\").replace('"', "\\\"");
                self.warn(format!(
                    "curl adds a Content-Type to form file `{name}`; suzi sends none"
                ));
                let renamed = Path::new(&path)
                    .file_name()
                    .is_none_or(|base| base != filename.as_str());
                let mut value = match path.contains([',', ';', '"', '\\', ' ']) {
                    true => format!("{name}=@\"{quoted}\""),
                    false => format!("{name}=@{path}"),
                };
                if renamed {
                    value.push_str(&format!(";filename={filename}"));
                }
                Ok(format!("--form {}", self.word(&value)))
            }
        }
    }

    /// Certificates that `suzi.toml` sets for the request.
    fn tls_args(
        &mut self,
        root: &Path,
        config: &ConfigSettings,
        args: &mut Vec<String>,
    ) -> Result<(), String> {
        let identity =
            run::resolve_client_identity_paths(&RunOptions::new(root.to_path_buf()), config)
                .map_err(|err| err.to_string())?;
        let display = |path: &PathBuf| {
            let path = path.strip_prefix(root).unwrap_or(path);
            self.literal(&normalize_display_path(path))
        };
        let mut options = Vec::new();
        if let Some(path) = &config.cacert {
            options.push(("--cacert", display(path)?));
        }
        if let Some((cert, key)) = &identity {
            // An unescaped colon would start the certificate password.
            let cert = display(cert)?.replace('\\', r"\\").replace(':', r"\:");
            options.push(("--cert", cert));
            options.push(("--key", display(key)?));
        }
        for (option, path) in options {
            args.push(format!("{option} {}", self.word(&path)));
        }
        Ok(())
    }

    fn warn_not_exported(&mut self, request: &Request, config: &ConfigSettings) {
        let directives = &request.directives;
        let left_out: Vec<&str> = [
            (!directives.assertions.is_empty(), "@assert"),
            (directives.snapshot.is_some(), "@snapshot"),
            (!directives.captures.is_empty(), "@capture"),
            (directives.retry.is_some(), "@retry"),
            (directives.poll.is_some(), "@poll"),
            (directives.download.is_some(), "@download"),
        ]
        .into_iter()
        .filter_map(|(used, name)| used.then_some(name))
        .collect();
        if !left_out.is_empty() {
            self.warn(format!(
                "not exported: {}; the command sends the request once and prints the response",
                left_out.join(", ")
            ));
        }
        if config.session.is_some() {
            self.warn("cookies and tokens of the suzi.toml session are not exported".to_string());
        }
    }
}

/// Remove the fragment and credentials, which are not part of the request target.
fn split_userinfo(mut url: url::Url) -> (String, Option<(String, String)>) {
    url.set_fragment(None);
    let decode = |text: &str| percent_decode(&text.replace('+', "%2B"));
    let user = decode(url.username());
    let password = url.password().map(decode);
    let userinfo =
        (!user.is_empty() || password.is_some()).then(|| (user, password.unwrap_or_default()));
    let _ = url.set_username("");
    let _ = url.set_password(None);
    (url.to_string(), userinfo)
}

/// Parse and reprint a JSON object the way `suzi run` does for `@graphql-variables`.
fn compact_json(text: &str) -> Result<String, String> {
    // A variable outside a string is a bare value, so quote it while parsing.
    let mut quoted = String::new();
    let mut in_string = false;
    let mut escaped = false;
    for ch in text.chars() {
        match ch {
            OPEN if !in_string => quoted.push_str("\"\u{F0002}"),
            _ if escaped => escaped = false,
            '\\' if in_string => escaped = true,
            '"' => in_string = !in_string,
            _ => {}
        }
        quoted.push(ch);
        if ch == CLOSE && !in_string {
            quoted.push_str("\u{F0002}\"");
        }
    }
    let value: Value = serde_json::from_str(&quoted)
        .map_err(|err| format!("invalid @graphql-variables JSON: {err}"))?;
    if !value.is_object() {
        return Err("@graphql-variables must be a JSON object".to_string());
    }
    Ok(value
        .to_string()
        .replace("\"\u{F0002}", "")
        .replace("\u{F0002}\"", ""))
}

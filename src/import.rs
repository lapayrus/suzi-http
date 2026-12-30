use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::errors::SuziError;

type HeaderPairs = Vec<(String, String)>;

pub(crate) const HTTP_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ImportFormat {
    Openapi,
    Postman,
    Har,
    Curl,
}

impl ImportFormat {
    fn name(self) -> &'static str {
        match self {
            Self::Openapi => "openapi",
            Self::Postman => "postman",
            Self::Har => "har",
            Self::Curl => "curl",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Openapi => "OpenAPI document",
            Self::Postman => "Postman collection",
            Self::Har => "HAR archive",
            Self::Curl => "curl command",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFile {
    pub content: String,
    pub warnings: Vec<String>,
    pub written: Option<PathBuf>,
}

/// Import an OpenAPI, Postman, HAR, or curl file into suzi `.http` source; `-` reads stdin.
pub fn import_file(
    format: ImportFormat,
    input: &Path,
    out_dir: Option<&Path>,
) -> Result<ImportedFile, SuziError> {
    let stdin = input == Path::new("-");
    let raw = if stdin {
        std::io::read_to_string(std::io::stdin().lock())
            .map_err(|err| SuziError::io(format!("failed to read stdin: {err}")))?
    } else {
        fs::read_to_string(input)
            .map_err(|err| SuziError::io(format!("failed to read {}: {err}", input.display())))?
    };
    let input = if stdin { Path::new("stdin") } else { input };
    let source = input
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("input");
    let (content, warnings) = generate(format, &raw, input, source)?;
    let parsed = crate::parser::parse_str(source, &content).map_err(|err| {
        SuziError::config(format!(
            "generated .http file failed validation at line {}; no file was written",
            err.line
        ))
    })?;
    if parsed.requests.is_empty() {
        return Err(SuziError::config(format!(
            "no importable requests found in `{}`",
            input.display()
        )));
    }
    let written = if let Some(dir) = out_dir {
        fs::create_dir_all(dir).map_err(|err| {
            SuziError::io(format!(
                "failed to create output directory `{}`: {err}",
                dir.display()
            ))
        })?;
        let stem = input
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(sanitize_name)
            .unwrap_or_else(|| "imported".to_string());
        let target = dir.join(format!("{stem}.http"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(mut file) => {
                file.write_all(content.as_bytes()).map_err(|err| {
                    SuziError::io(format!("failed to write `{}`: {err}", target.display()))
                })?;
                Some(target)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(SuziError::config(format!(
                    "output file `{}` already exists; remove it or choose another --out directory",
                    target.display()
                )));
            }
            Err(err) => {
                return Err(SuziError::io(format!(
                    "failed to write `{}`: {err}",
                    target.display()
                )));
            }
        }
    } else {
        None
    };
    Ok(ImportedFile {
        content,
        warnings,
        written,
    })
}

/// Parse an OpenAPI document as YAML or JSON, chosen by the extension of `input`.
pub(crate) fn parse_openapi(text: &str, input: &Path) -> Result<Map<String, Value>, SuziError> {
    let label = ImportFormat::Openapi.label();
    let doc = if is_yaml_path(input) {
        serde_yaml_ng::from_str::<Value>(text).map_err(|err| {
            SuziError::config(format!(
                "failed to parse {label}: {}",
                first_line(&err.to_string())
            ))
        })?
    } else {
        serde_json::from_str::<Value>(text)
            .map_err(|err| SuziError::config(format!("failed to parse {label}: {err}")))?
    };
    let Value::Object(root) = doc else {
        return Err(SuziError::config(format!("{label} root must be an object")));
    };
    if !root.contains_key("paths") {
        return Err(SuziError::config("OpenAPI document has no `paths` object"));
    }
    Ok(root)
}

/// Convert `text` to `.http` source and warnings, without touching the filesystem.
/// `input` and `source` only name the document.
pub fn generate(
    format: ImportFormat,
    text: &str,
    input: &Path,
    source: &str,
) -> Result<(String, Vec<String>), SuziError> {
    match format {
        ImportFormat::Openapi => {
            let root = parse_openapi(text, input)?;
            let (vars, requests, warnings) = build_openapi(&root);
            Ok((
                render_import_file(format, source, &vars, &requests),
                warnings,
            ))
        }
        ImportFormat::Postman => {
            let doc = serde_json::from_str::<Value>(text).map_err(|err| {
                SuziError::config(format!("failed to parse {}: {err}", format.label()))
            })?;
            let root = doc.as_object().ok_or_else(|| {
                SuziError::config(format!("{} root must be an object", format.label()))
            })?;
            let items = root
                .get("item")
                .and_then(Value::as_array)
                .ok_or_else(|| SuziError::config("Postman collection has no `item` array"))?;
            let (vars, requests, warnings) = build_postman(root, items);
            Ok((
                render_import_file(format, source, &vars, &requests),
                warnings,
            ))
        }
        ImportFormat::Har => {
            let doc = serde_json::from_str::<Value>(text).map_err(|err| {
                SuziError::config(format!("failed to parse {}: {err}", format.label()))
            })?;
            let root = doc.as_object().ok_or_else(|| {
                SuziError::config(format!("{} root must be an object", format.label()))
            })?;
            let log = root
                .get("log")
                .and_then(Value::as_object)
                .ok_or_else(|| SuziError::config("HAR document has no `log` object"))?;
            let entries = log
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| SuziError::config("HAR document has no `log.entries` array"))?;
            let (requests, warnings) = build_har(entries);
            Ok((render_import_file(format, source, &[], &requests), warnings))
        }
        ImportFormat::Curl => {
            let commands = crate::curl::parse(text).map_err(|err| {
                SuziError::config(format!("failed to parse {}: {err}", format.label()))
            })?;
            let (requests, warnings) = build_curl(&commands);
            Ok((render_import_file(format, source, &[], &requests), warnings))
        }
    }
}

/// Build requests from curl commands through the HAR sanitizers so credentials are never copied.
fn build_curl(commands: &[crate::curl::CurlCommand]) -> (Vec<String>, Vec<String>) {
    use crate::curl::CurlForm;

    let mut warnings = Vec::new();
    let mut requests = Vec::new();
    let mut used_names = BTreeSet::new();
    for (index, command) in commands.iter().enumerate() {
        let label = format!("curl command {}", index + 1);
        for note in &command.notes {
            push_warning(&mut warnings, format!("{note} for {label}"));
        }
        let Some(raw_url) = command.url.as_deref().filter(|url| !url.trim().is_empty()) else {
            push_warning(&mut warnings, format!("{label} has no URL; skipped"));
            continue;
        };
        let mut raw_url = raw_url.trim().to_string();
        if !raw_url.contains("://") && !raw_url.starts_with("{{") {
            raw_url = format!("http://{raw_url}");
        }
        let mut data = command.data.clone();
        if command.get
            && let Some(query) = data.take()
        {
            raw_url.push(if raw_url.contains('?') { '&' } else { '?' });
            raw_url.push_str(&query);
        }
        let has_body = data.is_some() || command.data_file.is_some() || !command.form.is_empty();
        let method = match &command.method {
            Some(method) => method.trim().to_ascii_uppercase(),
            None if command.head => "HEAD".to_string(),
            None if command.upload => "PUT".to_string(),
            None if has_body => "POST".to_string(),
            None => "GET".to_string(),
        };
        if !is_rfc_token(&method) {
            push_warning(
                &mut warnings,
                format!("{label} has an invalid HTTP method; skipped"),
            );
            continue;
        }

        let mime = command
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| {
                let default = if command.json {
                    "application/json"
                } else {
                    "application/x-www-form-urlencoded"
                };
                default.to_string()
            });
        let mut request = Map::new();
        request.insert(
            "headers".to_string(),
            command
                .headers
                .iter()
                .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
                .collect(),
        );
        if let Some(text) = &data {
            request.insert(
                "postData".to_string(),
                serde_json::json!({"mimeType": mime, "text": text}),
            );
        }
        let url = sanitize_url(&raw_url, &mut warnings, &label);
        let mut headers = har_headers(&request, &mut warnings, &label);
        let body = har_body(&request, &mut warnings, &label).map(|(body, _)| body);
        if (data.is_some() || command.data_file.is_some())
            && !command.upload
            && !has_header(&headers, "Content-Type")
        {
            upsert_header(&mut headers, "Content-Type", &mime);
        }
        if command.json && !has_header(&headers, "Accept") {
            upsert_header(&mut headers, "Accept", "application/json");
        }

        push_warning(
            &mut warnings,
            format!("{label} has no recorded response; defaulting to status == 200"),
        );
        let mut directives = vec!["assert status == 200".to_string()];
        if let Some(secs) = command.max_time {
            directives.push(format!("timeout {secs}"));
        }
        if let Some(user) = &command.user {
            let plain = !user.is_empty()
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.@+-".contains(&b));
            let user = if plain {
                user.clone()
            } else {
                "{{secret:BASIC_AUTH_USER}}".to_string()
            };
            if !command.empty_password {
                directives.push(format!(
                    "auth basic user={user} password={{{{secret:BASIC_AUTH_PASSWORD}}}}"
                ));
            } else if !has_header(&headers, "Authorization") {
                // `@auth` needs a password, and there is none to store.
                headers.push((
                    "Authorization".to_string(),
                    "Basic {{base64:{{secret:BASIC_AUTH_USER}}:}}".to_string(),
                ));
            }
            let what = if command.user.as_deref() == Some("") {
                "credentials"
            } else {
                "password"
            };
            push_warning(
                &mut warnings,
                format!("replaced basic auth {what} with a secret placeholder for {label}"),
            );
        }
        for part in &command.form {
            directives.push(match part {
                CurlForm::Field(name, value) if is_sensitive_key(name) && !value.is_empty() => {
                    format!("form-field {name}={}", secret_ref_for_key(name))
                }
                CurlForm::Field(name, value) => format!("form-field {name}={value}"),
                CurlForm::File(name, path) => format!("form-file {name}={path}"),
            });
        }
        if let Some(path) = &command.data_file {
            directives.push(format!("body-file {path}"));
        }
        if directives.iter().any(|line| line.contains(['\n', '\r'])) {
            push_warning(
                &mut warnings,
                format!("{label} has a multi-line form value; skipped"),
            );
            continue;
        }
        let name = unique_name(&har_request_name(&method, &url), &mut used_names);
        let body = safe_body(body, &mut warnings, &label);
        let block = render_request(&name, &directives, &headers, &method, &url, body.as_deref());
        add_request_checked(&mut requests, &mut warnings, &label, block);
    }
    (requests, warnings)
}

fn is_yaml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("").to_string()
}

fn render_import_file(
    format: ImportFormat,
    source: &str,
    vars: &[(String, String)],
    requests: &[String],
) -> String {
    let mut out = String::new();
    for (name, value) in vars {
        out.push('@');
        out.push_str(name);
        out.push_str(" = ");
        out.push_str(value.trim());
        out.push('\n');
    }
    if !vars.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "# Generated by suzi import {} from {}. Secret values are never copied; set {{{{secret:NAME}}}} values with `suzi secret set`.\n",
        format.name(),
        source.replace(['\r', '\n'], " ")
    ));
    if !requests.is_empty() {
        out.push('\n');
    }
    for (index, request) in requests.iter().enumerate() {
        if index > 0 {
            out.push_str("###\n");
        }
        out.push_str(request.trim_end());
        out.push('\n');
        if index + 1 < requests.len() {
            out.push('\n');
        }
    }
    out
}

fn render_request(
    name: &str,
    directives: &[String],
    headers: &[(String, String)],
    method: &str,
    url: &str,
    body: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str("# @name ");
    out.push_str(name);
    out.push('\n');
    for directive in directives {
        out.push_str("# @");
        out.push_str(directive);
        out.push('\n');
    }
    out.push_str(method);
    out.push(' ');
    out.push_str(url);
    out.push('\n');
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push('\n');
    }
    if let Some(body) = body {
        out.push('\n');
        out.push_str(body.trim_end());
        out.push('\n');
    }
    out
}

fn add_request_checked(
    requests: &mut Vec<String>,
    warnings: &mut Vec<String>,
    label: &str,
    block: String,
) {
    match crate::parser::parse_str("imported.http", &block) {
        Ok(file) if file.requests.len() == 1 => requests.push(block),
        _ => push_warning(
            warnings,
            format!("skipped unsupported request {label}: generated syntax could not be parsed"),
        ),
    }
}

fn push_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    let message = message.into();
    if !warnings.contains(&message) {
        warnings.push(message);
    }
}

fn sanitize_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            out.push(ch);
        } else if ch.is_whitespace() {
            if !out.ends_with('_') {
                out.push('_');
            }
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    let mut result: String = trimmed.chars().take(80).collect();
    result = result.trim_matches('_').to_string();
    if result.is_empty() {
        "request".to_string()
    } else {
        result
    }
}

fn unique_name(raw: &str, used: &mut BTreeSet<String>) -> String {
    let base = sanitize_name(raw);
    let mut candidate = base.clone();
    let mut index = 2;
    while !used.insert(candidate.clone()) {
        candidate = format!("{base}_{index}");
        index += 1;
    }
    candidate
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("value");
    }
    if out.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        out.insert_str(0, "v_");
    }
    out
}

pub(crate) fn sanitize_secret_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().to_ascii_uppercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "SECRET".to_string()
    } else if trimmed.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        format!("SECRET_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn secret_ref_for_key(key: &str) -> String {
    let mut out = String::from("{{secret:");
    out.push_str(&sanitize_secret_name(key));
    out.push_str("}}");
    out
}

fn placeholder_with_fallback(name: &str, fallback: &str) -> String {
    let ident = sanitize_ident(name);
    let cleaned: String = fallback
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let cleaned = cleaned
        .replace("{{", "")
        .replace("}}", "")
        .trim()
        .to_string();
    let fallback = if cleaned.is_empty() {
        "value".to_string()
    } else {
        cleaned
    };
    let mut out = String::from("{{");
    out.push_str(&ident);
    out.push_str(" ?? ");
    out.push_str(&fallback);
    out.push_str("}}");
    out
}

fn compact_key(key: &str) -> String {
    key.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

pub(crate) fn is_sensitive_key(key: &str) -> bool {
    let key = compact_key(key);
    if key.is_empty() {
        return false;
    }
    if sensitive_compact_key(&key) {
        return true;
    }
    if let Some(rest) = key.strip_prefix('x') {
        return !rest.is_empty() && rest != "key" && sensitive_compact_key(rest);
    }
    false
}

fn sensitive_compact_key(key: &str) -> bool {
    matches!(
        key,
        "token"
            | "authorization"
            | "proxyauthorization"
            | "auth"
            | "key"
            | "bearer"
            | "jwt"
            | "signature"
            | "cookie"
            | "setcookie"
            | "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "apikey"
            | "credential"
            | "credentials"
            | "session"
            | "sessionid"
            | "csrf"
            | "csrftoken"
            | "xsrf"
            | "clientsecret"
    ) || key.ends_with("token")
        || key.ends_with("secret")
        || key.ends_with("password")
        || key.ends_with("signature")
        || key.ends_with("sessionid")
        || key.ends_with("apikey")
        || key.ends_with("secretaccesskey")
        || key.ends_with("accesskeyid")
        || key.ends_with("secretkey")
        || key.ends_with("credential")
        || key.ends_with("credentials")
        || (key.ends_with("key")
            && (key.starts_with("api")
                || key.starts_with("secret")
                || key.starts_with("access")
                || key.starts_with("private")))
}

fn is_secret_ref_value(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        let trimmed = text.trim();
        trimmed.starts_with("{{secret:") && trimmed.ends_with("}}")
    })
}

fn redact_json_secrets(value: &mut Value) {
    redact_json_secrets_with_keys(value, None);
}

fn sanitize_json_string_value(text: &str, key_values: Option<&BTreeMap<String, String>>) -> String {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || trimmed.starts_with("//") {
        let mut ignored = Vec::new();
        let sanitized = sanitize_url_with_keys(trimmed, key_values, &mut ignored, "JSON string");
        if sanitized != trimmed {
            return sanitized;
        }
    }
    text.to_string()
}

fn normalize_json_template_text(text: &str) -> Option<(String, Vec<(String, String)>)> {
    let mut out = String::new();
    let mut replacements = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut index = 0;
    while index < text.len() {
        let ch = text[index..].chars().next()?;
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            index += ch.len_utf8();
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            index += 1;
            continue;
        }
        if ch == '{'
            && text[index..].starts_with("{{")
            && let Some(relative) = text[index + 2..].find("}}")
        {
            let end = index + 2 + relative + 2;
            let token = &text[index..end];
            let marker = format!("__SUZI_UNQUOTED_TEMPLATE_{}__", replacements.len());
            out.push('"');
            out.push_str(&marker);
            out.push('"');
            replacements.push((marker, token.to_string()));
            index = end;
            continue;
        }
        out.push(ch);
        index += ch.len_utf8();
    }
    if replacements.is_empty() {
        None
    } else {
        Some((out, replacements))
    }
}

fn quote_json_template_placeholders(normalized: &str, replacements: &[(String, String)]) -> String {
    let mut out = normalized.to_string();
    for (marker, token) in replacements {
        let escaped = token.replace('\\', "\\\\").replace('"', "\\\"");
        out = out.replace(&format!("\"{marker}\""), &format!("\"{escaped}\""));
    }
    out
}

fn restore_json_template_placeholders(text: &str, replacements: &[(String, String)]) -> String {
    let mut out = text.to_string();
    for (marker, token) in replacements {
        out = out.replace(&format!("\"{marker}\""), token);
    }
    out
}

fn sanitize_json_variable_value(text: &str) -> Option<String> {
    let mut parsed = serde_json::from_str::<Value>(text).ok()?;
    redact_json_secrets(&mut parsed);
    serde_json::to_string(&parsed).ok()
}

fn redact_json_secrets_with_keys(value: &mut Value, key_values: Option<&BTreeMap<String, String>>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let resolved_key = key_values
                    .map(|values| resolve_scan_text(key, values))
                    .unwrap_or_else(|| key.clone());
                if is_sensitive_key(&resolved_key)
                    && !child.is_null()
                    && !is_secret_ref_value(child)
                {
                    *child = Value::String(secret_ref_for_key(&resolved_key));
                } else if let Value::String(text) = child {
                    let sanitized = sanitize_json_string_value(text, key_values);
                    if sanitized != *text {
                        *text = sanitized;
                    }
                } else {
                    redact_json_secrets_with_keys(child, key_values);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Value::String(text) = item {
                    let sanitized = sanitize_json_string_value(text, key_values);
                    if sanitized != *text {
                        *text = sanitized;
                    }
                } else {
                    redact_json_secrets_with_keys(item, key_values);
                }
            }
        }
        _ => {}
    }
}

fn redact_header_value(header: &str, value: &str) -> String {
    let trimmed = value.trim();
    if is_secret_ref_value(&Value::String(trimmed.to_string())) {
        return trimmed.to_string();
    }
    for (prefix, canonical) in [("Bearer ", "Bearer "), ("Basic ", "Basic ")] {
        if trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            let rest = trimmed[prefix.len()..].trim();
            if is_secret_ref_value(&Value::String(rest.to_string())) {
                return format!("{canonical}{rest}");
            }
            let secret = secret_ref_for_key(header);
            return format!("{canonical}{secret}");
        }
    }
    secret_ref_for_key(header)
}

fn percent_encode_url_fallback(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[(byte >> 4) as usize]));
            out.push(char::from(HEX[(byte & 0x0f) as usize]));
        }
    }
    out
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[(byte >> 4) as usize]));
            out.push(char::from(HEX[(byte & 0x0f) as usize]));
        }
    }
    out
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = hex_value(bytes[index + 1]);
            let low = hex_value(bytes[index + 2]);
            if let (Some(high), Some(low)) = (high, low) {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_rfc_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn is_header_value(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
}

fn sanitize_header_value(value: &str) -> String {
    value
        .trim()
        .chars()
        .map(|ch| {
            if ch == '\t' || (0x20..=0x7e).contains(&(ch as u32)) {
                ch
            } else {
                ' '
            }
        })
        .collect()
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
}

fn upsert_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(slot) = headers
        .iter_mut()
        .find(|(existing, _)| existing.eq_ignore_ascii_case(name))
    {
        slot.0 = name.to_string();
        slot.1 = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn add_header_checked(
    headers: &mut Vec<(String, String)>,
    name: &str,
    value: &str,
    warnings: &mut Vec<String>,
    label: &str,
) {
    let name = name.trim();
    let value = sanitize_header_value(value);
    if !is_rfc_token(name) {
        push_warning(warnings, format!("skipped invalid header name for {label}"));
        return;
    }
    if !is_header_value(&value) {
        push_warning(
            warnings,
            format!("skipped invalid header `{name}` for {label}"),
        );
        return;
    }
    headers.push((name.to_string(), value));
}

fn safe_body(body: Option<String>, warnings: &mut Vec<String>, label: &str) -> Option<String> {
    let body = body?;
    let trimmed = body.trim_matches('\n');
    if trimmed.trim().is_empty() {
        return None;
    }
    if trimmed
        .lines()
        .any(|line| line.trim_start().starts_with("###"))
    {
        push_warning(
            warnings,
            format!("skipped unsupported body for {label}: line starts with `###`"),
        );
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_url_line(url: &str) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < url.len() {
        let rest = &url[index..];
        if rest.starts_with("{{") {
            if let Some(end) = rest.find("}}") {
                out.push_str(&rest[..end + 2]);
                index += end + 2;
                continue;
            }
            out.push_str(rest);
            break;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            out.push_str("%20");
        } else if !ch.is_control() {
            out.push(ch);
        }
        index += ch.len_utf8();
    }
    out
}

fn strip_userinfo(url: &str, warnings: &mut Vec<String>, label: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let authority_start = scheme_end + 3;
    let authority_end = url[authority_start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |offset| authority_start + offset);
    let authority = &url[authority_start..authority_end];
    if let Some(at) = authority.rfind('@') {
        let cleaned = format!(
            "{}{}{}",
            &url[..authority_start],
            &authority[at + 1..],
            &url[authority_end..]
        );
        push_warning(
            warnings,
            format!("stripped credentials from URL userinfo for {label}"),
        );
        return cleaned;
    }
    url.to_string()
}

fn strip_schemeless_userinfo(url: &str, warnings: &mut Vec<String>, label: &str) -> String {
    let (prefix, rest) = match url.strip_prefix("//") {
        Some(rest) => ("//", rest),
        None => ("", url),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(at) = authority.rfind('@') {
        push_warning(
            warnings,
            format!("stripped credentials from URL userinfo for {label}"),
        );
        return format!("{prefix}{}{}", &authority[at + 1..], &rest[authority_end..]);
    }
    url.to_string()
}

fn redact_sensitive_pairs(
    text: &str,
    key_values: Option<&BTreeMap<String, String>>,
) -> (String, bool) {
    let mut changed = false;
    let pairs: Vec<String> = text
        .split('&')
        .map(|pair| {
            let (key, value) = match pair.split_once('=') {
                Some((key, value)) => (key, Some(value)),
                None => (pair, None),
            };
            let resolved_key = key_values
                .map(|values| resolve_scan_text(key, values))
                .unwrap_or_else(|| key.to_string());
            let decoded = percent_decode(&resolved_key);
            if is_sensitive_key(&decoded) && value.is_some_and(|value| !value.is_empty()) {
                let value = value.unwrap_or("");
                if is_secret_ref_value(&Value::String(value.trim().to_string())) {
                    return pair.to_string();
                }
                changed = true;
                return format!("{}={}", key.trim(), secret_ref_for_key(&decoded));
            }
            pair.to_string()
        })
        .collect();
    (pairs.join("&"), changed)
}

fn sanitize_sensitive_query(
    url: &str,
    key_values: Option<&BTreeMap<String, String>>,
    warnings: &mut Vec<String>,
    label: &str,
) -> String {
    let (before_fragment, fragment) = match url.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (url, None),
    };
    let (base, query) = match before_fragment.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (before_fragment, None),
    };
    if query.is_none() && fragment.is_none() {
        return url.to_string();
    }
    let mut out = base.to_string();
    if let Some(query) = query {
        let (redacted, changed) = redact_sensitive_pairs(query, key_values);
        if changed {
            push_warning(
                warnings,
                format!("replaced sensitive URL query values with secret placeholders for {label}"),
            );
        }
        out.push('?');
        out.push_str(&redacted);
    }
    if let Some(fragment) = fragment {
        let (redacted, changed) = redact_sensitive_pairs(fragment, key_values);
        if changed {
            push_warning(
                warnings,
                format!(
                    "replaced sensitive URL fragment values with secret placeholders for {label}"
                ),
            );
        }
        out.push('#');
        out.push_str(&redacted);
    }
    out
}

fn sanitize_url(url: &str, warnings: &mut Vec<String>, label: &str) -> String {
    sanitize_url_with_keys(url, None, warnings, label)
}

fn sanitize_url_with_keys(
    url: &str,
    key_values: Option<&BTreeMap<String, String>>,
    warnings: &mut Vec<String>,
    label: &str,
) -> String {
    let stripped = strip_schemeless_userinfo(url, warnings, label);
    let stripped = strip_userinfo(&stripped, warnings, label);
    let queried = sanitize_sensitive_query(&stripped, key_values, warnings, label);
    sanitize_url_line(&queried)
}

fn ensure_absolute_url(url: &str, warnings: &mut Vec<String>, label: &str) -> String {
    let url = strip_schemeless_userinfo(url, warnings, label);
    if url.contains("://") || url.starts_with("{{") || url.starts_with("//") {
        return url;
    }
    push_warning(
        warnings,
        format!("relative URL for {label}; prefixing http://localhost"),
    );
    if url.starts_with('/') {
        format!("http://localhost{url}")
    } else {
        format!("http://localhost/{url}")
    }
}

fn append_query(url: &str, key: &str, value: &str) -> String {
    let (base, fragment) = match url.split_once('#') {
        Some((base, fragment)) => (base, Some(fragment)),
        None => (url, None),
    };
    let separator = if base.contains('?') {
        if base.ends_with('?') || base.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    let mut out = format!("{base}{separator}{key}={value}");
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

fn scalar_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn resolve_ref<'a>(
    root: &'a Value,
    node: &'a Value,
    depth: usize,
    warnings: &mut Vec<String>,
    label: &str,
) -> &'a Value {
    if depth > 16 {
        push_warning(
            warnings,
            format!("reference cycle while resolving schema for {label}; skipping reference"),
        );
        return node;
    }
    let Some(obj) = node.as_object() else {
        return node;
    };
    let Some(reference) = obj.get("$ref").and_then(Value::as_str) else {
        return node;
    };
    let safe_reference = sanitize_url(reference, &mut Vec::new(), "OpenAPI reference");
    let Some(pointer) = reference.strip_prefix('#') else {
        push_warning(
            warnings,
            format!("unsupported external $ref `{safe_reference}` for {label}; skipped"),
        );
        return node;
    };
    let Some(resolved) = root.pointer(pointer) else {
        push_warning(
            warnings,
            format!("unresolved $ref `{safe_reference}` for {label}; skipped"),
        );
        return node;
    };
    resolve_ref(root, resolved, depth + 1, warnings, label)
}

fn schema_type(schema: Option<&Value>) -> Option<String> {
    let obj = schema.and_then(Value::as_object)?;
    match obj.get("type")? {
        Value::String(text) => Some(text.clone()),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .find(|item| *item != "null")
            .or_else(|| items.iter().find_map(Value::as_str))
            .map(str::to_string),
        _ => None,
    }
}

fn schema_default_sample(schema: Option<&Value>) -> String {
    let Some(obj) = schema.and_then(Value::as_object) else {
        return "value".to_string();
    };
    for key in ["example", "const", "default"] {
        if let Some(value) = obj.get(key) {
            return scalar_string(value);
        }
    }
    if let Some(first) = obj
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
    {
        return scalar_string(first);
    }
    let format = obj.get("format").and_then(Value::as_str).unwrap_or("");
    match schema_type(Some(&Value::Object(obj.clone()))).as_deref() {
        Some("integer") | Some("number") => "1".to_string(),
        Some("boolean") => "true".to_string(),
        Some("array") | Some("object") => "value".to_string(),
        Some("null") => "null".to_string(),
        _ => match format {
            "uuid" => "00000000-0000-4000-8000-000000000000".to_string(),
            "date" => "1970-01-01".to_string(),
            "date-time" => "1970-01-01T00:00:00Z".to_string(),
            "email" => "user@example.com".to_string(),
            "uri" | "url" => "https://example.com".to_string(),
            _ => "value".to_string(),
        },
    }
}

fn schema_string_sample(schema: &Map<String, Value>) -> String {
    let format = schema.get("format").and_then(Value::as_str).unwrap_or("");
    match format {
        "uuid" => "00000000-0000-4000-8000-000000000000".to_string(),
        "date" => "1970-01-01".to_string(),
        "date-time" => "1970-01-01T00:00:00Z".to_string(),
        "email" => "user@example.com".to_string(),
        "uri" | "url" => "https://example.com".to_string(),
        _ => "string".to_string(),
    }
}

fn openapi_base_url(root: &Map<String, Value>, warnings: &mut Vec<String>) -> String {
    if let Some(servers) = root.get("servers").and_then(Value::as_array)
        && let Some(first) = servers.first()
    {
        if servers.len() > 1 {
            push_warning(
                warnings,
                "multiple OpenAPI servers declared; using the first",
            );
        }
        let Some(server) = first.as_object() else {
            push_warning(
                warnings,
                "unsupported OpenAPI server entry; using http://localhost",
            );
            return "http://localhost".to_string();
        };
        let raw = server
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if raw.is_empty() {
            push_warning(
                warnings,
                "OpenAPI server URL is empty; using http://localhost",
            );
            return "http://localhost".to_string();
        }
        let variables = server.get("variables").and_then(Value::as_object);
        let resolved = substitute_server_vars(raw, variables, warnings);
        let resolved = strip_schemeless_userinfo(&resolved, warnings, "OpenAPI server URL");
        let resolved = resolved.trim_end_matches('/').to_string();
        if resolved.starts_with('/') {
            push_warning(
                warnings,
                "relative OpenAPI server URL; prefixing http://localhost",
            );
            return format!("http://localhost{resolved}");
        }
        if !resolved.contains("://") {
            push_warning(
                warnings,
                "OpenAPI server URL lacks a scheme; prefixing http://localhost/",
            );
            return format!("http://localhost/{}", resolved.trim_start_matches('/'));
        }
        return resolved;
    }
    if let Some(host) = root.get("host").and_then(Value::as_str) {
        let scheme = root
            .get("schemes")
            .and_then(Value::as_array)
            .and_then(|items| items.iter().find_map(Value::as_str))
            .unwrap_or("https");
        let base_path = root.get("basePath").and_then(Value::as_str).unwrap_or("");
        let base_path = base_path.trim_end_matches('/');
        return format!("{scheme}://{host}{base_path}");
    }
    push_warning(
        warnings,
        "no OpenAPI server URL declared; using http://localhost",
    );
    "http://localhost".to_string()
}

pub(crate) fn substitute_server_vars(
    raw: &str,
    variables: Option<&Map<String, Value>>,
    warnings: &mut Vec<String>,
) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let name = &after[..close];
            if let Some(value) = variables
                .and_then(|vars| vars.get(name))
                .and_then(Value::as_object)
                .and_then(|var| var.get("default"))
            {
                out.push_str(&scalar_string(value));
            } else {
                push_warning(
                    warnings,
                    format!("missing OpenAPI server variable default for `{name}`; using value"),
                );
                out.push_str("value");
            }
            rest = &after[close + 1..];
        } else {
            out.push_str(&rest[open..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Clone)]
struct OpenParam {
    name: String,
    location: String,
    sample: String,
}

fn openapi_params(
    raw: Option<&Value>,
    root: &Value,
    warnings: &mut Vec<String>,
    label: &str,
) -> Vec<OpenParam> {
    let Some(items) = raw.and_then(Value::as_array) else {
        if raw.is_some() {
            push_warning(
                warnings,
                format!("unsupported parameters shape for {label}; skipped"),
            );
        }
        return Vec::new();
    };
    let mut params = Vec::new();
    for item in items {
        let resolved = resolve_ref(root, item, 0, warnings, label);
        let Some(obj) = resolved.as_object() else {
            push_warning(
                warnings,
                format!("unsupported parameter shape for {label}; skipped"),
            );
            continue;
        };
        let Some(name) = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            push_warning(
                warnings,
                format!("parameter without a name for {label}; skipped"),
            );
            continue;
        };
        let Some(location) = obj.get("in").and_then(Value::as_str) else {
            push_warning(
                warnings,
                format!("parameter `{name}` without `in` for {label}; skipped"),
            );
            continue;
        };
        if !matches!(location, "path" | "query" | "header" | "cookie") {
            push_warning(
                warnings,
                format!(
                    "unsupported parameter location `{location}` for `{name}` in {label}; skipped"
                ),
            );
            continue;
        }
        if location == "cookie" {
            push_warning(
                warnings,
                format!("unsupported cookie parameter `{name}` for {label}; skipped"),
            );
            continue;
        }
        if let Some(style) = obj.get("style").and_then(Value::as_str) {
            let expected = if location == "query" {
                "form"
            } else {
                "simple"
            };
            if style != expected {
                push_warning(
                    warnings,
                    format!(
                        "unsupported parameter style `{style}` for `{name}` in {label}; using simple encoding"
                    ),
                );
            }
        }
        let schema = obj.get("schema");
        let sample = if let Some(example) = obj.get("example") {
            scalar_string(example)
        } else if let Some(examples) = obj.get("examples").and_then(Value::as_object) {
            examples
                .values()
                .find_map(|entry| {
                    entry
                        .as_object()
                        .and_then(|entry| entry.get("value"))
                        .or(Some(entry))
                })
                .map(scalar_string)
                .unwrap_or_else(|| schema_default_sample(schema))
        } else {
            schema_default_sample(schema)
        };
        params.push(OpenParam {
            name: name.to_string(),
            location: location.to_string(),
            sample,
        });
    }
    params
}

fn merge_params(base: &[OpenParam], extra: &[OpenParam]) -> Vec<OpenParam> {
    let mut merged: Vec<OpenParam> = base.to_vec();
    for param in extra {
        if let Some(slot) = merged
            .iter_mut()
            .find(|existing| existing.name == param.name && existing.location == param.location)
        {
            *slot = param.clone();
        } else {
            merged.push(param.clone());
        }
    }
    merged
}

fn header_fallback(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let cleaned = cleaned
        .replace("{{", "")
        .replace("}}", "")
        .trim()
        .to_string();
    if cleaned.is_empty() {
        "value".to_string()
    } else {
        cleaned
    }
}

fn template_value(param: &OpenParam, header: bool) -> String {
    if is_sensitive_key(&param.name) {
        let secret = secret_ref_for_key(&param.name);
        if header && param.name.eq_ignore_ascii_case("authorization") {
            let sample = param.sample.trim();
            if sample
                .get(..7)
                .is_some_and(|head| head.eq_ignore_ascii_case("Bearer "))
            {
                return format!("Bearer {secret}");
            }
            if sample
                .get(..6)
                .is_some_and(|head| head.eq_ignore_ascii_case("Basic "))
            {
                return format!("Basic {secret}");
            }
        }
        return secret;
    }
    let raw = if param.sample.trim().is_empty() {
        "value".to_string()
    } else {
        sanitize_json_string_value(&param.sample, None)
    };
    let fallback = if header {
        header_fallback(&raw)
    } else {
        percent_encode(&raw)
    };
    placeholder_with_fallback(&param.name, &fallback)
}

fn expand_path_params(
    path: &str,
    params: &[OpenParam],
    warnings: &mut Vec<String>,
    label: &str,
) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let name = &after[..close];
            if let Some(param) = params
                .iter()
                .find(|param| param.location == "path" && param.name == name)
            {
                out.push_str(&template_value(param, false));
            } else {
                push_warning(
                    warnings,
                    format!(
                        "path parameter `{name}` is not defined in OpenAPI for {label}; using placeholder"
                    ),
                );
                out.push_str(&placeholder_with_fallback(name, "value"));
            }
            rest = &after[close + 1..];
        } else {
            out.push_str(&rest[open..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn join_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    }
}

fn openapi_status(
    _root: &Value,
    op: &Map<String, Value>,
    warnings: &mut Vec<String>,
    label: &str,
) -> u16 {
    let Some(responses) = op.get("responses").and_then(Value::as_object) else {
        push_warning(
            warnings,
            format!("no responses declared for {label}; defaulting status == 200"),
        );
        return 200;
    };
    for preferred in ["200", "201", "202", "204"] {
        if responses.contains_key(preferred) {
            return preferred.parse().unwrap_or(200);
        }
    }
    let codes: Vec<u16> = responses
        .keys()
        .filter_map(|key| {
            if key.len() == 3 && key.starts_with('2') {
                key.parse::<u16>()
                    .ok()
                    .filter(|code| (200..=299).contains(code))
            } else {
                None
            }
        })
        .collect();
    if let Some(code) = codes.iter().min().copied() {
        return code;
    }
    if responses.keys().any(|key| key.eq_ignore_ascii_case("2XX")) {
        return 200;
    }
    push_warning(
        warnings,
        format!("no 2xx response declared for {label}; defaulting status == 200"),
    );
    200
}

#[derive(Default)]
struct BodyGen {
    media_type: Option<String>,
    body: Option<String>,
}

fn openapi_body(
    root: &Value,
    op: &Map<String, Value>,
    warnings: &mut Vec<String>,
    label: &str,
) -> BodyGen {
    let Some(raw_request_body) = op.get("requestBody") else {
        return BodyGen::default();
    };
    let request_body = resolve_ref(root, raw_request_body, 0, warnings, label);
    let Some(content) = request_body.get("content").and_then(Value::as_object) else {
        push_warning(
            warnings,
            format!("unsupported requestBody shape for {label}; body skipped"),
        );
        return BodyGen::default();
    };
    if content.is_empty() {
        push_warning(
            warnings,
            format!("requestBody has no media types for {label}; body skipped"),
        );
        return BodyGen::default();
    }
    let media_type = if content.contains_key("application/json") {
        "application/json".to_string()
    } else if content.contains_key("application/x-www-form-urlencoded") {
        "application/x-www-form-urlencoded".to_string()
    } else if let Some(first) = content.keys().find(|key| key.ends_with("+json")) {
        first.clone()
    } else {
        content.keys().next().cloned().unwrap_or_default()
    };
    let is_json = media_type == "application/json" || media_type.ends_with("+json");
    let is_form = media_type == "application/x-www-form-urlencoded";
    if !is_json && !is_form {
        push_warning(
            warnings,
            format!(
                "unsupported OpenAPI request body media type `{media_type}` for {label}; body omitted"
            ),
        );
        return BodyGen::default();
    }
    let Some(media) = content.get(&media_type).and_then(Value::as_object) else {
        push_warning(
            warnings,
            format!("unsupported media object for `{media_type}` in {label}; body omitted"),
        );
        return BodyGen::default();
    };
    let mut example: Option<Value> = None;
    if let Some(value) = media.get("example") {
        example = Some(value.clone());
    } else if let Some(examples) = media.get("examples").and_then(Value::as_object) {
        for entry in examples.values() {
            let resolved = resolve_ref(root, entry, 0, warnings, label);
            if let Some(obj) = resolved.as_object() {
                if let Some(value) = obj.get("value") {
                    example = Some(value.clone());
                    break;
                }
            } else if !resolved.is_null() {
                example = Some(resolved.clone());
                break;
            }
        }
    } else if let Some(schema) = media.get("schema") {
        example = Some(openapi_schema_sample(schema, root, 0, warnings, label));
    }
    let Some(mut value) = example else {
        push_warning(
            warnings,
            format!("no request body example could be generated for {label}; body omitted"),
        );
        return BodyGen::default();
    };
    redact_json_secrets(&mut value);
    if is_json {
        let body = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
        BodyGen {
            media_type: Some(media_type),
            body: Some(body),
        }
    } else if let Some(obj) = value.as_object() {
        let pairs: Vec<String> = obj
            .iter()
            .map(|(key, value)| {
                let key_encoded = percent_encode(key);
                if is_sensitive_key(key) {
                    format!("{key_encoded}={}", secret_ref_for_key(key))
                } else {
                    format!("{key_encoded}={}", percent_encode(&scalar_string(value)))
                }
            })
            .collect();
        BodyGen {
            media_type: Some(media_type),
            body: Some(pairs.join("&")),
        }
    } else {
        push_warning(
            warnings,
            format!("form-urlencoded body example is not an object for {label}; body omitted"),
        );
        BodyGen::default()
    }
}

fn openapi_schema_sample(
    schema: &Value,
    root: &Value,
    depth: usize,
    warnings: &mut Vec<String>,
    label: &str,
) -> Value {
    if depth > 12 {
        push_warning(
            warnings,
            format!("schema nesting limit exceeded while generating body for {label}"),
        );
        return Value::Null;
    }
    let schema = resolve_ref(root, schema, depth, warnings, label);
    if schema.as_bool() == Some(false) {
        return Value::Null;
    }
    let Some(obj) = schema.as_object() else {
        return Value::Null;
    };
    if let Some(example) = obj.get("example") {
        return example.clone();
    }
    if let Some(first) = obj
        .get("examples")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
    {
        return first.clone();
    }
    if let Some(value) = obj.get("const") {
        return value.clone();
    }
    if let Some(first) = obj
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
    {
        return first.clone();
    }
    if let Some(value) = obj.get("default") {
        return value.clone();
    }
    if let Some(variants) = obj
        .get("oneOf")
        .or_else(|| obj.get("anyOf"))
        .and_then(Value::as_array)
    {
        if let Some(first) = variants.first() {
            return openapi_schema_sample(first, root, depth + 1, warnings, label);
        }
        return Value::Null;
    }
    if let Some(variants) = obj.get("allOf").and_then(Value::as_array) {
        let mut merged = Map::new();
        let mut last = Value::Null;
        for variant in variants {
            let sample = openapi_schema_sample(variant, root, depth + 1, warnings, label);
            if let Some(map) = sample.as_object() {
                for (key, value) in map {
                    merged.insert(key.clone(), value.clone());
                }
                last = Value::Object(merged.clone());
            } else {
                last = sample;
            }
        }
        return last;
    }
    let kind = schema_type(Some(schema)).unwrap_or_else(|| {
        if obj.contains_key("properties") || obj.contains_key("additionalProperties") {
            "object".to_string()
        } else if obj.contains_key("items") || obj.contains_key("prefixItems") {
            "array".to_string()
        } else {
            String::new()
        }
    });
    match kind.as_str() {
        "object" => {
            let mut map = Map::new();
            if let Some(properties) = obj.get("properties").and_then(Value::as_object) {
                for (key, property_schema) in properties {
                    if is_sensitive_key(key) {
                        map.insert(key.clone(), Value::String(secret_ref_for_key(key)));
                    } else {
                        map.insert(
                            key.clone(),
                            openapi_schema_sample(
                                property_schema,
                                root,
                                depth + 1,
                                warnings,
                                label,
                            ),
                        );
                    }
                }
            }
            if map.is_empty()
                && let Some(additional) = obj.get("additionalProperties")
                && additional.is_object()
            {
                map.insert(
                    "additionalProperty".to_string(),
                    openapi_schema_sample(additional, root, depth + 1, warnings, label),
                );
            }
            Value::Object(map)
        }
        "array" => {
            let item_schema = obj
                .get("prefixItems")
                .and_then(Value::as_array)
                .and_then(|items| items.first())
                .or_else(|| {
                    obj.get("items").and_then(|items| {
                        if items.is_array() {
                            items.as_array().and_then(|array| array.first())
                        } else {
                            Some(items)
                        }
                    })
                });
            if let Some(item_schema) = item_schema {
                Value::Array(vec![openapi_schema_sample(
                    item_schema,
                    root,
                    depth + 1,
                    warnings,
                    label,
                )])
            } else {
                Value::Array(Vec::new())
            }
        }
        "integer" | "number" => Value::from(1),
        "boolean" => Value::Bool(true),
        "string" => Value::String(schema_string_sample(obj)),
        "null" => Value::Null,
        _ => Value::Null,
    }
}

fn openapi_security(
    root: &Map<String, Value>,
    op: &Map<String, Value>,
    warnings: &mut Vec<String>,
    label: &str,
) -> (HeaderPairs, HeaderPairs) {
    let mut headers = Vec::new();
    let mut query = Vec::new();
    let security = op.get("security").or_else(|| root.get("security"));
    let Some(security) = security else {
        return (headers, query);
    };
    let Some(alternatives) = security.as_array() else {
        push_warning(
            warnings,
            format!("unsupported OpenAPI security declaration for {label}; skipped"),
        );
        return (headers, query);
    };
    if alternatives.is_empty() {
        return (headers, query);
    }
    if alternatives.len() > 1 {
        push_warning(
            warnings,
            format!("multiple OpenAPI security alternatives for {label}; using the first"),
        );
    }
    let Some(requirement) = alternatives.first().and_then(Value::as_object) else {
        push_warning(
            warnings,
            format!("unsupported OpenAPI security requirement for {label}; skipped"),
        );
        return (headers, query);
    };
    let schemes = root
        .get("components")
        .and_then(Value::as_object)
        .and_then(|components| components.get("securitySchemes"))
        .and_then(Value::as_object)
        .or_else(|| root.get("securityDefinitions").and_then(Value::as_object));
    let root_value = Value::Object(root.clone());
    for scheme_key in requirement.keys() {
        let Some(raw_scheme) = schemes.and_then(|schemes| schemes.get(scheme_key)) else {
            push_warning(
                warnings,
                format!("unresolved security scheme `{scheme_key}` for {label}; skipped"),
            );
            continue;
        };
        let scheme = resolve_ref(&root_value, raw_scheme, 0, warnings, label);
        let Some(scheme_obj) = scheme.as_object() else {
            push_warning(
                warnings,
                format!("unsupported security scheme `{scheme_key}` for {label}; skipped"),
            );
            continue;
        };
        let kind = scheme_obj.get("type").and_then(Value::as_str).unwrap_or("");
        let secret = secret_ref_for_key(scheme_key);
        match kind {
            "http" => {
                let http_scheme = scheme_obj
                    .get("scheme")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                match http_scheme.as_str() {
                    "bearer" => {
                        headers.push(("Authorization".to_string(), format!("Bearer {secret}")))
                    }
                    "basic" => {
                        headers.push(("Authorization".to_string(), format!("Basic {secret}")))
                    }
                    other => push_warning(
                        warnings,
                        format!(
                            "unsupported HTTP auth scheme `{other}` in `{scheme_key}` for {label}; skipped"
                        ),
                    ),
                }
            }
            "oauth2" | "openIdConnect" => {
                headers.push(("Authorization".to_string(), format!("Bearer {secret}")));
            }
            "apiKey" => {
                let Some(name) = scheme_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                else {
                    push_warning(
                        warnings,
                        format!(
                            "apiKey security scheme `{scheme_key}` has no name for {label}; skipped"
                        ),
                    );
                    continue;
                };
                match scheme_obj.get("in").and_then(Value::as_str) {
                    Some("header") => headers.push((name.to_string(), secret)),
                    Some("query") => query.push((name.to_string(), secret)),
                    Some("cookie") => push_warning(
                        warnings,
                        format!(
                            "unsupported cookie apiKey security scheme `{scheme_key}` for {label}; skipped"
                        ),
                    ),
                    other => push_warning(
                        warnings,
                        format!(
                            "unsupported apiKey location `{}` for {label}; skipped",
                            other.unwrap_or("")
                        ),
                    ),
                }
            }
            "basic" => headers.push(("Authorization".to_string(), format!("Basic {secret}"))),
            _ => push_warning(
                warnings,
                format!(
                    "unsupported security scheme type `{kind}` in `{scheme_key}` for {label}; skipped"
                ),
            ),
        }
    }
    (headers, query)
}

fn build_openapi(root: &Map<String, Value>) -> (Vec<(String, String)>, Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut requests = Vec::new();
    let mut used_names = BTreeSet::new();
    let root_value = Value::Object(root.clone());
    let base = openapi_base_url(root, &mut warnings);
    let base = strip_userinfo(&base, &mut warnings, "OpenAPI server URL");
    let base = match base.find(['?', '#']) {
        Some(index) => {
            push_warning(
                &mut warnings,
                "ignored query or fragment in OpenAPI server URL",
            );
            base[..index].to_string()
        }
        None => base,
    };
    let base = sanitize_url_line(&base);
    let vars = vec![("base".to_string(), base.clone())];
    let paths = root
        .get("paths")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (path_key, path_item_value) in &paths {
        let Some(path_item) = path_item_value.as_object() else {
            push_warning(
                &mut warnings,
                format!("unsupported path entry `{path_key}` in OpenAPI; skipped"),
            );
            continue;
        };
        if path_item.contains_key("$ref") {
            push_warning(
                &mut warnings,
                format!("unsupported path-level $ref for `{path_key}`; skipped"),
            );
            continue;
        }
        let path_params = openapi_params(
            path_item.get("parameters"),
            &root_value,
            &mut warnings,
            &format!("path `{path_key}`"),
        );
        for method in HTTP_METHODS {
            let Some(operation_value) = path_item.get(method) else {
                continue;
            };
            let Some(op) = operation_value.as_object() else {
                push_warning(
                    &mut warnings,
                    format!("unsupported operation shape for {method} `{path_key}`; skipped"),
                );
                continue;
            };
            let method_upper = method.to_ascii_uppercase();
            let label = format!("OpenAPI {method_upper} {path_key}");
            if op.get("callbacks").is_some() {
                push_warning(
                    &mut warnings,
                    format!("unsupported OpenAPI callbacks for {label}; ignored"),
                );
            }
            if op.get("servers").is_some() {
                push_warning(
                    &mut warnings,
                    format!(
                        "unsupported operation-level servers for {label}; using document server"
                    ),
                );
            }
            let op_params =
                openapi_params(op.get("parameters"), &root_value, &mut warnings, &label);
            let params = merge_params(&path_params, &op_params);
            let name_raw = op
                .get("operationId")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!(
                        "{}_{}",
                        method,
                        path_key.trim_matches('/').replace('/', "_")
                    )
                });
            let name = unique_name(&name_raw, &mut used_names);
            let mut directives = Vec::new();
            if let Some(tags) = op.get("tags").and_then(Value::as_array) {
                for tag in tags.iter().filter_map(Value::as_str) {
                    let mut tag = tag.trim().to_string();
                    tag.retain(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'));
                    tag = tag.trim_matches('-').to_string();
                    if !tag.is_empty() {
                        directives.push(format!("tag {tag}"));
                    }
                }
            }
            let status = openapi_status(&root_value, op, &mut warnings, &label);
            directives.push(format!("assert status == {status}"));
            let bodygen = openapi_body(&root_value, op, &mut warnings, &label);
            let (auth_headers, auth_query) = openapi_security(root, op, &mut warnings, &label);
            let mut headers = Vec::new();
            let mut query_parts = Vec::new();
            for param in &params {
                match param.location.as_str() {
                    "query" => {
                        query_parts.push(format!(
                            "{}={}",
                            percent_encode(&param.name),
                            template_value(param, false)
                        ));
                    }
                    "header" => {
                        let value = template_value(param, true);
                        add_header_checked(
                            &mut headers,
                            &param.name,
                            &value,
                            &mut warnings,
                            &label,
                        );
                    }
                    "path" | "cookie" => {}
                    _ => {}
                }
            }
            for (name, value) in auth_headers {
                if !has_header(&headers, &name) {
                    add_header_checked(&mut headers, &name, &value, &mut warnings, &label);
                }
            }
            for (key, value) in auth_query {
                query_parts.push(format!("{}={value}", percent_encode(&key)));
            }
            if let (Some(media_type), Some(_)) = (&bodygen.media_type, &bodygen.body)
                && is_rfc_token("Content-Type")
                && is_header_value(media_type)
            {
                upsert_header(&mut headers, "Content-Type", media_type);
            }
            let expanded_path = expand_path_params(path_key, &params, &mut warnings, &label);
            let mut url = join_url("{{base}}", &expanded_path);
            if !query_parts.is_empty() {
                url.push('?');
                url.push_str(&query_parts.join("&"));
            }
            let url = sanitize_url_line(&url);
            let body = safe_body(bodygen.body, &mut warnings, &label);
            let block = render_request(
                &name,
                &directives,
                &headers,
                &method_upper,
                &url,
                body.as_deref(),
            );
            add_request_checked(&mut requests, &mut warnings, &label, block);
        }
    }
    (vars, requests, warnings)
}

#[derive(Default)]
struct PostmanVars {
    map: BTreeMap<String, String>,
    file_vars: Vec<(String, String)>,
}

fn scan_text_template_vars(text: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let inner = after[..end].trim();
        let name = inner
            .split_once("??")
            .map_or(inner, |(name, _)| name)
            .trim();
        if !name.is_empty() && !name.starts_with("secret:") && !name.starts_with('$') {
            out.insert(name.to_string());
        }
        rest = &after[end + 2..];
    }
}

fn collect_value_template_vars(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(text) => scan_text_template_vars(text, out),
        Value::Array(items) => {
            for item in items {
                collect_value_template_vars(item, out);
            }
        }
        Value::Object(map) => {
            for value in map.values() {
                collect_value_template_vars(value, out);
            }
        }
        _ => {}
    }
}

fn raw_postman_variables(root: &Map<String, Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(variables) = root.get("variable").and_then(Value::as_array) {
        for variable in variables {
            let Some(obj) = variable.as_object() else {
                continue;
            };
            let Some(key) = obj
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|key| !key.is_empty())
            else {
                continue;
            };
            let value = match obj.get("value") {
                Some(Value::String(text)) => text.clone(),
                Some(value) if value.is_null() => String::new(),
                Some(value @ (Value::Number(_) | Value::Bool(_))) => scalar_string(value),
                _ => continue,
            };
            out.insert(key.to_string(), value);
        }
    }
    out
}

fn resolve_scan_text(text: &str, raw: &BTreeMap<String, String>) -> String {
    let mut current = text.trim().to_string();
    for _ in 0..8 {
        let mut out = String::new();
        let mut rest = current.as_str();
        let mut changed = false;
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            if let Some(end) = after.find("}}") {
                let inner = after[..end].trim();
                let name = inner
                    .split_once("??")
                    .map_or(inner, |(name, _)| name)
                    .trim();
                if let Some(value) = raw.get(name) {
                    out.push_str(value);
                    changed = true;
                } else {
                    out.push_str("{{");
                    out.push_str(inner);
                    out.push_str("}}");
                }
                rest = &after[end + 2..];
            } else {
                out.push_str(&rest[start..]);
                rest = "";
                break;
            }
        }
        out.push_str(rest);
        if !changed || out == current {
            return out;
        }
        current = out;
    }
    current
}

fn collect_sensitive_json_template_vars(
    value: &Value,
    raw: &BTreeMap<String, String>,
    out: &mut BTreeSet<String>,
) -> bool {
    let mut found = false;
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if is_sensitive_key(&resolve_scan_text(key, raw)) {
                    found = true;
                    collect_value_template_vars(child, out);
                } else {
                    found |= collect_sensitive_json_template_vars(child, raw, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                found |= collect_sensitive_json_template_vars(item, raw, out);
            }
        }
        _ => {}
    }
    found
}

fn scan_sensitive_pairs(
    text: &str,
    raw: &BTreeMap<String, String>,
    out: &mut BTreeSet<String>,
) -> bool {
    let mut found = false;
    for pair in text.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = resolve_scan_text(key, raw);
        if is_sensitive_key(&percent_decode(&key)) && pair.contains('=') {
            found = true;
            scan_text_template_vars(value, out);
        }
    }
    found
}

fn scan_collection_variable_value(
    text: &str,
    raw: &BTreeMap<String, String>,
    out: &mut BTreeSet<String>,
) -> bool {
    scan_sensitive_url_template_vars(text, raw, out);
    if let Ok(parsed) = serde_json::from_str::<Value>(text) {
        return collect_sensitive_json_template_vars(&parsed, raw, out);
    }
    if let Some((normalized, replacements)) = normalize_json_template_text(text)
        && let Ok(parsed) = serde_json::from_str::<Value>(&quote_json_template_placeholders(
            &normalized,
            &replacements,
        ))
    {
        return collect_sensitive_json_template_vars(&parsed, raw, out);
    }
    if text.contains(['?', '#']) {
        return false;
    }
    scan_sensitive_pairs(text, raw, out)
}

fn scan_sensitive_url_template_vars(
    url: &str,
    raw: &BTreeMap<String, String>,
    out: &mut BTreeSet<String>,
) {
    let (before_fragment, fragment) = match url.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (url, None),
    };
    let (without_query, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    let authority_source = match without_query.find("://") {
        Some(scheme_end) => &without_query[scheme_end + 3..],
        None => without_query,
    };
    let authority = authority_source.split('/').next().unwrap_or("");
    if let Some((userinfo, _)) = authority.rsplit_once('@') {
        scan_text_template_vars(userinfo, out);
    }
    if !query.is_empty() {
        scan_sensitive_pairs(query, raw, out);
    }
    if let Some(fragment) = fragment {
        scan_sensitive_pairs(fragment, raw, out);
    }
}

fn collect_postman_request_sensitive_vars(
    items: &[Value],
    raw: &BTreeMap<String, String>,
    out: &mut BTreeSet<String>,
) {
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(folder_items) = obj.get("item").and_then(Value::as_array) {
            if let Some(auth) = obj.get("auth").filter(|auth| !auth.is_null()) {
                collect_postman_auth_sensitive_vars(auth, out);
            }
            collect_postman_request_sensitive_vars(folder_items, raw, out);
            continue;
        }
        let Some(request_value) = obj.get("request") else {
            continue;
        };
        let Some(request) = request_value.as_object() else {
            if let Some(url) = request_value.as_str() {
                scan_sensitive_url_template_vars(url, raw, out);
            }
            continue;
        };
        if let Some(auth) = request.get("auth").filter(|auth| !auth.is_null()) {
            collect_postman_auth_sensitive_vars(auth, out);
        }
        if let Some(cookie) = request.get("cookie") {
            collect_value_template_vars(cookie, out);
        }
        let headers = request.get("header").or_else(|| request.get("headers"));
        if let Some(items) = headers.and_then(Value::as_array) {
            for header in items {
                let Some(header) = header.as_object() else {
                    continue;
                };
                let key = header
                    .get("key")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if is_sensitive_key(&resolve_scan_text(key, raw))
                    && let Some(value) = header.get("value")
                {
                    collect_value_template_vars(value, out);
                }
            }
        } else if let Some(text) = headers.and_then(Value::as_str) {
            for line in text.lines() {
                if let Some((key, value)) = line.split_once(':')
                    && is_sensitive_key(&resolve_scan_text(key.trim(), raw))
                {
                    scan_text_template_vars(value, out);
                }
            }
        }
        match request.get("url") {
            Some(Value::String(url)) => scan_sensitive_url_template_vars(url, raw, out),
            Some(Value::Object(url)) => {
                if let Some(url_raw) = url.get("raw").and_then(Value::as_str) {
                    scan_sensitive_url_template_vars(url_raw, raw, out);
                }
                if let Some(host) = url.get("host") {
                    let host = match host {
                        Value::String(text) => text.clone(),
                        Value::Array(items) => items
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("."),
                        _ => String::new(),
                    };
                    scan_sensitive_url_template_vars(&host, raw, out);
                }
                if let Some(query) = url.get("query").and_then(Value::as_array) {
                    for entry in query.iter().filter_map(Value::as_object) {
                        let key = entry
                            .get("key")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        if is_sensitive_key(&resolve_scan_text(key, raw))
                            && let Some(value) = entry.get("value")
                        {
                            collect_value_template_vars(value, out);
                        }
                    }
                }
                if let Some(hash) = url.get("hash").and_then(Value::as_str) {
                    scan_sensitive_pairs(hash.trim_start_matches('#'), raw, out);
                }
                if let Some(variables) = url.get("variable").and_then(Value::as_array) {
                    for entry in variables.iter().filter_map(Value::as_object) {
                        let key = entry
                            .get("key")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        if is_sensitive_key(&resolve_scan_text(key, raw)) {
                            if let Some(value) = entry.get("value") {
                                collect_value_template_vars(value, out);
                            }
                        } else if let Some(value) = entry.get("value").and_then(Value::as_str) {
                            scan_sensitive_url_template_vars(value, raw, out);
                        }
                    }
                }
            }
            _ => {}
        }
        if let Some(body) = request.get("body").and_then(Value::as_object) {
            let mode = body.get("mode").and_then(Value::as_str).unwrap_or("");
            match mode {
                "raw" => {
                    if let Some(body_raw) = body.get("raw").and_then(Value::as_str) {
                        if let Ok(parsed) = serde_json::from_str::<Value>(body_raw) {
                            collect_sensitive_json_template_vars(&parsed, raw, out);
                        } else if let Some((normalized, replacements)) =
                            normalize_json_template_text(body_raw)
                            && let Ok(parsed) = serde_json::from_str::<Value>(
                                &quote_json_template_placeholders(&normalized, &replacements),
                            )
                        {
                            collect_sensitive_json_template_vars(&parsed, raw, out);
                        } else {
                            scan_sensitive_pairs(body_raw, raw, out);
                        }
                    }
                }
                "urlencoded" => {
                    if let Some(fields) = body.get("urlencoded").and_then(Value::as_array) {
                        for field in fields.iter().filter_map(Value::as_object) {
                            let key = field
                                .get("key")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim();
                            if is_sensitive_key(&resolve_scan_text(key, raw))
                                && let Some(value) = field.get("value")
                            {
                                collect_value_template_vars(value, out);
                            }
                        }
                    }
                }
                "graphql" => {
                    if let Some(graphql) = body.get("graphql").and_then(Value::as_object) {
                        match graphql.get("variables") {
                            Some(Value::String(text)) => {
                                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                                    collect_sensitive_json_template_vars(&parsed, raw, out);
                                } else {
                                    scan_text_template_vars(text, out);
                                }
                            }
                            Some(value @ Value::Object(_)) => {
                                collect_sensitive_json_template_vars(value, raw, out);
                            }
                            _ => {}
                        }
                    }
                }
                "formdata" => {
                    if let Some(fields) = body.get("formdata") {
                        collect_value_template_vars(fields, out);
                    }
                }
                "file" => {
                    if let Some(file) = body.get("file") {
                        collect_value_template_vars(file, out);
                    }
                }
                _ => {
                    if let Some(body_value) = request.get("body") {
                        collect_value_template_vars(body_value, out);
                    }
                }
            }
        }
    }
}

fn postman_sensitive_variables(
    root: &Map<String, Value>,
    items: &[Value],
    collection_auth: Option<&Value>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(auth) = collection_auth {
        collect_postman_auth_sensitive_vars(auth, &mut out);
    }
    let raw = raw_postman_variables(root);
    if let Some(variables) = root.get("variable").and_then(Value::as_array) {
        for variable in variables {
            let Some(obj) = variable.as_object() else {
                continue;
            };
            let key = obj.get("key").and_then(Value::as_str).unwrap_or("");
            let value = obj.get("value");
            if is_sensitive_key(key) {
                if let Some(value) = value {
                    collect_value_template_vars(value, &mut out);
                }
            } else if let Some(text) = value.and_then(Value::as_str)
                && scan_collection_variable_value(text, &raw, &mut out)
            {
                out.insert(key.to_string());
            }
        }
    }
    collect_postman_request_sensitive_vars(items, &raw, &mut out);
    out
}

fn has_sensitive_query_or_fragment(value: &str) -> bool {
    let Some(index) = value.find(['?', '#']) else {
        return false;
    };
    value[index + 1..].split(['&', '?', '#']).any(|part| {
        let (key, value) = match part.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (part, None),
        };
        is_sensitive_key(&percent_decode(key)) && value.is_some_and(|value| !value.is_empty())
    })
}

fn sanitize_postman_variable_value(raw: &str, key: &str, warnings: &mut Vec<String>) -> String {
    let mut clean = raw.trim().to_string();
    if let Some(json) = sanitize_json_variable_value(&clean) {
        return json;
    }
    let label = format!("Postman variable `{key}`");
    let scheme_url = clean.contains("://");
    let schemeless_userinfo = {
        let authority_end = clean.find(['/', '?', '#']).unwrap_or(clean.len());
        clean[..authority_end].contains('@')
    };
    if scheme_url {
        clean = strip_userinfo(&clean, warnings, &label);
    } else if schemeless_userinfo {
        clean = strip_schemeless_userinfo(&clean, warnings, &label);
    }
    let drop_query = scheme_url || schemeless_userinfo || has_sensitive_query_or_fragment(&clean);
    if drop_query && let Some(index) = clean.find(['?', '#']) {
        push_warning(
            warnings,
            format!("ignored query or fragment in Postman variable `{key}`"),
        );
        clean.truncate(index);
    }
    if scheme_url || schemeless_userinfo {
        clean = sanitize_url_line(&clean);
    }
    clean
}

fn sanitize_inline_postman_value(raw: &str, key: &str, warnings: &mut Vec<String>) -> String {
    let mut clean = raw.trim().to_string();
    if clean.is_empty() {
        return clean;
    }
    if let Some(json) = sanitize_json_variable_value(&clean) {
        return json;
    }
    let label = format!("Postman variable `{key}`");
    let mut url_like = false;
    if clean.contains("://") {
        clean = strip_userinfo(&clean, warnings, &label);
        url_like = true;
    } else {
        let authority_end = clean.find(['/', '?', '#']).unwrap_or(clean.len());
        if let Some(at) = clean[..authority_end].rfind('@')
            && at > 0
        {
            clean = strip_schemeless_userinfo(&clean, warnings, &label);
            url_like = true;
        }
    }
    clean = sanitize_sensitive_query(&clean, None, warnings, &label);
    if url_like {
        sanitize_url_line(&clean)
    } else {
        clean
    }
}

fn postman_variables(
    root: &Map<String, Value>,
    sensitive: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> PostmanVars {
    let mut raw = BTreeMap::new();
    if let Some(variables) = root.get("variable").and_then(Value::as_array) {
        for variable in variables {
            let Some(obj) = variable.as_object() else {
                push_warning(
                    warnings,
                    "unsupported Postman collection variable entry; skipped",
                );
                continue;
            };
            let Some(key) = obj
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|key| !key.is_empty())
            else {
                push_warning(
                    warnings,
                    "Postman collection variable without a key; skipped",
                );
                continue;
            };
            let value = match obj.get("value") {
                Some(Value::String(text)) => text.clone(),
                Some(value) if value.is_null() => String::new(),
                Some(value @ (Value::Number(_) | Value::Bool(_))) => scalar_string(value),
                Some(_) => {
                    push_warning(
                        warnings,
                        format!(
                            "unsupported structured Postman variable value for `{key}`; skipped"
                        ),
                    );
                    continue;
                }
                None => String::new(),
            };
            raw.insert(key.to_string(), value);
        }
    }
    let keys: Vec<String> = raw.keys().cloned().collect();
    let mut sensitive = sensitive.clone();
    for key in &keys {
        if is_sensitive_key(key) {
            sensitive.insert(key.clone());
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        let keys: Vec<String> = sensitive.iter().cloned().collect();
        for key in keys {
            let Some(value) = raw.get(&key) else {
                continue;
            };
            let mut referenced = BTreeSet::new();
            scan_text_template_vars(value, &mut referenced);
            for name in referenced {
                if raw.contains_key(&name) && sensitive.insert(name) {
                    changed = true;
                }
            }
        }
    }
    let mut resolved = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    for key in &keys {
        let _ = resolve_postman_variable(
            key,
            &raw,
            &sensitive,
            &mut resolved,
            &mut visiting,
            warnings,
        );
    }
    let mut out = PostmanVars::default();
    let mut used_idents = BTreeSet::new();
    for key in keys {
        let value = resolved.get(&key).cloned().unwrap_or_default();
        if sensitive.contains(&key) {
            let secret = secret_ref_for_key(&key);
            if !is_sensitive_key(&key) {
                push_warning(
                    warnings,
                    format!(
                        "Postman variable `{key}` is used in a sensitive position; replaced with a secret placeholder"
                    ),
                );
            }
            out.map.insert(key.clone(), secret);
            continue;
        }
        if value.contains("{{") {
            let clean = sanitize_inline_postman_value(&value, &key, warnings);
            out.map.insert(key.clone(), clean);
            continue;
        }
        let clean: String = value
            .chars()
            .map(|ch| if ch.is_control() { ' ' } else { ch })
            .collect();
        let clean = sanitize_postman_variable_value(&clean, &key, warnings);
        if clean.contains("}}") || clean.contains('\n') || clean.contains('\r') {
            if clean.contains("{{") && !clean.contains('\n') && !clean.contains('\r') {
                out.map.insert(key.clone(), clean);
                continue;
            }
            push_warning(
                warnings,
                format!("unsupported Postman variable value for `{key}`; using inline placeholder"),
            );
            out.map
                .insert(key.clone(), placeholder_with_fallback(&key, "example"));
            continue;
        }
        let ident = unique_ident(&sanitize_ident(&key), &mut used_idents);
        out.file_vars.push((ident.clone(), clean));
        out.map.insert(key.clone(), format!("{{{{{ident}}}}}"));
    }
    out
}

fn unique_ident(base: &str, used: &mut BTreeSet<String>) -> String {
    let mut candidate = base.to_string();
    let mut index = 2;
    while !used.insert(candidate.clone()) {
        candidate = format!("{base}_{index}");
        index += 1;
    }
    candidate
}

fn resolve_postman_variable(
    key: &str,
    raw: &BTreeMap<String, String>,
    sensitive: &BTreeSet<String>,
    resolved: &mut BTreeMap<String, String>,
    visiting: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> String {
    if let Some(value) = resolved.get(key) {
        return value.clone();
    }
    if sensitive.contains(key) {
        let secret = secret_ref_for_key(key);
        resolved.insert(key.to_string(), secret.clone());
        return secret;
    }
    if !visiting.insert(key.to_string()) {
        push_warning(
            warnings,
            format!("Postman collection variables contain a cycle at `{key}`; using placeholder"),
        );
        return placeholder_with_fallback(key, "example");
    }
    let Some(raw_value) = raw.get(key) else {
        visiting.remove(key);
        return placeholder_with_fallback(key, "example");
    };
    let mut out = String::new();
    let mut rest = raw_value.as_str();
    let mut missing = false;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("}}") {
            let inner = after[..end].trim();
            if inner.starts_with("secret:") {
                out.push_str("{{");
                out.push_str(inner);
                out.push_str("}}");
            } else if inner.starts_with('$') {
                out.push_str(&postman_builtin(inner, warnings));
            } else if raw.contains_key(inner) {
                out.push_str(&resolve_postman_variable(
                    inner, raw, sensitive, resolved, visiting, warnings,
                ));
            } else {
                missing = true;
                push_warning(
                    warnings,
                    format!(
                        "unresolved Postman variable `{{{{{inner}}}}}` while resolving `{key}`"
                    ),
                );
                out.push_str(&placeholder_with_fallback(inner, fallback_for_var(inner)));
            }
            rest = &after[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    if missing {
        push_warning(
            warnings,
            format!("Postman variable `{key}` contains unresolved references; keeping inline"),
        );
    }
    visiting.remove(key);
    resolved.insert(key.to_string(), out.clone());
    out
}

fn postman_builtin(name: &str, warnings: &mut Vec<String>) -> String {
    match name {
        "$guid" | "$randomUUID" => "{{$uuid}}".to_string(),
        "$timestamp" => "{{$timestamp}}".to_string(),
        "$isoTimestamp" => "{{$isoTimestamp}}".to_string(),
        other => {
            push_warning(
                warnings,
                format!(
                    "unsupported Postman dynamic variable `{other}`; replaced with placeholder"
                ),
            );
            "value".to_string()
        }
    }
}

fn fallback_for_var(name: &str) -> &'static str {
    let key = compact_key(name);
    if key.contains("url") || key.contains("base") || key.contains("host") || key.contains("origin")
    {
        "http://localhost"
    } else {
        "example"
    }
}

fn substitute_postman(
    text: &str,
    vars: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
    label: &str,
) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("}}") {
            let inner = after[..end].trim();
            if inner.starts_with("secret:") {
                out.push_str("{{");
                out.push_str(inner);
                out.push_str("}}");
            } else if inner.starts_with('$') {
                out.push_str(&postman_builtin(inner, warnings));
            } else if let Some(value) = vars.get(inner) {
                out.push_str(value);
            } else {
                push_warning(
                    warnings,
                    format!("unresolved Postman variable `{{{{{inner}}}}}` for {label}"),
                );
                out.push_str(&placeholder_with_fallback(inner, fallback_for_var(inner)));
            }
            rest = &after[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn postman_url_raw(
    request: &Map<String, Value>,
    warnings: &mut Vec<String>,
    label: &str,
) -> Option<String> {
    let Some(url) = request.get("url") else {
        push_warning(
            warnings,
            format!("Postman request has no URL for {label}; request skipped"),
        );
        return None;
    };
    if let Some(text) = url.as_str() {
        let text = text.trim();
        if text.is_empty() {
            push_warning(
                warnings,
                format!("Postman request URL is empty for {label}; request skipped"),
            );
            return None;
        }
        return Some(text.to_string());
    }
    let Some(obj) = url.as_object() else {
        push_warning(
            warnings,
            format!("unsupported Postman URL shape for {label}; request skipped"),
        );
        return None;
    };
    if let Some(raw) = obj
        .get("raw")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        return Some(raw.to_string());
    }
    let protocol = obj
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("https");
    let host = match obj.get("host") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("."),
        _ => String::new(),
    };
    let path = match obj.get("path") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("/"),
        _ => String::new(),
    };
    if host.is_empty() {
        push_warning(
            warnings,
            format!("Postman request URL has no host or raw value for {label}; request skipped"),
        );
        return None;
    }
    let mut built = format!("{protocol}://{host}");
    let port = match obj.get("port") {
        Some(Value::String(text)) => Some(text.trim().to_string()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    };
    if let Some(port) = port.filter(|port| !port.is_empty()) {
        if port.bytes().all(|byte| byte.is_ascii_digit()) {
            built.push(':');
            built.push_str(&port);
        } else {
            push_warning(
                warnings,
                format!("unsupported Postman URL port for {label}; omitted"),
            );
        }
    }
    let path = path.trim_start_matches('/');
    if !path.is_empty() {
        built.push('/');
        built.push_str(path);
    }
    if let Some(query) = obj.get("query").and_then(Value::as_array) {
        let pairs: Vec<String> = query
            .iter()
            .filter_map(Value::as_object)
            .filter(|entry| {
                !entry
                    .get("disabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .filter_map(|entry| {
                let key = entry.get("key").and_then(Value::as_str)?.trim();
                if key.is_empty() {
                    return None;
                }
                let value = entry.get("value").and_then(Value::as_str).unwrap_or("");
                Some(format!(
                    "{}={}",
                    encode_template_literal(key),
                    encode_template_literal(value)
                ))
            })
            .collect();
        if !pairs.is_empty() {
            built.push('?');
            built.push_str(&pairs.join("&"));
        }
    }
    if let Some(hash) = obj
        .get("hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|hash| !hash.is_empty())
    {
        built.push('#');
        built.push_str(hash);
    }
    Some(built)
}

fn encode_template_literal(text: &str) -> String {
    if text.contains("{{") {
        text.to_string()
    } else {
        percent_encode(text)
    }
}

fn postman_url_variables(
    request: &Map<String, Value>,
    vars: &PostmanVars,
    warnings: &mut Vec<String>,
    label: &str,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(variables) = request
        .get("url")
        .and_then(Value::as_object)
        .and_then(|url| url.get("variable"))
        .and_then(Value::as_array)
    else {
        return out;
    };
    let key_values = postman_file_values(vars);
    for variable in variables {
        let Some(obj) = variable.as_object() else {
            push_warning(
                warnings,
                format!("unsupported Postman URL variable shape for {label}; skipped"),
            );
            continue;
        };
        let Some(key) = obj
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|key| !key.is_empty())
        else {
            continue;
        };
        let value = obj.get("value").map(scalar_string).unwrap_or_default();
        if is_sensitive_key(key) {
            out.insert(key.to_string(), secret_ref_for_key(key));
        } else {
            let value = substitute_postman(&value, &vars.map, warnings, label);
            let value = resolve_scan_text(value.trim(), &key_values);
            let sanitized = sanitize_postman_variable_value(&value, key, warnings);
            let sample = if sanitized.trim().is_empty() {
                "value".to_string()
            } else {
                percent_encode_url_fallback(&sanitized)
            };
            out.insert(key.to_string(), placeholder_with_fallback(key, &sample));
        }
    }
    out
}

fn expand_colon_params(
    url: &str,
    url_vars: &BTreeMap<String, String>,
    vars: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
    label: &str,
) -> String {
    let bytes = url.as_bytes();
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b':'
            && (index == 0 || bytes[index - 1] == b'/')
            && let Some(&first) = bytes.get(index + 1)
            && (first.is_ascii_alphabetic() || first == b'_')
        {
            let mut end = index + 2;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let name = &url[index + 1..end];
            if let Some(value) = url_vars.get(name).or_else(|| vars.get(name)) {
                out.push_str(value);
            } else {
                push_warning(
                    warnings,
                    format!(
                        "Postman URL path variable `:{name}` is undefined for {label}; using placeholder"
                    ),
                );
                out.push_str(&placeholder_with_fallback(name, "value"));
            }
            index = end;
            continue;
        }
        let Some(ch) = url[index..].chars().next() else {
            break;
        };
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn postman_auth_details(auth: &Map<String, Value>, kind: &str) -> Map<String, Value> {
    let mut out = Map::new();
    match auth.get(kind) {
        Some(Value::Array(items)) => {
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let Some(key) = obj.get("key").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(value) = obj.get("value") {
                    out.insert(key.to_string(), value.clone());
                }
            }
        }
        Some(Value::Object(obj)) => {
            for (key, value) in obj {
                out.insert(key.clone(), value.clone());
            }
        }
        _ => {}
    }
    out
}

fn postman_auth_parts(
    auth: Option<&Value>,
    vars: &PostmanVars,
    warnings: &mut Vec<String>,
    label: &str,
) -> (HeaderPairs, HeaderPairs) {
    let mut headers = Vec::new();
    let mut query = Vec::new();
    let Some(auth) = auth.and_then(Value::as_object) else {
        return (headers, query);
    };
    let kind = auth.get("type").and_then(Value::as_str).unwrap_or("");
    if kind.is_empty() || kind == "noauth" {
        return (headers, query);
    }
    let details = postman_auth_details(auth, kind);
    let key_values = postman_file_values(vars);
    match kind {
        "bearer" => {
            let secret = "{{secret:POSTMAN_BEARER_TOKEN}}";
            headers.push(("Authorization".to_string(), format!("Bearer {secret}")));
        }
        "basic" => {
            let secret = "{{secret:POSTMAN_BASIC_AUTH}}";
            headers.push(("Authorization".to_string(), format!("Basic {secret}")));
        }
        "oauth2" => {
            let secret = "{{secret:POSTMAN_OAUTH_TOKEN}}";
            headers.push(("Authorization".to_string(), format!("Bearer {secret}")));
        }
        "apikey" => {
            let raw_key = details
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .unwrap_or("X-API-Key");
            let key = substitute_postman(raw_key, &vars.map, warnings, label);
            let key = resolve_scan_text(key.trim(), &key_values);
            let key = key.trim();
            let key = if key.is_empty() { "X-API-Key" } else { key };
            let raw_location = details
                .get("in")
                .and_then(Value::as_str)
                .unwrap_or("header");
            let location = substitute_postman(raw_location, &vars.map, warnings, label);
            let location = resolve_scan_text(location.trim(), &key_values);
            let location = location.trim();
            let secret = secret_ref_for_key(key);
            match location {
                "header" => headers.push((key.to_string(), secret)),
                "query" => query.push((key.to_string(), secret)),
                other => push_warning(
                    warnings,
                    format!("unsupported Postman apiKey location `{other}` for {label}; skipped"),
                ),
            }
        }
        other => push_warning(
            warnings,
            format!("unsupported Postman auth type `{other}` for {label}; skipped"),
        ),
    }
    (headers, query)
}

fn collect_postman_auth_sensitive_vars(auth: &Value, out: &mut BTreeSet<String>) {
    let Some(obj) = auth.as_object() else {
        collect_value_template_vars(auth, out);
        return;
    };
    let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if kind.eq_ignore_ascii_case("apikey") {
        let details = postman_auth_details(obj, kind);
        if let Some(value) = details.get("value") {
            collect_value_template_vars(value, out);
        }
        return;
    }
    collect_value_template_vars(auth, out);
}

fn postman_file_values(vars: &PostmanVars) -> BTreeMap<String, String> {
    vars.file_vars.iter().cloned().collect()
}

fn postman_headers(
    request: &Map<String, Value>,
    vars: &PostmanVars,
    warnings: &mut Vec<String>,
    label: &str,
) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    let Some(raw) = request.get("header").or_else(|| request.get("headers")) else {
        return headers;
    };
    let mut entries: Vec<(String, String)> = Vec::new();
    if let Some(items) = raw.as_array() {
        for item in items {
            let Some(obj) = item.as_object() else {
                push_warning(
                    warnings,
                    format!("unsupported Postman header entry for {label}; skipped"),
                );
                continue;
            };
            if obj
                .get("disabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                push_warning(
                    warnings,
                    format!("skipped disabled Postman header for {label}"),
                );
                continue;
            }
            let key = obj.get("key").and_then(Value::as_str).unwrap_or("").trim();
            let value = obj.get("value").and_then(Value::as_str).unwrap_or("");
            entries.push((key.to_string(), value.to_string()));
        }
    } else if let Some(text) = raw.as_str() {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some((key, value)) = line.split_once(':') {
                entries.push((key.trim().to_string(), value.trim().to_string()));
            } else {
                push_warning(
                    warnings,
                    format!("skipped malformed Postman header line for {label}"),
                );
            }
        }
    } else {
        push_warning(
            warnings,
            format!("unsupported Postman headers shape for {label}; skipped"),
        );
        return headers;
    }
    let key_values = postman_file_values(vars);
    for (key, value) in entries {
        let key = substitute_postman(&key, &vars.map, warnings, label);
        let key = resolve_scan_text(key.trim(), &key_values);
        let key = key.trim();
        if key.eq_ignore_ascii_case("content-length") {
            push_warning(
                warnings,
                format!("skipped Content-Length header for {label}"),
            );
            continue;
        }
        let value = substitute_postman(&value, &vars.map, warnings, label);
        let value = if is_sensitive_key(key) {
            redact_header_value(key, &value)
        } else {
            sanitize_json_string_value(&value, Some(&key_values))
        };
        add_header_checked(&mut headers, key, &value, warnings, label);
    }
    headers
}

fn postman_body(
    request: &Map<String, Value>,
    vars: &PostmanVars,
    warnings: &mut Vec<String>,
    label: &str,
) -> (Vec<String>, Option<String>, Option<String>) {
    let mut directives = Vec::new();
    let Some(body_value) = request.get("body") else {
        return (directives, None, None);
    };
    let Some(body) = body_value.as_object() else {
        push_warning(
            warnings,
            format!("unsupported Postman body shape for {label}; body skipped"),
        );
        return (directives, None, None);
    };
    let mode = body.get("mode").and_then(Value::as_str).unwrap_or("");
    let key_values = postman_file_values(vars);
    match mode {
        "raw" => {
            let raw = body.get("raw").and_then(Value::as_str).unwrap_or("");
            let substituted = substitute_postman(raw, &vars.map, warnings, label);
            let language = body
                .get("options")
                .and_then(Value::as_object)
                .and_then(|options| options.get("raw"))
                .and_then(Value::as_object)
                .and_then(|raw| raw.get("language"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let normalized = normalize_json_template_text(&substituted);
            let parsed = serde_json::from_str::<Value>(&substituted)
                .ok()
                .map(|value| (value, Vec::new()))
                .or_else(|| {
                    let (normalized, replacements) = normalized?;
                    let parsed = serde_json::from_str::<Value>(&normalized).ok()?;
                    Some((parsed, replacements))
                });
            let is_json = language.eq_ignore_ascii_case("json") || parsed.is_some();
            if is_json {
                match parsed {
                    Some((mut parsed, replacements)) => {
                        redact_json_secrets_with_keys(&mut parsed, Some(&key_values));
                        let pretty = serde_json::to_string_pretty(&parsed)
                            .unwrap_or_else(|_| substituted.clone());
                        let pretty = restore_json_template_placeholders(&pretty, &replacements);
                        (
                            directives,
                            Some(pretty),
                            Some("application/json".to_string()),
                        )
                    }
                    None => {
                        push_warning(
                            warnings,
                            format!("skipped malformed JSON Postman body for {label}"),
                        );
                        (directives, None, None)
                    }
                }
            } else {
                (
                    directives,
                    Some(redact_form_body_with_keys(
                        &substituted,
                        Some(&key_values),
                        warnings,
                        label,
                    )),
                    None,
                )
            }
        }
        "urlencoded" => {
            let Some(fields) = body.get("urlencoded").and_then(Value::as_array) else {
                push_warning(
                    warnings,
                    format!("unsupported Postman urlencoded body shape for {label}; body skipped"),
                );
                return (directives, None, None);
            };
            let mut pairs = Vec::new();
            for field in fields {
                let Some(obj) = field.as_object() else {
                    continue;
                };
                if obj
                    .get("disabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    continue;
                }
                let Some(key) = obj
                    .get("key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|key| !key.is_empty())
                else {
                    continue;
                };
                let key = substitute_postman(key, &vars.map, warnings, label);
                let key = resolve_scan_text(key.trim(), &key_values);
                let key = key.trim();
                if key.is_empty() {
                    continue;
                }
                let value = substitute_postman(
                    obj.get("value").and_then(Value::as_str).unwrap_or(""),
                    &vars.map,
                    warnings,
                    label,
                );
                let key_encoded = percent_encode(key);
                if is_sensitive_key(key)
                    && !is_secret_ref_value(&Value::String(value.trim().to_string()))
                {
                    pairs.push(format!("{key_encoded}={}", secret_ref_for_key(key)));
                } else {
                    pairs.push(format!("{key_encoded}={}", encode_template_literal(&value)));
                }
            }
            (
                directives,
                Some(pairs.join("&")),
                Some("application/x-www-form-urlencoded".to_string()),
            )
        }
        "graphql" => {
            let Some(graphql) = body.get("graphql").and_then(Value::as_object) else {
                push_warning(
                    warnings,
                    format!("unsupported Postman GraphQL body shape for {label}; body skipped"),
                );
                return (directives, None, None);
            };
            let query = graphql.get("query").and_then(Value::as_str).unwrap_or("");
            if query.trim().is_empty() {
                push_warning(
                    warnings,
                    format!("Postman GraphQL body has no query for {label}; body skipped"),
                );
                return (directives, None, None);
            }
            let query = substitute_postman(query, &vars.map, warnings, label);
            let mut variables_text = match graphql.get("variables") {
                Some(Value::String(text)) if !text.trim().is_empty() => {
                    substitute_postman(text, &vars.map, warnings, label)
                }
                Some(Value::String(_)) | None => String::new(),
                Some(value) => substitute_postman(&value.to_string(), &vars.map, warnings, label),
            };
            let mut variables_json = None;
            if !variables_text.trim().is_empty() {
                match serde_json::from_str::<Value>(&variables_text) {
                    Ok(mut parsed) => {
                        redact_json_secrets_with_keys(&mut parsed, Some(&key_values));
                        if !parsed.as_object().is_some_and(|obj| obj.is_empty()) {
                            variables_text = parsed.to_string();
                            variables_json = Some(variables_text);
                        }
                    }
                    Err(_) => {
                        push_warning(
                            warnings,
                            format!(
                                "Postman GraphQL variables are not valid JSON for {label}; variables skipped"
                            ),
                        );
                    }
                }
            }
            directives.push("graphql".to_string());
            if let Some(variables) = variables_json {
                directives.push(format!("graphql-variables {variables}"));
            }
            if let Some(operation) = graphql
                .get("operationName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
            {
                if is_graphql_name(operation) {
                    directives.push(format!("graphql-operation {operation}"));
                } else {
                    push_warning(
                        warnings,
                        format!("unsupported Postman GraphQL operationName for {label}; omitted"),
                    );
                }
            }
            (directives, Some(query), None)
        }
        "formdata" | "file" => {
            push_warning(
                warnings,
                format!("unsupported Postman `{mode}` body for {label}; body omitted"),
            );
            (directives, None, None)
        }
        other => {
            push_warning(
                warnings,
                format!("unsupported Postman body mode `{other}` for {label}; body omitted"),
            );
            (directives, None, None)
        }
    }
}

fn is_graphql_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn absolutize_postman_leading_var(
    url: &str,
    vars: &PostmanVars,
    warnings: &mut Vec<String>,
    label: &str,
) -> String {
    if url.contains("://") || !url.starts_with("{{") {
        return url.to_string();
    }
    let Some(end) = url[2..].find("}}").map(|offset| offset + 2) else {
        return url.to_string();
    };
    let inner = &url[2..end];
    let name = inner
        .split_once("??")
        .map_or(inner, |(name, _)| name)
        .trim();
    let Some((_, value)) = vars.file_vars.iter().find(|(ident, _)| ident == name) else {
        return url.to_string();
    };
    let value = value.trim();
    if value.is_empty() || value.contains("://") || value.starts_with("{{") {
        return url.to_string();
    }
    if value.starts_with('/') {
        push_warning(
            warnings,
            format!("relative URL for {label}; prefixing http://localhost"),
        );
        format!("http://localhost{url}")
    } else {
        push_warning(
            warnings,
            format!("relative URL for {label}; prefixing http://"),
        );
        format!("http://{url}")
    }
}

fn postman_items(
    items: &[Value],
    collection_auth: Option<&Value>,
    vars: &PostmanVars,
    requests: &mut Vec<String>,
    used_names: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    for item in items {
        let Some(obj) = item.as_object() else {
            push_warning(warnings, "unsupported Postman item entry; skipped");
            continue;
        };
        if let Some(folder_items) = obj.get("item").and_then(Value::as_array) {
            let folder_auth = obj
                .get("auth")
                .filter(|auth| !auth.is_null())
                .or(collection_auth);
            postman_items(
                folder_items,
                folder_auth,
                vars,
                requests,
                used_names,
                warnings,
            );
            continue;
        }
        let Some(request_value) = obj.get("request") else {
            push_warning(warnings, "Postman item without request skipped");
            continue;
        };
        let item_name = obj.get("name").and_then(Value::as_str).unwrap_or("request");
        let label = format!("Postman item `{item_name}`");
        let (method, request) = if let Some(url) = request_value.as_str() {
            let mut map = Map::new();
            map.insert("url".to_string(), Value::String(url.to_string()));
            ("GET".to_string(), map)
        } else if let Some(request_map) = request_value.as_object() {
            let method = request_map
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            (method, request_map.clone())
        } else {
            push_warning(
                warnings,
                format!("unsupported Postman request shape for {label}; skipped"),
            );
            continue;
        };
        if !is_rfc_token(&method) {
            push_warning(warnings, format!("invalid HTTP method in {label}; skipped"));
            continue;
        }
        let Some(raw_url) = postman_url_raw(&request, warnings, &label) else {
            continue;
        };
        let mut url = substitute_postman(&raw_url, &vars.map, warnings, &label);
        let url_vars = postman_url_variables(&request, vars, warnings, &label);
        url = expand_colon_params(&url, &url_vars, &vars.map, warnings, &label);
        url = absolutize_postman_leading_var(&url, vars, warnings, &label);
        url = ensure_absolute_url(&url, warnings, &label);
        let key_values = postman_file_values(vars);
        url = sanitize_url_with_keys(&url, Some(&key_values), warnings, &label);
        let mut headers = postman_headers(&request, vars, warnings, &label);
        if let Some(cookies) = request.get("cookie").and_then(Value::as_array)
            && !cookies.is_empty()
        {
            push_warning(warnings, format!("skipped Postman cookies for {label}"));
        }
        let auth = request
            .get("auth")
            .filter(|auth| !auth.is_null())
            .or(collection_auth);
        let (auth_headers, auth_query) = postman_auth_parts(auth, vars, warnings, &label);
        for (name, value) in auth_headers {
            if !has_header(&headers, &name) {
                add_header_checked(&mut headers, &name, &value, warnings, &label);
            }
        }
        for (key, value) in auth_query {
            url = append_query(&url, &percent_encode(&key), &value);
        }
        let (mut directives, body, content_type) = postman_body(&request, vars, warnings, &label);
        if let Some(content_type) = content_type
            && !has_header(&headers, "Content-Type")
        {
            upsert_header(&mut headers, "Content-Type", &content_type);
        }
        directives.push("assert status == 200".to_string());
        let name = unique_name(item_name, used_names);
        let body = safe_body(body, warnings, &label);
        let block = render_request(&name, &directives, &headers, &method, &url, body.as_deref());
        add_request_checked(requests, warnings, &label, block);
    }
}

fn build_postman(
    root: &Map<String, Value>,
    items: &[Value],
) -> (Vec<(String, String)>, Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let collection_auth = root.get("auth");
    let sensitive = postman_sensitive_variables(root, items, collection_auth);
    let vars = postman_variables(root, &sensitive, &mut warnings);
    let mut requests = Vec::new();
    let mut used_names = BTreeSet::new();
    postman_items(
        items,
        collection_auth,
        &vars,
        &mut requests,
        &mut used_names,
        &mut warnings,
    );
    (vars.file_vars, requests, warnings)
}

fn redact_form_body(text: &str, warnings: &mut Vec<String>, label: &str) -> String {
    redact_form_body_with_keys(text, None, warnings, label)
}

fn redact_form_body_with_keys(
    text: &str,
    key_values: Option<&BTreeMap<String, String>>,
    warnings: &mut Vec<String>,
    label: &str,
) -> String {
    if has_quoted_sensitive_key(text) {
        push_warning(
            warnings,
            format!("skipped malformed JSON body with sensitive fields for {label}"),
        );
        return String::new();
    }
    let (redacted, changed) = redact_sensitive_pairs(text, key_values);
    if changed {
        push_warning(
            warnings,
            format!("replaced sensitive form fields with secret placeholders for {label}"),
        );
    }
    redacted
}

fn redact_body_text(mime: &str, text: &str, warnings: &mut Vec<String>, label: &str) -> String {
    let mime_lower = mime.to_ascii_lowercase();
    let trimmed = text.trim();
    if mime_lower.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
            redact_json_secrets(&mut parsed);
            return serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| text.to_string());
        }
        // Unquoted templates, such as `{"count": {{N}}}`.
        if let Some((normalized, replacements)) = normalize_json_template_text(text)
            && let Ok(mut parsed) = serde_json::from_str::<Value>(&normalized)
        {
            redact_json_secrets(&mut parsed);
            if let Ok(pretty) = serde_json::to_string_pretty(&parsed) {
                return restore_json_template_placeholders(&pretty, &replacements);
            }
        }
        if mime_lower.contains("json") {
            push_warning(warnings, format!("skipped malformed JSON body for {label}"));
            return String::new();
        }
    }
    if mime_lower.starts_with("multipart/") {
        return redact_multipart_text(text, warnings, label);
    }
    redact_form_body(text, warnings, label)
}

/// Whether text that is not one JSON document has a `"password":`-like key.
fn has_quoted_sensitive_key(text: &str) -> bool {
    static QUOTED_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""([^"]*)"\s*:"#).unwrap());
    QUOTED_KEY.captures_iter(text).any(|captures| {
        let key = serde_json::from_str::<String>(&format!("\"{}\"", &captures[1]));
        is_sensitive_key(key.as_deref().unwrap_or(&captures[1]))
    })
}

/// Replace the content of sensitive fields in a raw multipart body, as browsers copy it.
fn redact_multipart_text(text: &str, warnings: &mut Vec<String>, label: &str) -> String {
    static FIELD_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^content-disposition:.*?[;\s]name="?([^";]*)"#).unwrap()
    });
    // The first delimiter line names the boundary. A value can have lines like `-----BEGIN` too.
    let delimiter = text
        .lines()
        .map(str::trim_end)
        .find(|line| line.starts_with("--"));
    let mut out: Vec<String> = Vec::new();
    let mut key: Option<String> = None;
    let mut in_content = false;
    for line in text.split('\n') {
        let end = line.trim_end();
        if delimiter.is_some_and(|mark| {
            end.strip_prefix(mark)
                .is_some_and(|rest| matches!(rest, "" | "--"))
        }) {
            key = None;
            in_content = false;
        } else if in_content {
            if let Some(key) = &key {
                // The placeholder stands for every line of the value.
                let placeholder = secret_ref_for_key(key);
                if !out.last().is_some_and(|last| last.trim() == placeholder) {
                    out.push(placeholder + if line.ends_with('\r') { "\r" } else { "" });
                }
                continue;
            }
        } else if line.trim().is_empty() {
            in_content = true;
        } else if let Some(captures) = FIELD_NAME.captures(line) {
            key = Some(captures[1].to_string()).filter(|name| is_sensitive_key(name));
            if key.is_some() {
                push_warning(
                    warnings,
                    format!("replaced sensitive form fields with secret placeholders for {label}"),
                );
            }
        }
        out.push(line.to_string());
    }
    out.join("\n")
}

fn har_request_name(method: &str, raw_url: &str) -> String {
    let without_scheme = raw_url.split_once("://").map_or(raw_url, |(_, rest)| rest);
    let path = without_scheme
        .find('/')
        .filter(|index| {
            let query = without_scheme
                .find(['?', '#'])
                .unwrap_or(without_scheme.len());
            *index < query
        })
        .map(|index| {
            without_scheme[index..]
                .split(['?', '#'])
                .next()
                .unwrap_or("")
        })
        .unwrap_or("");
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        method.to_ascii_lowercase()
    } else {
        format!(
            "{}_{}",
            method.to_ascii_lowercase(),
            trimmed.replace('/', "_")
        )
    }
}

fn har_headers(
    request: &Map<String, Value>,
    warnings: &mut Vec<String>,
    label: &str,
) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    let Some(items) = request.get("headers").and_then(Value::as_array) else {
        return headers;
    };
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let name = obj.get("name").and_then(Value::as_str).unwrap_or("").trim();
        let value = obj.get("value").and_then(Value::as_str).unwrap_or("");
        if name.starts_with(':') {
            push_warning(
                warnings,
                format!("skipped HTTP/2 pseudo-header for {label}"),
            );
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            push_warning(
                warnings,
                format!("skipped Content-Length header for {label}"),
            );
            continue;
        }
        let value = if is_sensitive_key(name) {
            redact_header_value(name, value)
        } else {
            sanitize_json_string_value(value, None)
        };
        add_header_checked(&mut headers, name, &value, warnings, label);
    }
    headers
}

fn har_body(
    request: &Map<String, Value>,
    warnings: &mut Vec<String>,
    label: &str,
) -> Option<(String, Option<String>)> {
    let post = request.get("postData").and_then(Value::as_object)?;
    let mime = post.get("mimeType").and_then(Value::as_str).unwrap_or("");
    if let Some(text) = post.get("text").and_then(Value::as_str)
        && !text.is_empty()
    {
        let body = redact_body_text(mime, text, warnings, label);
        if body.trim().is_empty() {
            return None;
        }
        let content_type = (!mime.trim().is_empty()).then(|| mime.trim().to_string());
        return Some((body, content_type));
    }
    if let Some(params) = post.get("params").and_then(Value::as_array) {
        let mut pairs = Vec::new();
        for param in params {
            let Some(obj) = param.as_object() else {
                continue;
            };
            let Some(name) = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
            else {
                continue;
            };
            let value = obj.get("value").and_then(Value::as_str).unwrap_or("");
            let name_encoded = percent_encode(name);
            if is_sensitive_key(name) {
                pairs.push(format!("{name_encoded}={}", secret_ref_for_key(name)));
            } else {
                pairs.push(format!("{name_encoded}={}", percent_encode(value)));
            }
        }
        if pairs.is_empty() {
            return None;
        }
        let content_type = if mime.trim().is_empty() {
            "application/x-www-form-urlencoded".to_string()
        } else {
            mime.trim().to_string()
        };
        return Some((pairs.join("&"), Some(content_type)));
    }
    None
}

fn build_har(entries: &[Value]) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut requests = Vec::new();
    let mut used_names = BTreeSet::new();
    for (index, entry_value) in entries.iter().enumerate() {
        let label = format!("HAR entry {}", index + 1);
        let Some(entry) = entry_value.as_object() else {
            push_warning(&mut warnings, format!("unsupported {label} shape; skipped"));
            continue;
        };
        let Some(request) = entry.get("request").and_then(Value::as_object) else {
            push_warning(
                &mut warnings,
                format!("{label} has no request object; skipped"),
            );
            continue;
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if !is_rfc_token(&method) {
            push_warning(
                &mut warnings,
                format!("{label} has an invalid HTTP method; skipped"),
            );
            continue;
        }
        let raw_url = request
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if raw_url.is_empty() {
            push_warning(&mut warnings, format!("{label} has no URL; skipped"));
            continue;
        }
        let url = sanitize_url(raw_url, &mut warnings, &label);
        let mut headers = har_headers(request, &mut warnings, &label);
        if let Some(cookies) = request.get("cookies").and_then(Value::as_array)
            && !cookies.is_empty()
        {
            push_warning(
                &mut warnings,
                format!("skipped recorded cookies for {label}"),
            );
        }
        let (body, content_type) = match har_body(request, &mut warnings, &label) {
            Some((body, content_type)) => (Some(body), content_type),
            None => (None, None),
        };
        if let Some(content_type) = content_type
            && !has_header(&headers, "Content-Type")
        {
            upsert_header(&mut headers, "Content-Type", &content_type);
        }
        let status = entry
            .get("response")
            .and_then(Value::as_object)
            .and_then(|response| response.get("status"))
            .and_then(Value::as_u64)
            .filter(|status| (100..=599).contains(status))
            .map(|status| status as u16)
            .unwrap_or_else(|| {
                push_warning(
                    &mut warnings,
                    format!(
                        "{label} has no valid recorded response status; defaulting status == 200"
                    ),
                );
                200
            });
        let name = unique_name(&har_request_name(&method, &url), &mut used_names);
        let directives = vec![format!("assert status == {status}")];
        let body = safe_body(body, &mut warnings, &label);
        let block = render_request(&name, &directives, &headers, &method, &url, body.as_deref());
        add_request_checked(&mut requests, &mut warnings, &label, block);
    }
    (requests, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_imported(content: &str) -> crate::parser::RequestFile {
        crate::parser::parse_str("imported.http", content).unwrap()
    }

    /// A user without a password is commonly an API key.
    #[test]
    fn basic_auth_users_without_a_password_do_not_leak() {
        let import = |format, text: &str| {
            let (content, warnings) = generate(format, text, Path::new("in"), "in").unwrap();
            parse_imported(&content);
            let all = format!("{content}{}", warnings.join("\n"));
            assert!(!all.contains("dummy"), "{all}");
            assert!(!all.contains("ZHVtbXl"), "{all}");
            content
        };
        for user in ["'dummy-key:'", "'dummy-key: '", "$'dummy-key:'"] {
            let content = import(
                ImportFormat::Curl,
                &format!("curl -u {user} https://a.test/x"),
            );
            let header = "Authorization: Basic {{base64:{{secret:BASIC_AUTH_USER}}:}}";
            assert!(content.contains(header), "{content}");
            assert!(!content.contains("@auth"), "{content}");
        }
        let content = import(ImportFormat::Curl, "curl --user dummy-key https://a.test/x");
        assert!(content.contains(
            "# @auth basic user={{secret:BASIC_AUTH_USER}} password={{secret:BASIC_AUTH_PASSWORD}}"
        ));

        for url in ["https://dummy-key@a.test/x", "https://dummy-key:@a.test/x"] {
            let content = import(ImportFormat::Curl, &format!("curl '{url}'"));
            assert!(content.contains("GET https://a.test/x"), "{content}");
            let har = serde_json::json!({"log": {"entries": [{
                "request": {"method": "GET", "url": url, "headers": [
                    {"name": "Authorization", "value": "Basic ZHVtbXkta2V5Og=="}
                ]},
                "response": {"status": 200}
            }]}});
            let content = import(ImportFormat::Har, &har.to_string());
            assert!(
                content.contains("Basic {{secret:AUTHORIZATION}}"),
                "{content}"
            );
            for password in [Value::Null, Value::from("")] {
                let postman = serde_json::json!({"item": [{"name": "p", "request": {
                    "method": "GET", "url": url,
                    "auth": {"type": "basic", "basic": [
                        {"key": "username", "value": "dummy-key"},
                        {"key": "password", "value": password}
                    ]}
                }}]});
                let content = import(ImportFormat::Postman, &postman.to_string());
                assert!(
                    content.contains("{{secret:POSTMAN_BASIC_AUTH}}"),
                    "{content}"
                );
            }
        }
    }

    /// Found by `fuzz/fuzz_targets/curl.rs`.
    #[test]
    fn curl_bodies_that_are_not_one_json_document_do_not_leak() {
        let import = |body: &str| {
            let command = format!("curl https://api.test/a {body}");
            let (content, warnings) =
                generate(ImportFormat::Curl, &command, Path::new("c.sh"), "c.sh").unwrap();
            parse_imported(&content);
            assert!(!content.contains("dummy"), "{content}");
            (content, warnings.join("\n"))
        };

        let (content, _) =
            import(r#"-d "{\"n\": $COUNT, \"password\": \"dummy-1\", \"user\": \"me\"}""#);
        assert!(content.contains(r#""n": {{COUNT}}"#), "{content}");
        assert!(content.contains(r#""password": "{{secret:PASSWORD}}""#));
        assert!(content.contains(r#""user": "me""#));

        for body in [
            r#"-d '{"password":"dummy-1",}'"#,
            r#"-d '{"a":1}
{"\u0070assword" : ["dummy-1"]}'"#,
        ] {
            let (content, warnings) = import(body);
            assert!(!content.contains("assword"), "{content}");
            assert!(warnings.contains("skipped malformed JSON body"));
        }

        let (content, _) = import(
            "-H 'Content-Type: multipart/form-data; boundary=--B' --data-raw $'----B\\r\\nContent-Disposition: form-data; name=\"note\"\\r\\n\\r\\nhello\\r\\n----B\\r\\nContent-Disposition: form-data; name=\"private_key\"\\r\\n\\r\\n-----BEGIN dummy-1-----\\r\\ndummy-2\\r\\n----B--\\r\\n'",
        );
        assert!(content.contains("hello"), "{content}");
        assert!(content.contains("\n{{secret:PRIVATE_KEY}}"), "{content}");
    }

    #[test]
    fn openapi_fixture_generates_parseable_requests_without_secrets() {
        let text = r#"{
            "openapi": "3.0.3",
            "info": {"title": "Pets", "version": "1"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
            "security": [{"bearerAuth": []}],
            "paths": {
                "/pets/{id}": {
                    "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}, "example": "pet-1"}],
                    "get": {
                        "operationId": "getPet",
                        "tags": ["pets"],
                        "parameters": [{"name": "include", "in": "query", "schema": {"type": "string", "enum": ["owner"]}}],
                        "responses": {"200": {"description": "ok"}}
                    }
                },
                "/pets": {
                    "post": {
                        "operationId": "createPet",
                        "requestBody": {"content": {"application/json": {"example": {"name": "Rex", "api_key": "hardcoded-secret"}}}},
                        "responses": {"201": {"description": "created"}}
                    }
                }
            }
        }"#;
        let path = Path::new("spec.json");
        let (content, warnings) = generate(ImportFormat::Openapi, text, path, "spec.json").unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(content.contains("@base = https://api.example.com/v1"));
        assert!(content.contains("GET {{base}}/pets/{{id ?? pet-1}}"));
        assert!(content.contains("Authorization: Bearer {{secret:BEARERAUTH}}"));
        assert!(content.contains("include={{include ?? owner}}"));
        assert!(content.contains("POST {{base}}/pets"));
        assert!(content.contains("assert status == 201"));
        assert!(content.contains("{{secret:API_KEY}}"));
        assert!(!content.contains("hardcoded-secret"));
        let parsed = parse_imported(&content);
        assert_eq!(parsed.requests.len(), 2);
        assert_eq!(parsed.requests[0].name, "createPet");
        assert_eq!(parsed.requests[1].name, "getPet");
    }

    #[test]
    fn openapi_yaml_fixture_resolves_refs_and_warns_for_unsupported_constructs() {
        let text = r#"
openapi: 3.0.3
info:
  title: Pets
  version: "1"
servers:
  - url: https://{region}.example.com/{version}
    variables:
      region:
        default: us
      version:
        default: v1
paths:
  /pets:
    get:
      operationId: listPets
      parameters:
        - name: session
          in: cookie
          schema:
            type: string
      callbacks: {}
      responses:
        "200":
          description: ok
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
      responses: {}
"#;
        let path = Path::new("spec.yaml");
        let (content, warnings) = generate(ImportFormat::Openapi, text, path, "spec.yaml").unwrap();
        assert!(content.contains("@base = https://us.example.com/v1"));
        assert!(content.contains("GET {{base}}/pets"));
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("cookie parameter"))
        );
        assert!(warnings.iter().any(|warning| warning.contains("callbacks")));
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("unsupported OpenAPI request body media type"))
        );
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("no 2xx response"))
        );
        let parsed = parse_imported(&content);
        assert_eq!(parsed.requests.len(), 2);
    }

    #[test]
    fn openapi_schema_generates_nested_body_and_redacts_sensitive_propertes() {
        let text = r##"{
            "openapi": "3.0.3",
            "servers": [{"url": "http://localhost:9"}],
            "components": {"schemas": {"Pet": {"type": "object", "properties": {"id": {"type": "integer"}, "tags": {"type": "array", "items": {"type": "string"}}, "owner": {"$ref": "#/components/schemas/Owner"}}, "required": ["id"]}, "Owner": {"type": "object", "properties": {"name": {"type": "string"}, "password": {"type": "string"}}}}},
            "paths": {"/pets": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}}, "responses": {"200": {}}}}}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Openapi,
            text,
            Path::new("spec.json"),
            "spec.json",
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(content.contains("\"id\": 1"));
        assert!(content.contains("\"tags\": [\n"));
        assert!(content.contains("\"name\": \"string\""));
        assert!(content.contains("\"password\": \"{{secret:PASSWORD}}\""));
        assert!(content.contains("Content-Type: application/json"));
        let parsed = parse_imported(&content);
        assert_eq!(parsed.requests.len(), 1);
    }

    #[test]
    fn postman_redacts_auth_headers_variables_and_json_body() {
        let text = r#"{
            "info": {"name": "Col", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "variable": [
                {"key": "baseUrl", "value": "https://api.example.com"},
                {"key": "customerId", "value": "cust-42"},
                {"key": "clientSecret", "value": "super-secret-value"}
            ],
            "auth": {"type": "bearer"},
            "item": [{
                "name": "Create pet",
                "request": {
                    "method": "POST",
                    "url": {"raw": "{{baseUrl}}/customers/:customerId/pets?api_key=hardcoded-query-secret"},
                    "urlVars": {},
                    "header": [{"key": "Authorization", "value": "Bearer hardcoded-header-token"}, {"key": "Content-Length", "value": "12"}, {"key": "X-API-Key", "value": "hardcoded-key"}],
                    "body": {"mode": "raw", "raw": "{\"name\":\"Rex\",\"client_secret\":\"{{clientSecret}}\",\"password\":\"hardcoded-body-secret\",\"nested\":{\"access_token\":\"nested-secret\"}}", "options": {"raw": {"language": "json"}}}
                }
            }]
        }"#;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(content.contains("@baseUrl = https://api.example.com"));
        assert!(content.contains("@customerId = cust-42"));
        assert!(!content.contains("super-secret-value"));
        assert!(!content.contains("hardcoded-header-token"));
        assert!(!content.contains("hardcoded-key"));
        assert!(!content.contains("hardcoded-body-secret"));
        assert!(!content.contains("nested-secret"));
        assert!(!content.contains("hardcoded-query-secret"));
        assert!(content.contains("{{secret:CLIENTSECRET}}"));
        assert!(content.contains("{{secret:AUTHORIZATION}}"));
        assert!(content.contains("{{secret:API_KEY}}"));
        assert!(
            content.contains(
                "POST {{baseUrl}}/customers/{{customerId}}/pets?api_key={{secret:API_KEY}}"
            )
        );
        let parsed = parse_imported(&content);
        assert_eq!(parsed.requests.len(), 1);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("Content-Length"))
        );
    }

    #[test]
    fn postman_graphql_body_and_urlencoded_body_are_supported() {
        let text = r#"{
            "info": {"name": "Col", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [
                {"name": "GQL", "request": {"method": "POST", "url": "https://api.example.com/graphql", "body": {"mode": "graphql", "graphql": {"query": "query Q { me { id } }", "variables": "{\"token\":\"secret-var\",\"id\":1}", "operationName": "Q"}}}},
                {"name": "Form", "request": {"method": "POST", "url": "https://api.example.com/form", "body": {"mode": "urlencoded", "urlencoded": [{"key": "name", "value": "Rex"}, {"key": "password", "value": "form-secret"}]}}}
            ]
        }"#;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(content.contains("# @graphql"));
        assert!(content.contains("# @graphql-variables {\"id\":1,\"token\":\"{{secret:TOKEN}}\"}"));
        assert!(content.contains("# @graphql-operation Q"));
        assert!(content.contains("password={{secret:PASSWORD}}"));
        assert!(!content.contains("secret-var"));
        assert!(!content.contains("form-secret"));
        assert!(warnings.is_empty(), "{warnings:?}");
        let parsed = parse_imported(&content);
        assert_eq!(parsed.requests.len(), 2);
    }

    #[test]
    fn har_redacts_headers_query_and_body_and_warns_skipped_cookies() {
        let text = r#"{
            "log": {"entries": [{
                "request": {
                    "method": "POST",
                    "url": "https://user:pass@api.example.com/items?q=hello&access_token=query-secret",
                    "headers": [
                        {"name": ":authority", "value": "api.example.com"},
                        {"name": "Authorization", "value": "Bearer header-secret"},
                        {"name": "Content-Length", "value": "10"}
                    ],
                    "cookies": [{"name": "sid", "value": "cookie-secret"}],
                    "postData": {"mimeType": "application/json", "text": "{\"token\":\"body-secret\",\"name\":\"x\"}"}
                },
                "response": {"status": 201}
            }, {
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/plain?x=1",
                    "headers": []
                }
            }]
        }}"#;
        let (content, warnings) = generate(
            ImportFormat::Har,
            text,
            Path::new("archive.har"),
            "archive.har",
        )
        .unwrap();
        assert!(!content.contains("header-secret"));
        assert!(!content.contains("query-secret"));
        assert!(!content.contains("body-secret"));
        assert!(!content.contains("cookie-secret"));
        assert!(!content.contains("user:pass"));
        assert!(content.contains(
            "https://api.example.com/items?q=hello&access_token={{secret:ACCESS_TOKEN}}"
        ));
        assert!(content.contains("Authorization: Bearer {{secret:AUTHORIZATION}}"));
        assert!(content.contains("\"token\": \"{{secret:TOKEN}}\""));
        assert!(content.contains("assert status == 201"));
        assert!(content.contains("assert status == 200"));
        assert!(warnings.iter().any(|warning| warning.contains("cookies")));
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("no valid recorded response status"))
        );
        let parsed = parse_imported(&content);
        assert_eq!(parsed.requests.len(), 2);
    }

    #[test]
    fn sensitive_key_heuristic_and_header_prefixes() {
        assert!(is_sensitive_key("Authorization"));
        assert!(is_sensitive_key("x-api-key"));
        assert!(is_sensitive_key("refresh_token"));
        assert!(is_sensitive_key("X-Amz-Signature"));
        assert!(is_sensitive_key("X-Amz-SessionId"));
        assert!(is_sensitive_key("clientSecret"));
        assert!(is_sensitive_key("auth"));
        assert!(is_sensitive_key("key"));
        assert!(is_sensitive_key("jwt"));
        assert!(is_sensitive_key("signature"));
        assert!(!is_sensitive_key("monkey"));
        assert!(!is_sensitive_key("sort_key"));
        assert_eq!(
            redact_header_value("Authorization", "Bearer abc"),
            "Bearer {{secret:AUTHORIZATION}}"
        );
        assert_eq!(
            redact_header_value("Authorization", "Basic abc"),
            "Basic {{secret:AUTHORIZATION}}"
        );
        assert_eq!(
            redact_header_value("X-API-Key", "abc"),
            "{{secret:X_API_KEY}}"
        );
        assert_eq!(
            redact_header_value("Authorization", "Bearer {{secret:OTHER}}"),
            "Bearer {{secret:OTHER}}"
        );
    }

    #[test]
    fn malformed_and_empty_imports_fail_cleanly() {
        let dir = std::env::temp_dir().join(format!("suzi-import-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.json");
        fs::write(&bad, "{not json").unwrap();
        assert!(import_file(ImportFormat::Openapi, &bad, None).is_err());
        let empty = dir.join("empty.har");
        fs::write(&empty, r#"{"log":{"entries":[]}}"#).unwrap();
        let err = import_file(ImportFormat::Har, &empty, None).unwrap_err();
        assert!(err.message.contains("no importable requests"));
        let out = dir.join("out");
        let input = dir.join("one.har");
        fs::write(
            &input,
            r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.com","headers":[]}}]}}"#,
        )
        .unwrap();
        let imported = import_file(ImportFormat::Har, &input, Some(&out)).unwrap();
        assert_eq!(
            imported.written.as_ref().unwrap().file_name().unwrap(),
            "one.http"
        );
        let err = import_file(ImportFormat::Har, &input, Some(&out)).unwrap_err();
        assert!(err.message.contains("already exists"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let out2 = dir.join("out-symlink");
            fs::create_dir_all(&out2).unwrap();
            let link = out2.join("one.http");
            let outside = dir.join("outside.txt");
            symlink(&outside, &link).unwrap();
            let err = import_file(ImportFormat::Har, &input, Some(&out2)).unwrap_err();
            assert!(err.message.contains("already exists"));
            assert!(!outside.exists());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unicode_header_values_do_not_panic() {
        assert_eq!(
            redact_header_value("Authorization", "日本語"),
            "{{secret:AUTHORIZATION}}"
        );
        assert_eq!(
            redact_header_value("Authorization", "Bearer 日本語"),
            "Bearer {{secret:AUTHORIZATION}}"
        );
        let param = OpenParam {
            name: "Authorization".to_string(),
            location: "header".to_string(),
            sample: "日本語".to_string(),
        };
        assert_eq!(template_value(&param, true), "{{secret:AUTHORIZATION}}");
    }

    #[test]
    fn openapi_base_url_strips_userinfo_and_query() {
        let text = r#"{
            "openapi": "3.0.3",
            "servers": [{"url": "https://alice:s3cr3t@api.example.com?api_key=abc123"}],
            "paths": {"/pets": {"get": {"responses": {"200": {}}}}}
        }"#;
        let (content, warnings) = generate(
            ImportFormat::Openapi,
            text,
            Path::new("spec.json"),
            "spec.json",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("abc123"));
        assert!(content.contains("@base = https://api.example.com"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));
        assert!(warnings.iter().any(|w| w.contains("query or fragment")));
    }

    #[test]
    fn postman_variable_urls_and_sensitive_positions_do_not_leak() {
        let text = r##"{
            "variable": [
                {"key": "baseUrl", "value": "https://alice:s3cr3t@localhost:9999?api_key=abc123"},
                {"key": "secretValue", "value": "hardcoded-secret-123"}
            ],
            "item": [{
                "name": "ping",
                "request": {
                    "method": "POST",
                    "url": "{{baseUrl}}/ping?token={{secretValue}}",
                    "header": [{"key": "Authorization", "value": "Bearer {{secretValue}}"}],
                    "body": {"mode": "raw", "raw": "{\"auth\":\"{{secretValue}}\",\"name\":\"Rex\"}", "options": {"raw": {"language": "json"}}}
                }
            }]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        for secret in ["s3cr3t", "abc123", "hardcoded-secret-123"] {
            assert!(!content.contains(secret), "leaked {secret}");
        }
        assert!(!content.contains("@secretValue"));
        assert!(content.contains("@baseUrl = https://localhost:9999"));
        assert!(content.contains("Authorization: Bearer {{secret:SECRETVALUE}}"));
        assert!(content.contains("token={{secret:SECRETVALUE}}"));
        assert!(content.contains("\"auth\": \"{{secret:SECRETVALUE}}\""));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("ignored query or fragment"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("used in a sensitive position"))
        );
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_scheme_less_userinfo_and_url_variable_fallback_do_not_leak() {
        let text = r##"{
            "variable": [
                {"key": "host", "value": "alice:s3cr3t@localhost:9999"}
            ],
            "item": [
                {"name": "one", "request": {"method": "GET", "url": "https://{{host}}/x"}},
                {"name": "two", "request": {"method": "GET", "url": {
                    "raw": "https://:host/x",
                    "variable": [{"key": "host", "value": "alice:s3cr3t@localhost"}]
                }}}
            ]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("alice"));
        assert!(content.contains("@host = localhost:9999"));
        assert!(content.contains("GET https://{{host ?? localhost}}/x"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));
        assert_eq!(parse_imported(&content).requests.len(), 2);
    }

    #[test]
    fn har_prefixed_signature_and_session_id_keys_are_redacted() {
        let text = r##"{
            "log": {"entries": [{
                "request": {
                    "method": "GET",
                    "url": "https://s3.example.com/obj?X-Amz-Signature=deadbeefsig&X-Amz-Credential=cred123&X-Amz-SessionId=sess-secret",
                    "headers": [{"name": "X-Amz-Signature", "value": "header-sig-secret"}]
                },
                "response": {"status": 200}
            }]}
        }"##;
        let (content, _) = generate(
            ImportFormat::Har,
            text,
            Path::new("archive.har"),
            "archive.har",
        )
        .unwrap();
        assert!(!content.contains("deadbeefsig"));
        assert!(!content.contains("cred123"));
        assert!(!content.contains("sess-secret"));
        assert!(!content.contains("header-sig-secret"));
        assert!(content.contains("X-Amz-Signature={{secret:X_AMZ_SIGNATURE}}"));
        assert!(content.contains("X-Amz-SessionId={{secret:X_AMZ_SESSIONID}}"));
        assert!(content.contains("X-Amz-Signature: {{secret:X_AMZ_SIGNATURE}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_mixed_sensitive_header_and_scheme_less_query_do_not_leak() {
        let text = r##"{
            "variable": [
                {"key": "tok", "value": "hardcoded-token-value"},
                {"key": "base", "value": "api.example.com?api_key=hardcoded-query-secret"}
            ],
            "item": [{"name": "mixed", "request": {
                "method": "GET",
                "url": "https://{{base}}/p",
                "header": [{"key": "Authorization", "value": "Bearer hardcoded-secret-abc {{tok}}"}]
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        for secret in [
            "hardcoded-token-value",
            "hardcoded-query-secret",
            "hardcoded-secret-abc",
        ] {
            assert!(!content.contains(secret), "leaked {secret}");
        }
        assert!(content.contains("@base = api.example.com"));
        assert!(content.contains("Authorization: Bearer {{secret:AUTHORIZATION}}"));
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("ignored query or fragment"))
        );
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_and_openapi_schemeless_userinfo_and_har_fragment_do_not_leak() {
        let postman = r##"{
            "item": [{"name": "p", "request": {
                "method": "GET", "url": "alice:s3cr3t@api.example.com/p"
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            postman,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t"));
        assert!(content.contains("GET http://localhost/api.example.com/p"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));

        let openapi = r##"{
            "openapi": "3.0.3",
            "servers": [{"url": "alice:s3cr3t@api.example.com/v1"}],
            "paths": {"/x": {"get": {"operationId": "x", "responses": {"200": {}}}}}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Openapi,
            openapi,
            Path::new("spec.json"),
            "spec.json",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t"));
        assert!(content.contains("@base = http://localhost/api.example.com/v1"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));

        let har = r##"{
            "log": {"entries": [{
                "request": {
                    "method": "GET",
                    "url": "https://app.example.com/cb#access_token=hardcoded-frag-secret&token_type=bearer",
                    "headers": []
                },
                "response": {"status": 200}
            }]}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Har,
            har,
            Path::new("archive.har"),
            "archive.har",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-frag-secret"));
        assert!(content.contains(
            "https://app.example.com/cb#access_token={{secret:ACCESS_TOKEN}}&token_type=bearer"
        ));
        assert!(warnings.iter().any(|w| w.contains("fragment")));
    }

    #[test]
    fn postman_raw_form_body_redacts_sensitive_fields() {
        let text = r##"{
            "item": [{"name": "form", "request": {
                "method": "POST",
                "url": "https://api.example.com/form",
                "header": [{"key": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                "body": {
                    "mode": "raw",
                    "raw": "user=rex&password=hardcoded-form-secret",
                    "options": {"raw": {"language": "text"}}
                }
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-form-secret"));
        assert!(content.contains("user=rex&password={{secret:PASSWORD}}"));
        assert!(warnings.iter().any(|w| w.contains("sensitive form fields")));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn har_schemeless_userinfo_and_postman_fragment_vars_do_not_leak() {
        let har = r##"{
            "log": {"entries": [{
                "request": {
                    "method": "GET",
                    "url": "alice:s3cr3t@api.example.com/p",
                    "headers": []
                },
                "response": {"status": 200}
            }]}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Har,
            har,
            Path::new("archive.har"),
            "archive.har",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t"));
        assert!(content.contains("GET api.example.com/p"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));

        let postman = r##"{
            "variable": [{"key": "tok", "value": "hardcoded-frag-token"}],
            "item": [
                {"name": "cb", "request": {
                    "method": "GET",
                    "url": "https://app.example.com/cb#access_token={{tok}}"
                }},
                {"name": "hashobj", "request": {
                    "method": "GET",
                    "url": {
                        "protocol": "https",
                        "host": ["app", "example", "com"],
                        "path": ["cb"],
                        "hash": "access_token={{tok}}"
                    }
                }}
            ]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            postman,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-frag-token"));
        assert!(!content.contains("@tok"));
        assert!(content.contains("#access_token={{secret:"));
        assert_eq!(parse_imported(&content).requests.len(), 2);
    }

    #[test]
    fn postman_form_vars_and_schemeless_userinfo_component_vars_do_not_leak() {
        let form = r##"{
            "variable": [{"key": "pw", "value": "hardcoded-pw-value"}],
            "item": [{"name": "form", "request": {
                "method": "POST",
                "url": "https://api.example.com/form",
                "header": [{"key": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                "body": {
                    "mode": "raw",
                    "raw": "user=rex&password={{pw}}",
                    "options": {"raw": {"language": "text"}}
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            form,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-pw-value"));
        assert!(!content.contains("@pw"));
        assert!(content.contains("user=rex&password={{secret:PW}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let composed = r##"{
            "variable": [
                {"key": "user", "value": "alice"},
                {"key": "pass", "value": "s3cr3t-pass"},
                {"key": "base", "value": "{{user}}:{{pass}}@api.example.com"}
            ],
            "item": [{"name": "p", "request": {
                "method": "GET",
                "url": "https://{{base}}/x"
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            composed,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t-pass"));
        assert!(!content.contains("alice"));
        assert!(!content.contains("@pass"));
        assert!(!content.contains("@user"));
        assert!(!content.contains("@base"));
        assert!(content.contains("GET https://api.example.com/x"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn schemeless_userinfo_without_colon_and_form_without_header_are_redacted() {
        let har = r##"{
            "log": {"entries": [{
                "request": {
                    "method": "GET",
                    "url": "alice-token@api.example.com/p",
                    "headers": []
                },
                "response": {"status": 200}
            }]}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Har,
            har,
            Path::new("archive.har"),
            "archive.har",
        )
        .unwrap();
        assert!(!content.contains("alice-token"));
        assert!(content.contains("GET api.example.com/p"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));

        let postman = r##"{
            "variable": [{"key": "base", "value": "alice-token@api.example.com"}],
            "item": [{"name": "p", "request": {
                "method": "GET", "url": "https://{{base}}/p"
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            postman,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("alice-token"));
        assert!(content.contains("@base = api.example.com"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));

        let openapi = r##"{
            "openapi": "3.0.3",
            "servers": [{"url": "alice-token@api.example.com/v1"}],
            "paths": {"/x": {"get": {"operationId": "x", "responses": {"200": {}}}}}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Openapi,
            openapi,
            Path::new("spec.json"),
            "spec.json",
        )
        .unwrap();
        assert!(!content.contains("alice-token"));
        assert!(content.contains("@base = http://localhost/api.example.com/v1"));
        assert!(warnings.iter().any(|w| w.contains("userinfo")));

        let raw_form = r##"{
            "item": [{"name": "form", "request": {
                "method": "POST",
                "url": "https://api.example.com/form",
                "body": {
                    "mode": "raw",
                    "raw": "user=rex&password=hardcoded-form-raw-secret",
                    "options": {"raw": {"language": "text"}}
                }
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            raw_form,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-form-raw-secret"));
        assert!(content.contains("user=rex&password={{secret:PASSWORD}}"));
        assert!(warnings.iter().any(|w| w.contains("sensitive form fields")));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_variable_keys_formdata_cookies_and_schemeless_baseurl() {
        let text = r##"{
            "variable": [
                {"key": "qk", "value": "api_key"},
                {"key": "tok", "value": "hardcoded-token-value"},
                {"key": "bk", "value": "password"},
                {"key": "tok2", "value": "hardcoded-body-token"},
                {"key": "fileVal", "value": "hardcoded-formdata-secret"},
                {"key": "sid", "value": "hardcoded-sid-value"},
                {"key": "baseUrl", "value": "localhost:9999"}
            ],
            "item": [
                {"name": "q", "request": {
                    "method": "GET",
                    "url": "https://api.example.com/x?{{qk}}={{tok}}"
                }},
                {"name": "b", "request": {
                    "method": "POST",
                    "url": "https://api.example.com/b",
                    "body": {
                        "mode": "raw",
                        "raw": "{\"{{bk}}\":\"{{tok2}}\"}",
                        "options": {"raw": {"language": "json"}}
                    }
                }},
                {"name": "f", "request": {
                    "method": "POST",
                    "url": "https://api.example.com/f",
                    "body": {
                        "mode": "formdata",
                        "formdata": [{"key": "password", "value": "{{fileVal}}"}]
                    },
                    "cookie": [{"key": "sid", "value": "{{sid}}"}]
                }},
                {"name": "base", "request": {
                    "method": "GET",
                    "url": "{{baseUrl}}/x"
                }}
            ]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        for secret in [
            "hardcoded-token-value",
            "hardcoded-body-token",
            "hardcoded-formdata-secret",
            "hardcoded-sid-value",
        ] {
            assert!(!content.contains(secret), "leaked {secret}");
        }
        assert!(!content.contains("@tok ="));
        assert!(!content.contains("@tok2 ="));
        assert!(!content.contains("@fileVal ="));
        assert!(!content.contains("@sid ="));
        assert!(content.contains("{{secret:TOK}}"));
        assert!(content.contains("{{secret:TOK2}}"));
        assert!(content.contains("@baseUrl = localhost:9999"));
        assert!(content.contains("GET http://{{baseUrl}}/x"));
        assert!(warnings.iter().any(|w| w.contains("prefixing http://")));
        assert!(warnings.iter().any(|w| w.contains("formdata")));
        assert!(warnings.iter().any(|w| w.contains("cookies")));
        assert_eq!(parse_imported(&content).requests.len(), 4);
    }

    #[test]
    fn postman_resolved_variable_keys_redact_literal_sensitive_values() {
        let text = r##"{
            "variable": [
                {"key": "qk", "value": "api_key"},
                {"key": "bk", "value": "password"}
            ],
            "item": [
                {"name": "q", "request": {
                    "method": "GET",
                    "url": "https://api.example.com/q?{{qk}}=hardcoded-query-secret-222"
                }},
                {"name": "b", "request": {
                    "method": "POST",
                    "url": "https://api.example.com/b",
                    "body": {
                        "mode": "raw",
                        "raw": "{\"{{bk}}\":\"hardcoded-body-secret-333\"}",
                        "options": {"raw": {"language": "json"}}
                    }
                }},
                {"name": "f", "request": {
                    "method": "POST",
                    "url": "https://api.example.com/f",
                    "body": {
                        "mode": "urlencoded",
                        "urlencoded": [{"key": "{{bk}}", "value": "hardcoded-form-secret-444"}]
                    }
                }}
            ]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        for secret in [
            "hardcoded-query-secret-222",
            "hardcoded-body-secret-333",
            "hardcoded-form-secret-444",
        ] {
            assert!(!content.contains(secret), "leaked {secret}");
        }
        assert!(content.contains("?{{qk}}={{secret:API_KEY}}"));
        assert!(content.contains("\"{{bk}}\": \"{{secret:PASSWORD}}\""));
        assert!(content.contains("password={{secret:PASSWORD}}"));
        assert_eq!(parse_imported(&content).requests.len(), 3);
    }

    #[test]
    fn postman_resolved_variable_keys_generate_headers_and_form_fields() {
        let text = r##"{
            "variable": [
                {"key": "hk", "value": "Accept"},
                {"key": "bk", "value": "field"}
            ],
            "item": [
                {"name": "h", "request": {
                    "method": "GET",
                    "url": "https://api.example.com/h",
                    "header": [{"key": "{{hk}}", "value": "application/json"}]
                }},
                {"name": "f", "request": {
                    "method": "POST",
                    "url": "https://api.example.com/f",
                    "body": {
                        "mode": "urlencoded",
                        "urlencoded": [{"key": "{{bk}}", "value": "hello"}]
                    }
                }}
            ]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(content.contains("Accept: application/json"));
        assert!(content.contains("field=hello"));
        assert!(!warnings.iter().any(|w| w.contains("invalid header name")));
        assert_eq!(parse_imported(&content).requests.len(), 2);
    }

    #[test]
    fn postman_query_variable_pair_and_apikey_auth_key_are_resolved() {
        let query = r##"{
            "variable": [
                {"key": "qk", "value": "api_key"},
                {"key": "tok", "value": "hardcoded-secret"},
                {"key": "query", "value": "{{qk}}={{tok}}"}
            ],
            "item": [{"name": "x", "request": {
                "method": "GET",
                "url": "https://api.example.com/x?{{query}}"
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            query,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-secret"));
        assert!(!content.contains("@query ="));
        assert!(!content.contains("@tok ="));
        assert!(content.contains("{{secret:QUERY}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let auth_header = r##"{
            "variable": [{"key": "ak", "value": "X-API-Key"}],
            "auth": {
                "type": "apikey",
                "apikey": [
                    {"key": "key", "value": "{{ak}}"},
                    {"key": "value", "value": "hardcoded-auth-secret"},
                    {"key": "in", "value": "header"}
                ]
            },
            "item": [{"name": "x", "request": {
                "method": "GET", "url": "https://api.example.com/x"
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            auth_header,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-auth-secret"));
        assert!(content.contains("@ak = X-API-Key"));
        assert!(content.contains("X-API-Key: {{secret:X_API_KEY}}"));
        assert!(!warnings.iter().any(|w| w.contains("invalid header name")));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let auth_query = r##"{
            "variable": [{"key": "ak", "value": "X-API-Key"}],
            "auth": {
                "type": "apikey",
                "apikey": [
                    {"key": "key", "value": "{{ak}}"},
                    {"key": "value", "value": "hardcoded-auth-secret"},
                    {"key": "in", "value": "query"}
                ]
            },
            "item": [{"name": "x", "request": {
                "method": "GET", "url": "https://api.example.com/x"
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            auth_query,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-auth-secret"));
        assert!(content.contains("?X-API-Key={{secret:X_API_KEY}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn openapi_external_ref_warning_strips_credentials() {
        let spec = r##"{
            "openapi": "3.0.3",
            "paths": {"/x": {"get": {
                "operationId": "x",
                "parameters": [{"$ref": "https://alice:s3cr3t@api.example.com/p.json#/p"}],
                "responses": {"200": {}}
            }}}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Openapi,
            spec,
            Path::new("spec.json"),
            "spec.json",
        )
        .unwrap();
        let all = warnings.join("\n");
        assert!(!all.contains("s3cr3t"));
        assert!(!all.contains("alice"));
        assert!(all.contains("https://api.example.com/p.json#/p"));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_url_variable_components_and_inline_payloads_are_redacted() {
        let url_var = r##"{
            "variable": [{"key": "tok", "value": "hardcoded-secret"}],
            "item": [{"name": "x", "request": {
                "method": "GET",
                "url": {
                    "raw": "https://api.example.com/:token",
                    "variable": [{"key": "token", "value": "{{tok}}"}]
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            url_var,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-secret"));
        assert!(!content.contains("@tok ="));
        assert!(content.contains("GET https://api.example.com/{{secret:TOKEN}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let callback = r##"{
            "variable": [{
                "key": "callback",
                "value": "https://alice:s3cr3t@api.example.com/{{$guid}}"
            }],
            "item": [{"name": "x", "request": {
                "method": "POST",
                "url": "https://api.example.com/x",
                "body": {
                    "mode": "raw",
                    "raw": "{\"callback\":\"{{callback}}\"}",
                    "options": {"raw": {"language": "json"}}
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            callback,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("alice"));
        assert!(content.contains("https://api.example.com/"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let payload = r##"{
            "variable": [{
                "key": "payload",
                "value": "{\"password\":\"hardcoded-json-secret\",\"q\":\"?\"}"
            }],
            "item": [{"name": "x", "request": {
                "method": "GET",
                "url": "https://api.example.com/x?data={{payload}}"
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            payload,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-json-secret"));
        assert!(!content.contains("@payload ="));
        assert!(content.contains("{{secret:PAYLOAD}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let aws = r##"{
            "item": [{"name": "x", "request": {
                "method": "POST",
                "url": "https://api.example.com/x",
                "header": [
                    {"key": "AWS_SECRET_ACCESS_KEY", "value": "hardcoded-aws-secret"},
                    {"key": "AWS_ACCESS_KEY_ID", "value": "hardcoded-aws-key"}
                ],
                "body": {
                    "mode": "raw",
                    "raw": "{\"aws_secret_access_key\":\"hardcoded-json-secret\",\"aws_access_key_id\":\"hardcoded-json-key\"}",
                    "options": {"raw": {"language": "json"}}
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            aws,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-aws-secret"));
        assert!(!content.contains("hardcoded-aws-key"));
        assert!(!content.contains("hardcoded-json-secret"));
        assert!(!content.contains("hardcoded-json-key"));
        assert!(content.contains("AWS_SECRET_ACCESS_KEY: {{secret:AWS_SECRET_ACCESS_KEY}}"));
        assert!(content.contains("AWS_ACCESS_KEY_ID: {{secret:AWS_ACCESS_KEY_ID}}"));
        assert!(
            content.contains("\"aws_secret_access_key\": \"{{secret:AWS_SECRET_ACCESS_KEY}}\"")
        );
        assert!(content.contains("\"aws_access_key_id\": \"{{secret:AWS_ACCESS_KEY_ID}}\""));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_short_requests_inline_userinfo_and_url_fallbacks_are_safe() {
        let short = r##"{
            "variable": [{"key": "tok", "value": "abc123"}],
            "item": [{"name": "short", "request": "https://api.example.com/foo?token={{tok}}"}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            short,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("abc123"));
        assert!(!content.contains("@tok ="));
        assert!(content.contains("?token={{secret:TOK}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let inline = r##"{
            "variable": [{
                "key": "base",
                "value": "alice-token@api.example.com/{{$guid}}"
            }],
            "item": [{"name": "p", "request": {
                "method": "GET",
                "url": "https://api.example.com/{{base}}"
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            inline,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("alice-token"));
        assert!(content.contains("{{$uuid}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let fallback_chain = r##"{
            "variable": [{"key": "host", "value": "api.example.com"}],
            "item": [{"name": "p", "request": {
                "method": "GET",
                "url": {
                    "raw": "https://:origin/x",
                    "variable": [{"key": "origin", "value": "{{host}}"}]
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            fallback_chain,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(content.contains("@host = api.example.com"));
        assert!(content.contains("GET https://{{origin ?? api.example.com}}/x"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let fallback_port = r##"{
            "item": [{"name": "p", "request": {
                "method": "GET",
                "url": {
                    "raw": "https://:host/x",
                    "variable": [{"key": "host", "value": "localhost:9999"}]
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            fallback_port,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(content.contains("GET https://{{host ?? localhost:9999}}/x"));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_auth_query_is_inserted_before_fragment() {
        let text = r##"{
            "auth": {
                "type": "apikey",
                "apikey": [
                    {"key": "key", "value": "x"},
                    {"key": "value", "value": "hardcoded-key-secret"},
                    {"key": "in", "value": "query"}
                ]
            },
            "item": [{"name": "p", "request": {
                "method": "GET",
                "url": "https://api.example.com/x#frag"
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-key-secret"));
        assert!(content.contains("GET https://api.example.com/x?x={{secret:X}}#frag"));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_json_body_url_strings_are_redacted() {
        let text = r##"{
            "item": [{"name": "x", "request": {
                "method": "POST",
                "url": "https://api.example.com/x",
                "body": {
                    "mode": "raw",
                    "raw": "{\"callback\":\"https://alice:s3cr3t@api.example.com/cb?access_token=hardcoded-token\"}",
                    "options": {"raw": {"language": "json"}}
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("alice"));
        assert!(!content.contains("hardcoded-token"));
        assert!(
            content.contains("https://api.example.com/cb?access_token={{secret:ACCESS_TOKEN}}")
        );
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn url_like_headers_json_bodies_protocol_relative_urls_and_openapi_samples_are_redacted() {
        let json_body = r##"{
            "item": [{"name": "x", "request": {
                "method": "POST",
                "url": "https://api.example.com/x",
                "header": [{"key": "Referer", "value": "https://alice:s3cr3t@api.example.com/cb?access_token=hardcoded-token"}],
                "body": {
                    "mode": "raw",
                    "raw": "{\"callback\":\"HTTPS://alice:s3cr3t@api.example.com/cb?access_token=hardcoded-token\"}",
                    "options": {"raw": {"language": "json"}}
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            json_body,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("alice"));
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("hardcoded-token"));
        assert!(
            content.contains(
                "Referer: https://api.example.com/cb?access_token={{secret:ACCESS_TOKEN}}"
            )
        );
        assert!(
            content.contains("HTTPS://api.example.com/cb?access_token={{secret:ACCESS_TOKEN}}")
        );
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let protocol_relative = r##"{
            "log": {"entries": [{
                "request": {
                    "method": "GET",
                    "url": "//alice:s3cr3t@api.example.com/p",
                    "headers": [{"name": "Referer", "value": "HTTPS://alice:s3cr3t@api.example.com/cb?access_token=hardcoded-token"}]
                },
                "response": {"status": 200}
            }]}
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Har,
            protocol_relative,
            Path::new("archive.har"),
            "archive.har",
        )
        .unwrap();
        assert!(!content.contains("alice"));
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("hardcoded-token"));
        assert!(content.contains("GET //api.example.com/p"));
        assert!(
            content.contains(
                "Referer: HTTPS://api.example.com/cb?access_token={{secret:ACCESS_TOKEN}}"
            )
        );
        assert!(warnings.iter().any(|w| w.contains("userinfo")));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let openapi = r##"{
            "openapi": "3.0.3",
            "paths": {"/x": {"get": {
                "operationId": "x",
                "parameters": [{
                    "name": "callback",
                    "in": "query",
                    "example": "https://alice:s3cr3t@api.example.com/cb?access_token=hardcoded-token"
                }],
                "responses": {"200": {}}
            }}}
        }"##;
        let (content, _) = generate(
            ImportFormat::Openapi,
            openapi,
            Path::new("spec.json"),
            "spec.json",
        )
        .unwrap();
        assert!(!content.contains("alice"));
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("hardcoded-token"));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_unquoted_json_placeholders_and_json_variables_are_preserved() {
        let unquoted = r##"{
            "variable": [{"key": "age", "value": "42"}],
            "item": [{"name": "x", "request": {
                "method": "POST",
                "url": "https://api.example.com/x",
                "body": {
                    "mode": "raw",
                    "raw": "{\"age\": {{age}}}",
                    "options": {"raw": {"language": "json"}}
                }
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            unquoted,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(content.contains("@age = 42"));
        assert!(content.contains("\"age\": {{age}}"));
        assert!(!warnings.iter().any(|w| w.contains("malformed JSON")));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let unquoted_secret = r##"{
            "variable": [{"key": "pw", "value": "hardcoded-pw"}],
            "item": [{"name": "x", "request": {
                "method": "POST",
                "url": "https://api.example.com/x",
                "body": {
                    "mode": "raw",
                    "raw": "{\"password\": {{pw}}}",
                    "options": {"raw": {"language": "json"}}
                }
            }}]
        }"##;
        let (content, _) = generate(
            ImportFormat::Postman,
            unquoted_secret,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("hardcoded-pw"));
        assert!(!content.contains("@pw ="));
        assert!(content.contains("{{secret:PASSWORD}}"));
        assert_eq!(parse_imported(&content).requests.len(), 1);

        let json_var = r##"{
            "variable": [{
                "key": "cfg",
                "value": "{\"callback\":\"https://alice:s3cr3t@api.example.com/cb?access_token=hardcoded-token\"}"
            }],
            "item": [{"name": "x", "request": {
                "method": "POST",
                "url": "https://api.example.com/x",
                "body": {
                    "mode": "raw",
                    "raw": "{\"body\": {{cfg}}}",
                    "options": {"raw": {"language": "json"}}
                }
            }}]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            json_var,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(!content.contains("alice"));
        assert!(!content.contains("s3cr3t"));
        assert!(!content.contains("hardcoded-token"));
        assert!(content.contains("{{secret:ACCESS_TOKEN}}"));
        assert!(!warnings.iter().any(|w| w.contains("malformed JSON")));
        assert_eq!(parse_imported(&content).requests.len(), 1);
    }

    #[test]
    fn postman_folder_auth_url_port_hash_missing_url_and_graphql_name() {
        let text = r##"{
            "item": [
                {"name": "Folder", "auth": {"type": "bearer"}, "item": [{
                    "name": "child",
                    "request": {"method": "GET", "url": "https://api.example.com/x"}
                }]},
                {"name": "port", "request": {"method": "GET", "url": {
                    "protocol": "https", "host": ["localhost"], "port": "8080",
                    "path": ["api", "v1"], "hash": "section"
                }}},
                {"name": "missing", "request": {"method": "GET"}},
                {"name": "gql", "request": {"method": "POST", "url": "https://api.example.com/graphql", "body": {
                    "mode": "graphql",
                    "graphql": {"query": "query Q { me { id } }", "operationName": "Q\n# @assert status == 418"}
                }}}
            ]
        }"##;
        let (content, warnings) = generate(
            ImportFormat::Postman,
            text,
            Path::new("collection.json"),
            "collection.json",
        )
        .unwrap();
        assert!(content.contains("Authorization: Bearer {{secret:POSTMAN_BEARER_TOKEN}}"));
        assert!(content.contains("GET https://localhost:8080/api/v1#section"));
        assert!(!content.contains("status == 418"));
        assert!(warnings.iter().any(|w| w.contains("no URL")));
        assert!(warnings.iter().any(|w| w.contains("operationName")));
        assert_eq!(parse_imported(&content).requests.len(), 3);
    }
}

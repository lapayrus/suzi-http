//! Request resolution: headers, bodies, and multipart forms.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::Value;

use super::assertions::resolve_assertions;
use super::transport::add_cookie_request_values;
use crate::parser::{
    AuthDirective, FormPart, GRPC, Request, confined_file_metadata, read_confined_file,
};
use crate::redact::Redactor;
use crate::vars::Vars;

pub(super) struct ResolvedRequest {
    pub(super) url: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Option<Vec<u8>>,
    pub(super) dry_body: Option<String>,
    pub(super) auth_values: Vec<String>,
    /// The method a `GRPC` request calls; its `body` is the protobuf message.
    pub(super) grpc: Option<prost_reflect::MethodDescriptor>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyMode {
    Live,
    DryRun,
    Replay,
}

enum ResolvedFormPart {
    Field {
        name: String,
        value: String,
    },
    File {
        name: String,
        path: String,
        filename: String,
        bytes: Option<Vec<u8>>,
        size: u64,
    },
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(header, _)| header.eq_ignore_ascii_case(name))
}

fn apply_basic_auth(
    auth: &AuthDirective,
    headers: &mut Vec<(String, String)>,
    vars: &Vars<'_>,
    known: &mut BTreeSet<String>,
) -> Result<Vec<String>, String> {
    if has_header(headers, "authorization") {
        return Ok(Vec::new());
    }
    let user = vars.resolve(&auth.user, known)?;
    known.insert(user.clone());
    let password = vars.resolve(&auth.password, known)?;
    known.insert(password.clone());
    let token = STANDARD.encode(format!("{user}:{password}"));
    known.insert(token.clone());
    headers.push(("Authorization".to_string(), format!("Basic {token}")));
    Ok(vec![user, password, token])
}

pub(super) fn sanitize_fixture_bytes(raw: &[u8], values: &[String]) -> Vec<u8> {
    let redactor = Redactor::new(values.iter().cloned());
    if let Ok(text) = std::str::from_utf8(raw) {
        return redactor.redact(text).into_bytes();
    }
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for value in values {
        if value.is_empty() {
            continue;
        }
        let bytes = value.as_bytes();
        needles.push(bytes.to_vec());
        needles.push(STANDARD.encode(bytes).into_bytes());
        needles.push(STANDARD_NO_PAD.encode(bytes).into_bytes());
        needles.push(URL_SAFE.encode(bytes).into_bytes());
        needles.push(URL_SAFE_NO_PAD.encode(bytes).into_bytes());
    }
    needles.sort_by_key(|needle| std::cmp::Reverse(needle.len()));
    let mut out = raw.to_vec();
    for needle in needles {
        out = replace_bytes(&out, &needle, b"***");
    }
    out
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut index = 0;
    while index < haystack.len() {
        if haystack[index..].starts_with(needle) {
            out.extend_from_slice(replacement);
            index += needle.len();
        } else {
            out.push(haystack[index]);
            index += 1;
        }
    }
    out
}

fn set_content_type(headers: &mut Vec<(String, String)>, value: String) {
    let mut replaced = false;
    headers.retain_mut(|(name, current)| {
        if name.eq_ignore_ascii_case("content-type") {
            if replaced {
                return false;
            }
            *name = "Content-Type".to_string();
            *current = value.clone();
            replaced = true;
            true
        } else {
            true
        }
    });
    if !replaced {
        headers.push(("Content-Type".to_string(), value));
    }
}

pub(crate) fn sanitize_form_filename(path: &str) -> String {
    let base = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "file".to_string()
    } else {
        out
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn generate_boundary(parts: &[ResolvedFormPart]) -> Result<String, String> {
    for _ in 0..64 {
        let mut bytes = [0u8; 24];
        getrandom::fill(&mut bytes)
            .map_err(|err| format!("failed to generate multipart boundary: {err}"))?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut boundary = String::with_capacity(5 + bytes.len() * 2);
        boundary.push_str("suzi-");
        for byte in bytes {
            boundary.push(HEX[(byte >> 4) as usize] as char);
            boundary.push(HEX[(byte & 0x0f) as usize] as char);
        }
        let needle = boundary.as_bytes();
        let collision = parts.iter().any(|part| match part {
            ResolvedFormPart::Field { name, value } => {
                contains_bytes(name.as_bytes(), needle) || contains_bytes(value.as_bytes(), needle)
            }
            ResolvedFormPart::File {
                name,
                filename,
                bytes,
                ..
            } => {
                contains_bytes(name.as_bytes(), needle)
                    || contains_bytes(filename.as_bytes(), needle)
                    || bytes
                        .as_deref()
                        .is_some_and(|content| contains_bytes(content, needle))
            }
        });
        if !collision {
            return Ok(boundary);
        }
    }
    Err("failed to generate a non-colliding multipart boundary".to_string())
}

fn build_multipart(boundary: &str, parts: &[ResolvedFormPart]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"\r\n");
        match part {
            ResolvedFormPart::Field { name, value } => {
                out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                );
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            ResolvedFormPart::File {
                name,
                filename,
                bytes,
                ..
            } => {
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\r\n"
                    )
                    .as_bytes(),
                );
                if let Some(content) = bytes {
                    out.extend_from_slice(content);
                }
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    out
}

/// Resolve everything a request needs before it is sent. The returned request has its assertion
/// values resolved too.
pub(super) fn resolve_request<'a>(
    request: &'a Request,
    base_dir: &Path,
    vars: &Vars<'_>,
    known: &mut BTreeSet<String>,
    mode: BodyMode,
) -> Result<(ResolvedRequest, Cow<'a, Request>), (String, String)> {
    let resolved = resolve_message(request, base_dir, vars, known, mode)?;
    match resolve_assertions(request, vars, known) {
        Ok(request) => Ok((resolved, request)),
        Err(err) => Err((err, resolved.url)),
    }
}

fn resolve_message(
    request: &Request,
    base_dir: &Path,
    vars: &Vars<'_>,
    known: &mut BTreeSet<String>,
    mode: BodyMode,
) -> Result<ResolvedRequest, (String, String)> {
    // On error, carry the best URL available for the result (raw template if URL failed).
    let url = match vars.resolve(&request.url_template, known) {
        Ok(url) => url,
        Err(err) => return Err((err, request.url_template.clone())),
    };
    let mut headers = Vec::with_capacity(request.headers.len());
    for (name, value) in &request.headers {
        match vars.resolve(value, known) {
            Ok(resolved) => {
                if name.eq_ignore_ascii_case("cookie") {
                    add_cookie_request_values(&resolved, known);
                }
                headers.push((name.clone(), resolved));
            }
            Err(err) => return Err((err, url)),
        }
    }
    let auth_values = if mode == BodyMode::Live
        && let Some(auth) = &request.directives.auth
    {
        apply_basic_auth(auth, &mut headers, vars, known).map_err(|err| (err, url.clone()))?
    } else {
        Vec::new()
    };

    if let Some(path) = &request.directives.body_file {
        if !has_header(&headers, "content-type") {
            headers.push((
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ));
        }
        let mut body = None;
        let mut dry_body = None;
        match mode {
            BodyMode::Live => {
                let bytes = read_confined_file(base_dir, path, "body file")
                    .map_err(|err| (err, url.clone()))?;
                body = Some(bytes);
            }
            BodyMode::DryRun => {
                let (_, size) = confined_file_metadata(base_dir, path, "body file")
                    .map_err(|err| (err, url.clone()))?;
                dry_body = Some(format!("@body-file {path} ({size} bytes)"));
            }
            BodyMode::Replay => {}
        }
        return Ok(ResolvedRequest {
            url,
            headers,
            body,
            dry_body,
            auth_values,
            grpc: None,
        });
    }

    if !request.directives.form.is_empty() {
        let mut parts = Vec::with_capacity(request.directives.form.len());
        for directive in &request.directives.form {
            match directive {
                FormPart::Field { name, value } => {
                    let resolved = vars
                        .resolve(value, known)
                        .map_err(|err| (err, url.clone()))?;
                    parts.push(ResolvedFormPart::Field {
                        name: name.clone(),
                        value: resolved,
                    });
                }
                FormPart::File { name, path } => {
                    let filename = sanitize_form_filename(path);
                    let (bytes, size) = match mode {
                        BodyMode::Live => {
                            let bytes = read_confined_file(base_dir, path, "form file")
                                .map_err(|err| (err, url.clone()))?;
                            let size = bytes.len() as u64;
                            (Some(bytes), size)
                        }
                        BodyMode::DryRun => {
                            let (_, size) = confined_file_metadata(base_dir, path, "form file")
                                .map_err(|err| (err, url.clone()))?;
                            (None, size)
                        }
                        BodyMode::Replay => (None, 0),
                    };
                    parts.push(ResolvedFormPart::File {
                        name: name.clone(),
                        path: path.clone(),
                        filename,
                        bytes,
                        size,
                    });
                }
            }
        }
        let boundary = generate_boundary(&parts).map_err(|err| (err, url.clone()))?;
        set_content_type(
            &mut headers,
            format!("multipart/form-data; boundary={boundary}"),
        );
        let mut body = None;
        let mut dry_body = None;
        match mode {
            BodyMode::Live => {
                body = Some(build_multipart(&boundary, &parts));
            }
            BodyMode::DryRun => {
                let mut lines = Vec::with_capacity(parts.len());
                for part in &parts {
                    match part {
                        ResolvedFormPart::Field { name, value } => {
                            lines.push(format!("@form-field {name}={value}"));
                        }
                        ResolvedFormPart::File {
                            name, path, size, ..
                        } => {
                            lines.push(format!("@form-file {name}={path} ({size} bytes)"));
                        }
                    }
                }
                dry_body = Some(lines.join("\n"));
            }
            BodyMode::Replay => {}
        }
        return Ok(ResolvedRequest {
            url,
            headers,
            body,
            dry_body,
            auth_values,
            grpc: None,
        });
    }

    let mut text_body = match &request.body {
        Some(body) => match vars.resolve(body, known) {
            Ok(resolved) => Some(resolved),
            Err(err) => return Err((err, url)),
        },
        None => None,
    };
    if request.directives.graphql {
        let query = text_body.as_deref().unwrap_or("").trim();
        if query.is_empty() {
            return Err(("empty @graphql query body".to_string(), url));
        }
        let variables = match &request.directives.graphql_variables {
            Some(raw) => {
                let resolved = vars.resolve(raw, known).map_err(|err| (err, url.clone()))?;
                let value: Value = serde_json::from_str(&resolved).map_err(|err| {
                    (
                        format!("invalid @graphql-variables JSON: {err}"),
                        url.clone(),
                    )
                })?;
                if !value.is_object() {
                    return Err(("@graphql-variables must be a JSON object".to_string(), url));
                }
                Some(value)
            }
            None => None,
        };
        let operation = match &request.directives.graphql_operation {
            Some(raw) => Some(vars.resolve(raw, known).map_err(|err| (err, url.clone()))?),
            None => None,
        };
        let mut json = format!("{{\"query\":{}", Value::String(query.to_string()));
        if let Some(variables) = variables {
            json.push_str(",\"variables\":");
            json.push_str(&variables.to_string());
        }
        if let Some(operation) = operation {
            json.push_str(",\"operationName\":");
            json.push_str(&Value::String(operation).to_string());
        }
        json.push('}');
        text_body = Some(json);
        if !has_header(&headers, "content-type") {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
    }

    // A fixture has the response as JSON, so a replay needs no `.proto` file.
    let mut grpc = None;
    let mut message = None;
    if request.method == GRPC && mode != BodyMode::Replay {
        let proto = request.directives.proto.as_ref();
        let encoded = crate::grpc::method(base_dir, proto, &url).and_then(|method| {
            let text = text_body.as_deref().unwrap_or_default();
            let encoded = crate::grpc::encode(method.input(), text)?;
            Ok((method, encoded))
        });
        let (method, encoded) = encoded.map_err(|err| (err, url.clone()))?;
        grpc = Some(method);
        message = Some(encoded);
    }

    let mut body = None;
    let mut dry_body = None;
    match mode {
        BodyMode::Live => body = message.or(text_body.map(String::into_bytes)),
        BodyMode::DryRun => dry_body = text_body,
        BodyMode::Replay => {}
    }
    Ok(ResolvedRequest {
        url,
        headers,
        body,
        dry_body,
        auth_values,
        grpc,
    })
}

pub(super) fn set_authorization_header(resolved: &mut ResolvedRequest, token: &str) {
    let value = format!("Bearer {token}");
    if let Some((_, existing)) = resolved
        .headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    {
        *existing = value;
    } else {
        resolved.headers.push(("Authorization".to_string(), value));
    }
}

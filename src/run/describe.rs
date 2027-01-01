//! Request listing and masked request details.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Value, json};

use super::results::RunFailure;
use super::results::ShownStep;
use super::select::{ListedRequest, visit_selected};
use crate::parser::{
    Assertion, AuthDirective, Capture, CaptureSource, FormPart, OAuthDirective, OAuthGrant,
    Request, Step,
};

/// List matching requests without resolving variables or sending HTTP.
pub fn list_path(
    path: &Path,
    tags: &[String],
    request_names: &[String],
    no_ignore: bool,
) -> Result<Vec<ListedRequest>, RunFailure> {
    let mut out = Vec::new();
    visit_selected(
        path,
        tags,
        request_names,
        no_ignore,
        |display, _, _, request| {
            out.push(ListedRequest {
                file: display.to_string(),
                name: request.name.clone(),
                method: request.method.clone(),
                url: crate::vars::mask_secret_refs(&request.url_template),
                tags: request.tags.clone(),
            });
        },
    )?;
    Ok(out)
}

/// List matching requests with masked structured metadata; never resolves or prints secret values.
pub fn list_detailed_path(
    path: &Path,
    tags: &[String],
    request_names: &[String],
    no_ignore: bool,
) -> Result<Value, RunFailure> {
    let mut out = Vec::new();
    visit_selected(
        path,
        tags,
        request_names,
        no_ignore,
        |display, index, file_vars, request| {
            out.push(request_detail(display, index, file_vars, request));
        },
    )?;
    Ok(Value::Array(out))
}

fn masked(input: &str) -> String {
    crate::vars::mask_secret_refs(input)
}

fn sensitive_optional(value: &Option<String>) -> Value {
    if value.is_some() {
        Value::String("***".to_string())
    } else {
        Value::Null
    }
}

fn auth_detail(auth: &AuthDirective) -> Value {
    json!({
        "scheme": "basic",
        "user": masked(&auth.user),
        "password": "***",
    })
}

fn oauth_detail(directive: &OAuthDirective) -> Value {
    match &directive.grant {
        OAuthGrant::ClientCredentials {
            client_id, scope, ..
        } => json!({
            "flow": "client_credentials",
            "token_url": masked(&directive.token_url),
            "client_id": masked(client_id),
            "client_secret": "***",
            "scope": scope.as_deref().map(masked),
        }),
        OAuthGrant::RefreshToken {
            client_id,
            client_secret,
            scope,
            ..
        } => json!({
            "flow": "refresh_token",
            "token_url": masked(&directive.token_url),
            "client_id": masked(client_id),
            "client_secret": sensitive_optional(client_secret),
            "refresh_token": "***",
            "scope": scope.as_deref().map(masked),
        }),
        OAuthGrant::AuthorizationCode {
            client_id,
            client_secret,
            redirect_uri,
            code_verifier,
            scope,
            ..
        } => json!({
            "flow": "authorization_code",
            "token_url": masked(&directive.token_url),
            "client_id": masked(client_id),
            "client_secret": sensitive_optional(client_secret),
            "code": "***",
            "redirect_uri": masked(redirect_uri),
            "code_verifier": sensitive_optional(code_verifier),
            "scope": scope.as_deref().map(masked),
        }),
        OAuthGrant::Browser {
            authorize_url,
            client_id,
            client_secret,
            scope,
        } => json!({
            "flow": "browser",
            "token_url": masked(&directive.token_url),
            "authorize_url": masked(authorize_url),
            "client_id": masked(client_id),
            "client_secret": sensitive_optional(client_secret),
            "scope": scope.as_deref().map(masked),
        }),
    }
}

fn capture_detail(capture: &Capture) -> Value {
    let (kind, expr) = match &capture.source {
        CaptureSource::Status => ("status", None),
        CaptureSource::BodyRegex(regex) => ("body_regex", Some(masked(regex.pattern()))),
        CaptureSource::Jsonpath(expr) => ("jsonpath", Some(masked(expr))),
        CaptureSource::Header(name) => ("header", Some(masked(name))),
    };
    let mut detail = json!({"name": capture.name, "kind": kind, "expr": expr});
    if let Some(message) = &capture.message {
        detail["message"] = json!(message);
    }
    detail
}

/// Call `visit` with every template-bearing string in a request, including directives.
pub(crate) fn for_each_request_template<'a>(request: &'a Request, mut visit: impl FnMut(&'a str)) {
    visit(&request.url_template);
    for (_, value) in &request.headers {
        visit(value);
    }
    if let Some(body) = &request.body {
        visit(body);
    }
    for step in request.steps.iter().flatten() {
        match step {
            Step::Send(text) => visit(text),
            Step::Expect { condition, .. } => {
                if let Some(value) = condition.template() {
                    visit(value);
                }
            }
            Step::Wait | Step::ExpectClose(_) => {}
        }
    }
    if let Some(auth) = &request.directives.auth {
        visit(&auth.user);
        visit(&auth.password);
    }
    if let Some(directive) = &request.directives.token_directive {
        visit(&directive.token_url);
        match &directive.grant {
            OAuthGrant::ClientCredentials {
                client_id,
                client_secret,
                scope,
            } => {
                visit(client_id);
                visit(client_secret);
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
            OAuthGrant::RefreshToken {
                client_id,
                client_secret,
                refresh_token,
                scope,
            } => {
                visit(client_id);
                visit(refresh_token);
                if let Some(value) = client_secret {
                    visit(value);
                }
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
            OAuthGrant::AuthorizationCode {
                client_id,
                client_secret,
                code,
                redirect_uri,
                code_verifier,
                scope,
            } => {
                visit(client_id);
                visit(code);
                visit(redirect_uri);
                if let Some(value) = client_secret {
                    visit(value);
                }
                if let Some(value) = code_verifier {
                    visit(value);
                }
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
            OAuthGrant::Browser {
                authorize_url,
                client_id,
                client_secret,
                scope,
            } => {
                visit(authorize_url);
                visit(client_id);
                if let Some(value) = client_secret {
                    visit(value);
                }
                if let Some(scope) = scope {
                    visit(scope);
                }
            }
        }
    }
    if let Some(variables) = &request.directives.graphql_variables {
        visit(variables);
    }
    if let Some(operation) = &request.directives.graphql_operation {
        visit(operation);
    }
    for part in &request.directives.form {
        if let FormPart::Field { value, .. } = part {
            visit(value);
        }
    }
    for value in request
        .directives
        .assertions
        .iter()
        .filter_map(Assertion::template)
    {
        visit(value);
    }
}

/// Plain variable names a request needs from earlier captures or the environment.
pub fn request_requires(request: &Request, file_vars: &BTreeMap<String, String>) -> Vec<String> {
    let mut requires = BTreeSet::new();
    for_each_request_template(request, |input| {
        for (name, secret) in crate::vars::template_refs(input) {
            if !secret && !name.starts_with('$') && !file_vars.contains_key(&name) {
                requires.insert(name);
            }
        }
    });
    requires.into_iter().collect()
}

/// Capture names a request produces for later requests in the same file.
pub fn request_provides(request: &Request) -> Vec<String> {
    request
        .directives
        .captures
        .iter()
        .map(|capture| capture.name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn has_authorization_header(request: &Request) -> bool {
    request
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
}

pub(super) fn mutation_reason(request: &Request) -> Option<String> {
    if !request.method.eq_ignore_ascii_case("GET") {
        return Some(format!("method {}", request.method));
    }
    if request.directives.download.is_some() {
        return Some("@download".to_string());
    }
    if request.directives.token_directive.is_some() && !has_authorization_header(request) {
        return Some("OAuth token exchange".to_string());
    }
    None
}

/// Build the masked metadata document for one request; `index` is 1-based within `file`.
pub fn request_detail(
    file: &str,
    index: usize,
    file_vars: &BTreeMap<String, String>,
    request: &Request,
) -> Value {
    let directives = &request.directives;
    let mut required = BTreeSet::new();
    for_each_request_template(request, |input| {
        for (name, secret) in crate::vars::template_refs(input) {
            required.insert((name, secret));
        }
    });

    let mut provided = BTreeSet::new();
    for name in file_vars.keys() {
        provided.insert((name.clone(), "file"));
    }
    for capture in &directives.captures {
        provided.insert((capture.name.clone(), "capture"));
    }
    let requires = request_requires(request, file_vars);
    let provides = request_provides(request);

    let headers: Vec<Value> = request
        .headers
        .iter()
        .map(|(name, value)| json!({"name": masked(name), "value": masked(value)}))
        .collect();
    let assertions: Vec<Value> = directives
        .assertions
        .iter()
        .map(|assertion| json!({"expr": masked(&assertion.expr)}))
        .collect();
    let captures: Vec<Value> = directives.captures.iter().map(capture_detail).collect();
    let form: Vec<Value> = directives
        .form
        .iter()
        .map(|part| match part {
            FormPart::Field { name, value } => {
                json!({"kind": "field", "name": name, "value": masked(value)})
            }
            FormPart::File { name, path } => {
                json!({"kind": "file", "name": name, "path": masked(path)})
            }
        })
        .collect();

    let content_type_json = request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && value.to_ascii_lowercase().contains("json")
    });
    let body_type = if request.steps.is_some() {
        "websocket"
    } else if request.method == crate::parser::GRPC {
        "grpc"
    } else if directives.body_file.is_some() {
        "body_file"
    } else if !directives.form.is_empty() {
        "form"
    } else if directives.graphql {
        "graphql"
    } else if let Some(body) = &request.body {
        if content_type_json || serde_json::from_str::<Value>(body).is_ok() {
            "json"
        } else {
            "text"
        }
    } else {
        "none"
    };

    let mutating = mutation_reason(request).is_some();

    let mut detail = json!({
        "file": file,
        "index": index,
        "name": request.name,
        "method": request.method,
        "url": masked(&request.url_template),
        "tags": request.tags,
        "headers": headers,
        "body_type": body_type,
        "body_template": request.body.as_deref().map(masked),
        "required_variables": required
            .into_iter()
            .map(|(name, secret)| json!({"name": name, "secret": secret}))
            .collect::<Vec<_>>(),
        "provided_variables": provided
            .into_iter()
            .map(|(name, source)| json!({"name": name, "source": source}))
            .collect::<Vec<_>>(),
        "requires": requires,
        "provides": provides,
        "assertions": assertions,
        "captures": captures,
        "auth": directives.auth.as_ref().map(auth_detail),
        "oauth": directives.token_directive.as_ref().map(oauth_detail),
        "graphql": if directives.graphql {
            json!({
                "variables": directives.graphql_variables.as_deref().map(masked),
                "operation": directives.graphql_operation.as_deref().map(masked),
            })
        } else {
            Value::Null
        },
        "form": form,
        "download": directives.download.as_deref().map(masked),
        "stream": directives.stream,
        "body_file": directives.body_file.as_deref().map(masked),
        "timeout": directives.timeout,
        "redirects": directives.redirects,
        "retry": directives.retry.as_ref().map(|retry| json!({
            "attempts": retry.attempts,
            "delay_ms": retry.delay_ms,
            "backoff": retry.backoff,
        })),
        "poll": directives.poll.as_ref().map(|poll| json!({
            "attempts": poll.attempts,
            "interval_ms": poll.interval_ms,
        })),
        "mutating": mutating,
    });
    if let Some(steps) = &request.steps {
        let steps: Vec<ShownStep> = steps
            .iter()
            .map(|step| ShownStep::new(step).map(masked))
            .collect();
        detail["steps"] = json!(steps);
    }
    if let Some(proto) = &directives.proto {
        detail["proto"] = json!({"path": proto.path, "imports": proto.imports});
    }
    if let Some(snapshot) = &directives.snapshot {
        detail["snapshot"] = json!({"ignore": snapshot.ignore});
    }
    detail
}

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::errors::SuziError;
use crate::redact::Redactor;

/// Supported `.http` directives and `suzi.toml` settings, with deterministic key/directive order.
pub fn schema_value() -> Value {
    json!({
        "schema_version": 1,
        "http": {
            "file": "*.http",
            "file_variables": {
                "syntax": "@name = value",
                "location": "before the first request and any ### separator",
                "name_pattern": "[A-Za-z_][A-Za-z0-9_]*",
                "description": "File-scoped plain variables; duplicate names last wins; values are literal and are not template-expanded.",
            },
            "request_separator": {
                "syntax": "### [name]",
                "description": "Starts a new request; an optional name applies unless # @name is present (which wins).",
            },
            "request_line": {
                "syntax": "METHOD URL",
                "description": "Uppercase RFC token method followed by the request URL.",
            },
            "websocket": {
                "syntax": "WEBSOCKET URL",
                "description": "A WebSocket exchange. After the headers and a blank line, text is sent as one message and lines starting with === separate the steps, which run in order.",
                "steps": [
                    {
                        "syntax": "===",
                        "description": "End a message; the next text is another one.",
                    },
                    {
                        "syntax": "=== wait-for-server",
                        "description": "Wait for the next message.",
                    },
                    {
                        "syntax": "=== expect <name> (jsonpath|body|schema) ...",
                        "description": "Wait for a message that meets an @assert condition, skipping others, and name it for @assert message and @capture message.",
                    },
                    {
                        "syntax": "=== expect-close [code]",
                        "description": "Wait for the server to close, optionally with this code; must be the last step.",
                    },
                ],
            },
            "grpc": {
                "syntax": "GRPC (http|https)://host[:port]/package.Service/Method",
                "description": "A unary gRPC call. Needs # @proto. The body is the request message as JSON, headers are metadata, the response body is the response message as JSON, trailers count as headers, and status is the gRPC code, 0 for OK.",
            },
            "directives": [
                {
                    "name": "name",
                    "syntax": "# @name <name>",
                    "repeatable": false,
                    "description": "Request display name; defaults to <file-stem>#<1-based-index>.",
                },
                {
                    "name": "tag",
                    "syntax": "# @tag <name>",
                    "repeatable": true,
                    "description": "Tag matching [A-Za-z0-9_.-]+; repeated tags are deduplicated and used by --tag selection.",
                },
                {
                    "name": "assert",
                    "syntax": "# @assert status (==|!=|<|<=|>|>=) <int> | status (==|!=) <1xx|2xx|3xx|4xx|5xx> | status (==|!=) <gRPC status name> | jsonpath <expr> (==|!=|contains|matches) <literal> | jsonpath <expr> (<|<=|>|>=) <number> | jsonpath <expr> length (==|!=|<|<=|>|>=) <int> | jsonpath <expr> exists | jsonpath <expr> type <string|number|boolean|array|object|null> | schema <file-or-inline-json> | header <name> (==|!=|contains|matches) <literal> | body (contains|matches) <literal> | duration (<|<=|>|>=) <ms> | message <name> (jsonpath|body|schema) ...",
                    "repeatable": true,
                    "description": "Assertion evaluated in order against the response; jsonpath matches/body matches values are regular expressions, jsonpath/header literals compare after scalar rendering, jsonpath ordering operators compare JSON numbers numerically and fail on any other type, length counts array items, string characters, or object keys, schema validates JSON with redacted path errors, missing/non-JSON values report <missing>/not JSON, and values may contain {{...}} templates, resolved before sending, except for matches, exists, type, and schema; message checks the WebSocket message that an expect step named.",
                },
                {
                    "name": "snapshot",
                    "syntax": "# @snapshot [ignore <jsonpath>...]",
                    "repeatable": false,
                    "description": "Compare the response status and body with a redacted copy in <file>.http.snapshots/, written only by --update-snapshots; a missing copy fails; values at ignored paths may change but must exist; needs a unique request name and cannot combine with @download.",
                },
                {
                    "name": "capture",
                    "syntax": "# @capture <ident> = status | jsonpath <expr> | header <name> | body regex <pattern> | message <name> (jsonpath <expr> | body regex <pattern>)",
                    "repeatable": true,
                    "description": "Capture a response value into a run-scoped variable for later requests.",
                },
                {
                    "name": "redact",
                    "syntax": "# @redact jsonpath <expr> | header <name> | regex <pattern>",
                    "repeatable": true,
                    "description": "Per-request redaction rule: hide the JSON value at a JSONPath, a response header matching a name or glob, or text matching a linear-time regular expression. Patterns are limited to 512 bytes, JSONPaths to 256 bytes, 64 directives per request, and a pattern must not match empty text; rules are active only for that request (and values they find are redacted thereafter).",
                },
                {
                    "name": "timeout",
                    "syntax": "# @timeout <secs>",
                    "repeatable": false,
                    "description": "Positive integer timeout in seconds overriding --timeout/config for this request and its @oauth token acquisition.",
                },
                {
                    "name": "redirects",
                    "syntax": "# @redirects <N>",
                    "repeatable": false,
                    "description": "Integer 0..=100 overriding the default redirect limit of 10; 0 returns the redirect response itself.",
                },
                {
                    "name": "retry",
                    "syntax": "# @retry <attempts> [delay=<N>ms|<N>s] [backoff=<1..10>]",
                    "repeatable": false,
                    "description": "Total attempts 2..=10 (default delay 250ms, factor 1); honors retryable responses' Retry-After capped at 60s, otherwise backoff with up to 20% jitter; retries transport errors and statuses 429, 500, 502, 503, 504.",
                },
                {
                    "name": "poll",
                    "syntax": "# @poll <attempts> [interval=<N>ms|<N>s]",
                    "repeatable": false,
                    "description": "Re-send until every @assert passes, 2..=100 total attempts with a fixed interval (default 1s, max 60s); transport errors also poll again, only the final attempt is reported and captured, duration_ms covers that attempt, and it cannot combine with @stream or @download.",
                },
                {
                    "name": "oauth",
                    "syntax": "# @oauth browser <token-url> authorize_url=<url> client_id=<value> [client_secret=<value>] [scope=<scope>] | client_credentials <token-url> client_id=<value> client_secret=<value> [scope=<scope>] | refresh_token <token-url> client_id=<value> [client_secret=<value>] refresh_token=<value> [scope=<scope>] | authorization_code <token-url> client_id=<value> [client_secret=<value>] code=<value> redirect_uri=<value> [code_verifier=<value>] [scope=<scope>]",
                    "repeatable": false,
                    "description": "Acquire a bearer token before the request via the selected OAuth grant; values support {{name}} and {{secret:NAME}}.",
                },
                {
                    "name": "auth",
                    "syntax": "# @auth basic user=<template> password=<template>",
                    "repeatable": false,
                    "description": "Resolve user and password templates and add Authorization: Basic <base64(user:password)> unless an explicit Authorization header is present; skipped in dry-run and replay.",
                },
                {
                    "name": "graphql",
                    "syntax": "# @graphql",
                    "repeatable": false,
                    "description": "Send the resolved body as a GraphQL JSON query; supports @graphql-variables and @graphql-operation.",
                },
                {
                    "name": "graphql-variables",
                    "syntax": "# @graphql-variables <json>",
                    "repeatable": false,
                    "description": "JSON object of GraphQL variables; requires @graphql and supports templates.",
                },
                {
                    "name": "graphql-operation",
                    "syntax": "# @graphql-operation <name>",
                    "repeatable": false,
                    "description": "GraphQL operationName; requires @graphql and supports templates.",
                },
                {
                    "name": "proto",
                    "syntax": "# @proto <file.proto> [<import-dir>...]",
                    "repeatable": false,
                    "description": "The .proto file that defines the service of a GRPC request, relative to the .http file and inside its directory. Imports are found in the directories of the file and above it, then in the import directories; google/protobuf files are built in.",
                },
                {
                    "name": "body-file",
                    "syntax": "# @body-file <path>",
                    "repeatable": false,
                    "description": "Send the exact raw bytes of a file relative to the .http file directory; cannot combine with a literal body or form directives.",
                },
                {
                    "name": "form-field",
                    "syntax": "# @form-field <name>=<value>",
                    "repeatable": true,
                    "description": "Multipart text field; order is preserved across @form-field and @form-file, and values support templates.",
                },
                {
                    "name": "form-file",
                    "syntax": "# @form-file <name>=<path>",
                    "repeatable": true,
                    "description": "Multipart file field; path follows @body-file relative/confined rules and sends raw bytes.",
                },
                {
                    "name": "download",
                    "syntax": "# @download <path>",
                    "repeatable": false,
                    "description": "Stream raw response bytes to a literal destination path; relative to the working directory or absolute.",
                },
                {
                    "name": "stream",
                    "syntax": "# @stream",
                    "repeatable": false,
                    "description": "Stream text/event-stream or application/x-ndjson responses live as redacted events with timestamps; cannot combine with @download.",
                },
            ],
        },
        "config": {
            "file": "suzi.toml",
            "tables": [
                {
                    "name": "defaults",
                    "settings": [
                        {
                            "name": "timeout_secs",
                            "type": "integer (> 0)",
                            "default": 30,
                            "description": "Default HTTP timeout in seconds.",
                        },
                        {
                            "name": "body_limit",
                            "type": "non-negative integer | \"full\"",
                            "default": 4096,
                            "description": "Maximum response body bytes in JSON and verbose human output; full disables truncation.",
                        },
                        {
                            "name": "session",
                            "type": "string matching [A-Za-z0-9_.-]+",
                            "default": null,
                            "description": "Session name for persisted cookies and OAuth tokens.",
                        },
                        {
                            "name": "env_file",
                            "type": "path",
                            "default": null,
                            "description": "Dotenv-style file providing plain variables and SUZI_SECRET_* values.",
                        },
                        {
                            "name": "cacert",
                            "type": "path",
                            "default": null,
                            "description": "PEM CA certificate bundle trusted for HTTPS requests.",
                        },
                        {
                            "name": "client_cert",
                            "type": "path",
                            "default": null,
                            "description": "PEM client certificate chain for mutual TLS (requires client_key).",
                        },
                        {
                            "name": "client_key",
                            "type": "path",
                            "default": null,
                            "description": "PEM client private key for mutual TLS (requires client_cert).",
                        },
                    ],
                },
                {
                    "name": "secrets",
                    "settings": [
                        {
                            "name": "backend",
                            "type": "\"file\" | \"keyring\" | \"command\"",
                            "default": "file",
                            "description": "Secret storage backend: local .suzi/secrets.local.toml, the project-scoped OS keyring, or commands configured under [secrets.commands].",
                        },
                    ],
                },
                {
                    "name": "secrets.commands",
                    "settings": [
                        {
                            "name": "<secret>",
                            "type": "array of strings (program and arguments)",
                            "default": "{}",
                            "description": "Program run directly without a shell to fetch this secret when backend = \"command\"; stdin is closed, the timeout is 30 seconds, and output over 1 MiB is rejected. A relative program path containing / or \\ resolves from the config file directory; bare names use PATH. Project commands require `suzi trust` approval (or SUZI_TRUST=1 in CI).",
                        },
                    ],
                },
                {
                    "name": "secrets.hosts",
                    "settings": [
                        {
                            "name": "<secret>",
                            "type": "array of host names or *.domain patterns",
                            "default": "{}",
                            "description": "Hosts this secret may be sent to. Exact hosts or a leading *. wildcard; HTTPS is required outside loopback. Unbound secrets warn from check and doctor in 2.x and are required to be bound in 3.0.",
                        },
                    ],
                },
                {
                    "name": "policy",
                    "settings": [
                        {
                            "name": "allow_hosts",
                            "type": "array of host names or *.domain patterns",
                            "default": null,
                            "description": "Hosts requests may contact. Project and user config both apply, and a host must match both lists when both set it. Checked for HTTP, WebSocket, gRPC, OAuth, and every redirect hop; --dry-run shows refusals.",
                        },
                    ],
                },
                {
                    "name": "policy.environments.<name>",
                    "settings": [
                        {
                            "name": "read_only",
                            "type": "boolean",
                            "default": false,
                            "description": "Block live mutating requests (non-GET, @download, OAuth token exchange, --update-snapshots) and override MCP allow_mutating in this environment; true in project or user config wins. --dry-run still works.",
                        },
                    ],
                },
                {
                    "name": "redact",
                    "settings": [
                        {
                            "name": "keys",
                            "type": "array of strings (globs)",
                            "default": "[]",
                            "description": "Extra JSON/form key names or globs treated as sensitive.",
                        },
                        {
                            "name": "headers",
                            "type": "array of strings (globs)",
                            "default": "[]",
                            "description": "Extra response and request header names or globs treated as sensitive.",
                        },
                        {
                            "name": "variables",
                            "type": "array of variable names",
                            "default": "[]",
                            "description": "Plain variables whose resolved values are treated as secrets.",
                        },
                        {
                            "name": "packs",
                            "type": "array of \"pii\" | ...",
                            "default": "[]",
                            "description": "Built-in detectors; pii hides emails, Luhn-valid card numbers, and mod-97-valid IBANs.",
                        },
                        {
                            "name": "rules",
                            "type": "array of tables { name, pattern | jsonpath }",
                            "default": "[]",
                            "description": "Named custom rules; at most 64, regex patterns 1..=512 bytes and not matching empty text, JSONPaths 1..=256 bytes.",
                        },
                        {
                            "name": "allow",
                            "type": "array of tables { jsonpath } (user config or approved project config)",
                            "default": "[]",
                            "description": "Exceptions: JSON values at these paths are not hidden by automatic rules. Project config entries require `suzi trust` approval (or SUZI_TRUST=1 in CI); resolved secrets, captures, and cookies stay hidden.",
                        },
                    ],
                },
                {
                    "name": "environments.<name>",
                    "settings": [
                        {
                            "name": "env_file",
                            "type": "path",
                            "default": null,
                            "description": "Env file for the selected environment.",
                        },
                        {
                            "name": "<VAR>",
                            "type": "string",
                            "default": null,
                            "description": "Plain variable; keys match [A-Za-z_][A-Za-z0-9_]* and values must be strings.",
                        },
                    ],
                },
            ],
        },
    })
}

/// The schema with only the named directives and without the WebSocket and gRPC parts and
/// `suzi.toml` settings; all of it when
/// `names` is empty. A name may start with `@`.
pub fn schema_for(names: &[String]) -> Result<Value, SuziError> {
    let mut schema = schema_value();
    if names.is_empty() {
        return Ok(schema);
    }
    let wanted: BTreeSet<&str> = names
        .iter()
        .map(|name| name.strip_prefix('@').unwrap_or(name))
        .collect();
    let directives = schema["http"]["directives"].as_array_mut().unwrap();
    let known: BTreeSet<&str> = directives
        .iter()
        .filter_map(|directive| directive["name"].as_str())
        .collect();
    let unknown: Vec<&str> = wanted.difference(&known).copied().collect();
    if !unknown.is_empty() {
        let hint = crate::hints::suggest("directive", &unknown, &known, &Redactor::new([]));
        return Err(SuziError::usage("unknown directive name").with_hint(hint));
    }
    directives.retain(|directive| {
        directive["name"]
            .as_str()
            .is_some_and(|name| wanted.contains(name))
    });
    schema.as_object_mut().unwrap().remove("config");
    schema["http"].as_object_mut().unwrap().remove("websocket");
    schema["http"].as_object_mut().unwrap().remove("grpc");
    Ok(schema)
}

pub fn render_schema_human(schema: &Value) -> String {
    let mut out = String::from("Schema version 1\n\n.http directives:\n");
    for directive in schema["http"]["directives"].as_array().unwrap() {
        let repeatable = if directive["repeatable"].as_bool().unwrap_or(false) {
            " (repeatable)"
        } else {
            ""
        };
        out.push_str(&format!(
            "  {}{}\n      {}\n",
            directive["syntax"].as_str().unwrap(),
            repeatable,
            directive["description"].as_str().unwrap()
        ));
    }
    let Some(tables) = schema["config"]["tables"].as_array() else {
        return out;
    };
    out.push_str("\nsuzi.toml settings:\n");
    for table in tables {
        out.push_str(&format!("  [{}]\n", table["name"].as_str().unwrap()));
        for setting in table["settings"].as_array().unwrap() {
            out.push_str(&format!(
                "    {} ({}, default: {}) — {}\n",
                setting["name"].as_str().unwrap(),
                setting["type"].as_str().unwrap(),
                setting["default"],
                setting["description"].as_str().unwrap()
            ));
        }
    }
    out
}

# `.http` files

`suzi` executes plain-text `.http` request files committed next to your code. Requests are authored and reviewed like any other source file: one file can contain file variables, multiple requests separated by `###`, request-level directives, headers, and bodies. Run `suzi schema --json` for the machine-readable directive schema, and `suzi list --detailed --json` (or MCP `describe_requests`) for masked structured metadata about each request without resolving variables or sending HTTP.

## A complete example

```http
@base = http://localhost:3000

# @name login
# @tag smoke
# @tag auth
# @assert status == 200
# @assert header content-type contains json
# @capture csrf = header x-csrf-token
# @capture token = jsonpath $.access_token
POST {{base}}/auth/login
Content-Type: application/json

{"user": "me", "api_key": "{{secret:api_token}}"}

###
# @name get-users
# @tag smoke
# @assert status == 200
# @assert jsonpath $.data[0].id != ""
# @assert duration <= 2000
GET {{base}}/api/users
Authorization: Bearer {{token}}
X-CSRF-Token: {{csrf}}
```

## File structure

- **File variables:** `@name = value` lines at the very top of the file, before the first request and before any `###`. Names match `[A-Za-z_][A-Za-z0-9_]*`; duplicate names last wins; values are literal (no `{{...}}` expansion). They apply to every request in the file. Invalid names, malformed lines, or variables placed after the first request/separator are parse errors.
- **Request separators:** a line starting `###` separates requests. `### name` names the next request unless `# @name` is present (`# @name` wins). The first request starts at the top of the file.
- **Request line:** `METHOD URL`, with an uppercase RFC token method such as `GET`, `POST`, or `M-SEARCH`. It is required.
- **Headers:** `Name: value` lines follow the request line until a blank line. Header names must be valid RFC tokens; values accept visible ASCII and tab.
- **Body:** runs from the line after the blank line until the next `###` or EOF. Leading and trailing blank body lines are trimmed. A method-looking line inside a body is body text.
- **Rejected JetBrains syntax:** a first body line starting with `< path` or `<@ path` is a parse error with a hint to use `# @body-file <path>`. Body lines starting `> {%`, `> file.js`, `>> file`, or `< {%` are parse errors with a hint to use `# @assert` or `# @capture`. XML (`<tag>`) and Markdown quotes (`> text`) stay valid body text.
- **Comments:** other `#` lines and lines starting with `//` are ignored, except `# @...` directives before the request line.
- **Parse errors** report `file:line` and exit `2` before any request is sent.

## Request directives

Directives go before a request line. The directive list and allowed syntax are also available as a deterministic JSON schema with `suzi schema --json`:

| Directive | Purpose |
| --- | --- |
| `# @name <name>` | Display name. Default is `<file-stem>#<n>`. |
| `# @tag <name>` | Repeatable tag. Names match `[A-Za-z0-9_.-]+`; duplicates are deduplicated; empty/invalid tags are parse errors. |
| `# @timeout <secs>` | Positive integer seconds, overriding `--timeout`/config for this request, its `@oauth` token acquisition, and refreshes. Duplicate directives are parse errors. |
| `# @redirects <N>` | Integer `0..=100`, overriding the default limit of `10`. `0` disables redirect following and returns the redirect response. For `N > 0`, suzi follows redirects itself and checks `[policy] allow_hosts` and `[secrets.hosts]` at every hop; bound secrets may follow a cross-origin hop only to an allowed host. Requests carrying unbound secrets/captures, recognizable literal credentials, file bodies (`@body-file`/`@form-file`), stored cookies matching the request or redirect target, or a configured client certificate identity may follow same-origin redirects but stop before a cross-origin request. Cookies newly set by a response are included in this check before its redirect is followed. Ordinary and allowed bound-secret requests follow up to `N` redirects. OAuth token acquisition always uses `10` and applies the same host and credential protection. |
| `# @retry <attempts> [delay=<duration>] [backoff=<factor>]` | Retries transient failures. Attempts `2..=10` total including the first; duration is positive integer plus `ms` or `s` (default `250ms`); backoff factor is integer `1..=10` (default `1`). |
| `# @poll <attempts> [interval=<duration>]` | Re-sends until every `# @assert` passes. Attempts `2..=100` total; interval default `1s`, max `60s`. See [Polling](#polling). |
| `# @auth basic user=<template> password=<template>` | Adds `Authorization: Basic <base64(user:password)>` unless an explicit `Authorization` header is present. Duplicate/malformed directives and unknown/duplicate/missing/empty fields are parse errors. |
| `# @snapshot [ignore <jsonpath>...]` | Compares status and body with a saved, redacted copy. See [Snapshots](assertions.html#snapshots). |
| `# @stream` | Require a live streaming response (`text/event-stream` or `application/x-ndjson`) and emit redacted events incrementally. Takes no arguments; duplicate or malformed forms are parse errors. Cannot combine with `@download`. |
| `# @redact jsonpath <expr>` / `# @redact header <name>` / `# @redact regex <pattern>` | Repeatable per-request redaction rule; see [Redaction directives](#redaction-directives). Validated at parse time (JSONPath 1..=256 bytes, header globs 1..=128 bytes, regex 1..=512 bytes and never matching empty text, at most 64 directives). |

### Redaction directives

Add protection for one request without changing `suzi.toml`:

```http
# @redact jsonpath $.data.recovery_code
# @redact header X-Acme-Session
# @redact regex ticket-[0-9]{8}
GET {{base}}/account
```

- `jsonpath` hides the JSON value at that path in the response; `header` hides a response or request header matching the name or glob (case-insensitive); `regex` hides every linear-time regex match (the `regex` crate, bounded compiled size, rejected if it matches empty text).
- Directives are repeatable and apply only to that request; values found there are redacted in later output as well. Invalid patterns, paths, headers, or unknown forms are parse errors (`file:line`, exit `2`).
- Team-wide rules (`[redact]` in `suzi.toml`), exceptions (`[[redact.allow]]` in user config or project config after `suzi trust` approval), and MCP per-call rules are described in [Configuration](configuration.html#redaction-rules) and [Secrets and redaction](secrets.html#custom-redaction-rules).

### Retries

For a retryable response with a valid `Retry-After` header (delta-seconds or HTTP-date), the delay before the next attempt is the header value capped at 60 seconds (no jitter). Otherwise the delay before attempt N is `delay * backoff^(N-2)` plus bounded jitter up to 20%, capped at 60 seconds. Invalid `Retry-After` values fall back to the backoff delay:

```http
# @retry 3 delay=250ms backoff=2
# @timeout 5
GET {{base}}/flaky
```

`suzi` retries only transport errors and HTTP statuses `429`, `500`, `502`, `503`, and `504`. Other statuses are final immediately. Attempts reuse the resolved request and OAuth token. Intermediate responses are discarded — not evaluated for assertions/captures, rendered, scanned for redaction, or recorded. Only the final attempt produces the result. `--dry-run` and `--replay` perform no retries; `--record` stores only the final target response. Transport errors use the backoff-plus-jitter delay; `Retry-After` applies only to retryable HTTP responses.

### Polling

`# @poll <attempts> [interval=<duration>]` re-sends the request until every `# @assert` passes, for async jobs, eventually consistent reads, and waiting for a server to start. `<attempts>` is the total (`2..=100`); `<duration>` is a positive integer with `ms` or `s` (default `1s`, at most `60s`).

```http
# @name wait-for-job
# @poll 30 interval=2s
# @assert status == 200
# @assert jsonpath $.state == done
# @capture result = jsonpath $.result_url
GET {{base}}/jobs/{{job_id}}
```

It needs at least one `# @assert` and cannot combine with `# @stream` or `# @download` (parse errors, exit `2`). Transport errors also poll again. Only the last attempt is reported, captured, and recorded, and `duration_ms` and `duration` assertions cover that attempt alone. `# @retry` still applies inside each attempt. Every attempt really sends the request, so be careful polling a mutating one. `--dry-run` and `--replay` never poll.

## Assertions

`# @assert` checks a response, `# @snapshot` compares all of it with a saved copy, and `# @capture` keeps a value for a later request. See [Assertions](assertions.html#assertions), [variables in assertions](assertions.html#variables-in-assertions), [JSON Schema assertions](assertions.html#json-schema-assertions), and [snapshots](assertions.html#snapshots).

## Captures

`# @capture token = jsonpath $.access_token` makes `{{token}}` available to later requests in the run. See [Captures](assertions.html#captures).

## Variables and templates

`{{name}}` (plain variable) and `{{secret:NAME}}` (secret reference) are substituted in the URL, header values, body, GraphQL directives, OAuth and basic-auth directive values, form field values, and [assertion values](assertions.html#variables-in-assertions).

### Plain variable precedence

1. Earlier captures from the current run
2. `--var NAME=VALUE` (or MCP `vars`)
3. Columns of the current [`--data`](run.html#data-driven-runs) row
4. File-level `@name = value` variables
5. Process environment
6. Selected `[environments.<name>]` variables in `suzi.toml`
7. Effective env-file values (`--env-file` > environment `env_file` > `[defaults] env_file`)

Missing plain variables fail the request before any HTTP call.

### Secret precedence

1. Process environment `SUZI_SECRET_<NAME>` (uppercase name)
2. Effective env file `SUZI_SECRET_<NAME>`
3. Configured secret backend — file store, project-scoped OS keyring, or commands under `[secrets] backend = "command"` (`suzi.toml` is never a secret source; project commands need `suzi trust` approval)

Missing secrets fail the request before any HTTP call. Backend availability is lazy: runs that never resolve a keyring-backed or command-backed secret do not touch the keyring or run commands. See [Secrets and redaction](secrets.html) for the backends and [env files](configuration.html#env-files).

### Built-ins and defaults

Wherever `{{name}}` resolves, you can also use:

| Template | Value |
| --- | --- |
| `{{$uuid}}` | Lowercase hyphenated UUID v4. |
| `{{$timestamp}}` | Unix epoch seconds as decimal text. |
| `{{$isoTimestamp}}` | UTC RFC 3339 timestamp, `YYYY-MM-DDTHH:MM:SSZ`. |
| `{{$randomInt <min> <max>}}` | Inclusive non-negative decimal integer range (`min <= max`). |
| `{{name ?? <fallback>}}` | Trimmed literal fallback used only when `name` is unavailable; spaces around `??` are optional. |

Repeated identical built-in expressions within one request share one value; the next request gets fresh values, and different expressions resolve independently. Unknown `$name`, malformed built-ins, or invalid bounds fail before any HTTP call. Fallbacks cannot contain nested templates; an empty fallback is allowed.

```http
# @name create-session
# @capture id = jsonpath $.id
POST {{base}}/sessions?request_id={{$uuid}}&ts={{$timestamp}}
Content-Type: application/json
X-Request-Id: {{$uuid}}
X-Retry: {{retry_token ?? none}}

{"owner": "{{$isoTimestamp}}", "port": {{$randomInt 8000 8999}}}
```

### Template transforms

Templates can be nested inside three transforms:

| Transform | Output |
| --- | --- |
| `{{base64:<template>}}` | Standard Base64 with `=` padding of the UTF-8 template value. |
| `{{urlencode:<template>}}` | RFC 3986 percent encoding of UTF-8 bytes: unreserved `A-Za-z0-9-_.~` stay literal, others become uppercase `%XX`. |
| `{{json:<template>}}` | JSON string contents for the template value (without surrounding quotes): quotes, backslashes, and control characters are escaped; Unicode is preserved. |

Transforms resolve nested templates first, including secrets, captures, built-ins, defaults, and other transforms (for example `{{base64:{{secret:TOKEN}}}}`). Empty operands produce empty output. Unknown transforms or malformed transform syntax fail before any HTTP call and never include resolved values. Outputs derived from a secret or capture are known values and redacted everywhere, including when echoed back in a response.

## Basic auth

`# @auth basic user=<template> password=<template>` adds the `Authorization` header. See [Basic auth](auth.html#basic-auth).

## OAuth 2

`# @oauth <grant> <token-url> ...` gets a token, sends it, and refreshes it. See [OAuth 2](auth.html#oauth-2).

## GraphQL

Mark the request body as raw GraphQL with `# @graphql`. Optional `# @graphql-variables <json>` and `# @graphql-operation <name>` attach variables and operation name:

```http
# @graphql
# @graphql-variables {"id": "{{user_id}}", "token": "{{secret:api_token}}"}
# @graphql-operation GetUser
POST {{base}}/graphql

query GetUser($id: ID!, $token: String!) { user(id: $id) { name } }
```

At execution, suzi resolves and trims the body and sends compact JSON with top-level keys in order: `{"query": ..., "variables": ..., "operationName": ...}`. `variables` and `operationName` are omitted when absent. If no explicit `Content-Type` header exists, suzi adds `Content-Type: application/json`; explicit headers are preserved.

Parse errors (`file:line`, exit `2`): arguments after `# @graphql`, missing arguments to the other two, supporting directives without `# @graphql`, duplicate directives, and an empty raw query body. Request errors (exit `1`, before HTTP): empty query after substitution, invalid resolved variables JSON, or variables that are not a JSON object. Errors never include resolved variables or secret values. Resolved secrets stay known values and are redacted (including JSON-escaped forms). `--dry-run` shows the transformed JSON body and headers, with secrets redacted.

## Body files and multipart forms

### Raw body file

```http
# @body-file payload.bin
POST {{base}}/upload
```

`<path>` is relative to the `.http` file's directory, regardless of the process working directory. Empty, absolute, or escaping paths are parse errors. Missing/unreadable/non-file files fail the request before HTTP (exit `1`). The file is sent as exact raw bytes (binary and NUL-safe); without an explicit `Content-Type` header, suzi adds `application/octet-stream`. File contents are never printed. `@body-file` cannot combine with a literal body or form directives; duplicates are parse errors.

### Multipart form

```http
# @form-field title=report
# @form-field token={{secret:api_token}}
# @form-file upload=assets/chart.png
POST {{base}}/upload
```

- `# @form-field <name>=<value>`: repeatable UTF-8 text field split on the first `=`. Field names must be valid header-token tokens; duplicate names are allowed. Values support templates.
- `# @form-file <name>=<path>`: same relative/confined path rules as `@body-file`; sends raw bytes with `filename` set to the basename sanitized to `[A-Za-z0-9._-]` (fallback `file`).
- Directive order is preserved across fields and files. Form directives cannot combine with a literal body or `@body-file`; at least one form directive is required.
- Suzi builds standards-compliant `multipart/form-data` with CRLF endings, per-part `Content-Disposition`, random boundary regenerated on collision, and sets/overrides `Content-Type` to `multipart/form-data; boundary=<boundary>`.
- Missing/unreadable/non-file/escaping files fail before HTTP (exit `1`) naming the path; contents never print. `--dry-run` validates confined file metadata (regular file, path confinement, byte size) without reading contents and prints resolved/redacted placeholders (also as `request.body` in `--dry-run --json`). `--replay` skips reading body/form files; saved fixtures still replay after files are deleted, while resolved form field secrets remain known and redacted.

## Streaming

`# @stream` opts a request into live streaming with a required streaming content type. `--stream` (CLI/MCP) auto-detects streaming content types and runs other responses buffered as usual. Both only affect live HTTP calls: `--dry-run` and `--replay` are buffered.

```http
# @name events
# @stream
GET {{base}}/events
Accept: text/event-stream
```

### Format contract

- Recognized content types are `text/event-stream` (SSE) and `application/x-ndjson` (NDJSON), matched case-insensitively with parameters ignored. With `# @stream`, any other content type fails that request (exit `1`) with `streaming requires Content-Type text/event-stream or application/x-ndjson` and no response body is recorded. With `--stream`, unrecognized content types run buffered normally.
- SSE: complete lines are framed with LF or CRLF. `data:` field values (one optional leading space stripped) are joined with `\n` for each event; `event:`/`id:`/`retry:` lines are framing; comment lines (`:` prefix) are ignored. A blank line dispatches the event. Blocks with no `data:` line are skipped, and an incomplete trailing block at EOF or disconnect is discarded.
- NDJSON: each complete newline-terminated non-blank line is one event; trailing whitespace/CR is stripped. Blank lines are skipped, and a trailing unterminated line at EOF or disconnect is discarded.
- Every complete event gets a 1-based `index` and `elapsed_ms` measured from the start of body reading, is scanned for credential patterns (`collect_response_credentials`) and redacted with the run's known values before storage/emission. Redaction is chunk-boundary aware because events are assembled before scanning; a secret split across separate events or encoded across an event boundary is not matched. Incremental emission is suppressed for the whole run when any selected request declares `@capture`, because captured values are only known after response bodies complete; aggregated events still redact captured values in final output. Credentials first detected by a later response are redacted in final output and cannot retroactively redact already-emitted incremental lines.
- Response bodies are still buffered up to the 4 MiB in-memory cap; exceeding it is a read error. Once streaming starts, transport errors are not retried (status retries and OAuth `401` refresh still happen before body reading). A timeout or disconnect marks the request failed with `failed to read response body: ...`, keeps already completed events in `response.stream` and the partial body in `response.body`, and skips assertions/captures. Cancellation stops the run with `run cancelled`.
- SSE or NDJSON selected by `--stream` on a non-streaming content type is simply buffered, with no `response.stream` field.

### Incremental and final output

Each event is flushed immediately, except when any selected request in the run has `@capture` directives: incremental lines are suppressed for the whole run (their aggregated events remain in the final output with captured values redacted). With `--json --error-json`, incremental lines are omitted so stderr stays newline-delimited JSON errors. Human output (stdout) and `--json` incremental output (stderr, keeping stdout one JSON document) render:

```text
STREAM  <redacted request name>  event=<1-based index>  +<elapsed_ms>ms
  <redacted data line 1>
  <redacted data line 2>
```

MCP never emits incremental lines; it returns the aggregated JSON document. In final JSON/verbose output, a streamed response includes:

```json
"stream": {
  "content_type": "text/event-stream",
  "event_count": 2,
  "events": [
    {"index": 1, "elapsed_ms": 12, "data": "..."},
    {"index": 2, "elapsed_ms": 40, "data": "..."}
  ]
}
```

`response.body` is the aggregated raw body redacted and truncated by the usual body limit. `# @stream` cannot combine with `@download` (config error exit `2` before any request).

## WebSocket

A `WEBSOCKET` request connects, sends messages, waits for the ones you expect, and closes. It passes or fails like any other request.

```http
### order-updates
# @timeout 20
# @assert message update jsonpath $.payload.status == PAID
# @capture order_id = message update jsonpath $.payload.id
WEBSOCKET {{base}}/feed
Authorization: Bearer {{token}}

{"type": "connection_init"}
=== expect ack jsonpath $.type == connection_ack
{"type": "subscribe", "topic": "orders"}
=== expect update jsonpath $.type == next
```

After the headers and a blank line come the steps. Text is sent as one message, and a line that starts with `===` ends it:

| Step | Meaning |
| --- | --- |
| `===` | The text below is another message |
| `=== wait-for-server` | Wait for the next message |
| `=== expect <name> <condition>` | Wait for a message that meets the condition, skipping others, and name it |
| `=== expect-close [code]` | Wait for the server to close. Must be last |

- The condition is a `jsonpath`, `body`, or `schema` [assertion](assertions.html). `# @assert message <name> ...` and `# @capture <var> = message <name> ...` read a named message.
- The URL can use `ws`, `wss`, `http`, or `https`, so an existing `base` works.
- `# @timeout` covers the whole exchange. The error names the step that was waiting.
- A server that refuses the upgrade gives an ordinary response: without steps, check it with `# @assert status == 401`.
- Secrets and captured values are hidden in every message, sent or received. If one is split over several messages, suzi hides all text in that direction. It cannot detect a value split between JSON wrappers, such as `{"d":"abc"}` then `{"d":"def"}`.
- A message cannot use a value received earlier in the same exchange, and only text can be sent.

See the [reference](reference.html#websocket) for limits, output, and fixtures.

## gRPC

A `GRPC` request calls a unary method. You write the message as JSON, and suzi converts it with your `.proto` file.

```http
### get-user
# @proto protos/acme/users.proto
# @assert status == OK
# @assert jsonpath $.kind == KIND_ADMIN
# @capture user_id = jsonpath $.userId
GRPC {{base}}/acme.users.Users/Get
Authorization: Bearer {{token}}

{"userId": "u1"}
```

- The URL is `http://` (plaintext) or `https://` (TLS), the host, and `/package.Service/Method`.
- `# @proto <file.proto> [<import-dir>...]` is relative to the `.http` file and must stay inside its directory. suzi looks for imports next to the `.proto` file, in the directories above it, and then in the import directories. `google/protobuf` files are built in.
- `status` is the gRPC code, not the HTTP one: `status == OK`, `status == NOT_FOUND`, or `status == 5`.
- Headers are metadata. `header` assertions and captures also read trailers, such as `grpc-message`.
- The response is JSON, so `jsonpath`, `schema`, `body`, and `@snapshot` work as usual. Field names are lowerCamelCase, 64-bit integers are strings, `bytes` are Base64, and fields with their default value are included.
- `suzi check` finds a missing `.proto` file, an unknown method, and a wrong field name without a server.
- Streaming methods and server reflection are not supported.

See the [reference](reference.html#grpc) for limits and fixtures.

## Downloads

```http
# @download artifacts/report.pdf
GET {{base}}/reports/latest
```

- `<path>` is literal (no templates); relative paths resolve from the working directory, absolute paths are allowed. After a completed response, suzi creates missing parent directories and streams the exact raw response bytes to a random `create_new(true)` temp file (mode `0600` on Unix, preserving a restrictive existing destination mode), syncs, and renames over existing files. Downloads may exceed the 4 MiB in-memory response cap; response credential scanning and assertions/captures inspect only the first 4 MiB of the body (sensitive response headers are always scanned). Write errors are per-request failures naming the path; HTTP has already been sent.

- Assertions/captures still evaluate status, headers, and up to the first 4 MiB of the decoded body; the file always holds the raw bytes. Normal output never embeds raw downloaded bytes:

- JSON response: `status`, `headers`, `body: ""`, `truncated: false`, plus `"download": {"path": "...", "bytes": N}`.
- Human output: `  download: <path> (<N> bytes)` under the result line.

`--dry-run` writes nothing. `--replay` never writes download files but still reports `download: {path, bytes}` from saved raw bytes. **Downloaded files are raw response bytes and are not redacted** — treat them as sensitive. See [Configuration](secrets.html).

With `--jobs > 1`, preflight rejects duplicate, ancestor/descendant-overlapping, or symlink-aliased `@download` destinations, and destinations overlapping selected `@body-file`/`@form-file` input paths (exit `2`, no HTTP). `--fail-fast` runs sequentially and skips these checks.

## Cookies and sessions

Cookies from a response are sent with later requests in the same run. See [Cookies and sessions](auth.html#cookies-and-sessions).

## Fixtures and replay

Save responses with `--record` and run the same checks offline with `--replay`. See [Record and replay](fixtures.html).

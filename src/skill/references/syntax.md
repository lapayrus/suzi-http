# .http syntax

`suzi schema --json` is the machine-readable version of this page. Malformed or duplicate directives are parse errors (`file:line`, exit `2`) before anything is sent, unless noted.

## File structure

- File variables are `@name = value` lines at the very top, before the first request and any `###`. They apply to the whole file.
  - Names match `[A-Za-z_][A-Za-z0-9_]*`. The last duplicate wins. Values are literal: `{{...}}` is not expanded.
  - Invalid names, malformed lines, or later placement are parse errors.
- A line starting `###` separates requests. `### name` names the next request unless it has `# @name`.
- The request line is `METHOD URL` and is required. The method is an uppercase RFC token such as `GET` or `M-SEARCH`.
- `Name: value` headers follow until a blank line. Names must be RFC tokens; values are visible ASCII plus tab.
- The body runs to the next `###` or end of file. Leading and trailing blank lines are trimmed. A method-looking line inside a body is body text.
  - A first body line starting `< path` or `<@ path` is a parse error; use `# @body-file <path>`.
  - Lines starting `> {%`, `> file.js`, `>> file`, or `< {%` are parse errors; use `# @assert` or `# @capture`. XML (`<tag>`) and Markdown quotes (`> text`) are valid body text.
- Directives are `# @...` lines before the request line. Other `#` lines and lines starting with `//` are comments.

## Variables

`{{name}}` and `{{secret:NAME}}` work in URLs, header values, bodies, `@assert` values, and most other directive values.

- Plain names resolve from: captures, `--var`, `--data` columns, file variables, process environment, the selected `suzi.toml` environment, then the env file.
- Secrets resolve from: process `SUZI_SECRET_<NAME>`, env-file `SUZI_SECRET_<NAME>`, then the configured backend. See [config](config.md#secrets).
- A missing value fails the request before HTTP. The message names it, the environment variable to set, and available captures.
- `{{name ?? <fallback>}}` uses the trimmed literal fallback only when `name` is unavailable. Empty is allowed; nested templates are not. `{{secret:NAME}}` does not accept defaults.
- Built-ins:
  - `{{$uuid}}`: lowercase UUID v4.
  - `{{$timestamp}}`: Unix seconds.
  - `{{$isoTimestamp}}`: UTC `YYYY-MM-DDTHH:MM:SSZ`.
  - `{{$randomInt <min> <max>}}`: inclusive, non-negative, `min <= max`.
- The same built-in expression has one value within a request; each request gets fresh values. Unknown or malformed built-ins fail the request before HTTP.
- Transforms: `{{base64:<template>}}` (standard, padded), `{{urlencode:<template>}}` (RFC 3986, uppercase `%XX`), `{{json:<template>}}` (JSON string contents without the quotes).
  - They accept nested templates. Empty input gives empty output. Unknown or malformed transforms fail before HTTP.
  - Output derived from a secret or capture is redacted.
- Plain variables, defaults, and built-ins are not secrets and are not redacted unless captured. `--dry-run` shows them.

## Request control

- `# @name <name>`: display name. Default `<file-stem>#<n>`.
- `# @tag <name>`: repeatable; matches `[A-Za-z0-9_.-]+`; duplicates are dropped. Used by `--tag`.
- `# @timeout <secs>`: positive integer. Overrides `--timeout`/config for this request and its `@oauth` call.
- `# @redirects <N>`: `0` to `100`, default `10`.
  - `0` returns the redirect response itself without classifying or following its `Location`.
  - For `N > 0`, suzi follows redirects itself and checks `[policy] allow_hosts` and `[secrets.hosts]` at every hop: a bound secret may only go to an allowed host over HTTPS (except loopback; plain loopback HTTP is refused if a proxy applies without a `NO_PROXY` exclusion).
  - Requests carrying unbound secrets/captures, recognizable literal credentials, file bodies (`@body-file`/`@form-file`), stored cookies matching the request or redirect target, or a configured client certificate identity may follow same-origin redirects but stop before a cross-origin request.
  - A cookie newly set by a response is checked before its redirect is followed. Ordinary requests and bound-secret requests whose hop is allowed follow up to `N` redirects.
  - Blocked and refused redirects are final failures, not retried by `@retry` or `@poll`.
  - `@oauth` token calls always use `10` and apply the same host and credential protection.
- `# @retry <attempts> [delay=<duration>] [backoff=<factor>]`: retries transient failures.
  - `<attempts>` is the total, `2` to `10`. `<duration>` is like `250ms` or `2s` (default `250ms`). `<factor>` is `1` to `10` (default `1`).
  - Retries only transport errors and `429`, `500`, `502`, `503`, `504`.
  - A valid `Retry-After` (seconds or HTTP-date) sets the delay. Otherwise it is `delay * backoff^(N-2)` before attempt N, plus up to 20% jitter. Both are capped at 60 seconds.
  - Attempts reuse the resolved request and OAuth token. Only the last attempt is asserted, captured, scanned, rendered, or recorded.
  - If every attempt is a transport error, the error gives the attempt count and last redacted error. `duration_ms` includes attempts and delays.
- `# @redact jsonpath <expr>`, `# @redact header <name|glob>`, `# @redact regex <pattern>`: repeatable per-request redaction rule. JSONPath <=256 bytes; header glob <=128 bytes; regex <=512 bytes, linear time, bounded size, rejected if it matches empty text; 64 rules max with config. Rules apply to that request only; values found stay redacted in later output. Invalid values are parse errors.
- `# @poll <attempts> [interval=<duration>]`: re-sends until every `# @assert` passes. Use it for async jobs, eventual consistency, and server start-up.
  - `<attempts>` is the total, `2` to `100`. `<duration>` uses `ms` or `s` (default `1s`, at most `60s`).
  - It needs at least one `# @assert` and cannot combine with `# @stream` or `# @download`.
  - Transport errors also poll again. `# @retry` still applies inside each attempt.
  - Only the last attempt is reported, captured, and recorded; `duration_ms` covers that attempt alone.
  - Every attempt really sends the request, so take care with mutating ones.
- `--dry-run` and `--replay` never retry or poll.

For `@assert` and `@capture` see [assertions](assertions.md). For `@auth` and `@oauth` see [auth](auth.md).

## WebSocket

```http
# @name updates
# @assert message update jsonpath $.status == PAID
# @capture id = message update jsonpath $.id
WEBSOCKET {{base}}/feed

{"type": "init"}
=== expect ack jsonpath $.type == ack
{"type": "subscribe"}
=== expect update jsonpath $.type == next
```

- After the headers, text is one message to send. A line starting `===` ends it and may be a step:
  - `=== wait-for-server`: wait for the next message.
  - `=== expect <name> (jsonpath|body|schema) ...`: wait for a matching message, skip others, name it.
  - `=== expect-close [code]`: wait for the server to close. Must be last.
- Bare `jsonpath`, `body`, and `schema` assertions need `message <name>` in front. `status` is `101`.
- `@timeout` covers the whole exchange. A message cannot use a value received in the same exchange.
- A refused upgrade is an ordinary response: check it with `# @assert status == 401` and no steps.
- Over MCP it always needs `allow_mutating=true`. Results are in `response.websocket.messages`.

## gRPC

```http
# @name get-user
# @proto protos/users.proto
# @assert status == OK
# @capture id = jsonpath $.userId
GRPC {{base}}/acme.users.Users/Get
Authorization: Bearer {{secret:TOKEN}}

{"userId": "u1"}
```

- Unary methods only. The URL is `http://` (plaintext) or `https://`, the host, and `/package.Service/Method`.
- `# @proto <file.proto> [<import-dir>...]`: relative to the `.http` file and inside its directory. Add import directories for imports not found next to or above the file.
- `status` is the gRPC code: `OK`, `NOT_FOUND`, or `0` to `16`. Never `200`.
- Body and response are JSON: lowerCamelCase names, 64-bit integers as strings, `bytes` as Base64. Default values are included.
- Trailers count as headers: `# @assert header grpc-message contains missing`.
- `suzi check` validates the method and body without a server. Over MCP it always needs `allow_mutating=true`.

## GraphQL

```http
# @graphql
# @graphql-variables {"id": "{{user_id}}"}
# @graphql-operation GetUser
POST {{base}}/graphql

query GetUser($id: ID!) { user(id: $id) { name } }
```

- `# @graphql` takes no arguments and marks the body as a raw GraphQL query.
- The other two are optional, support variables and secrets, may come before or after it, and are parse errors without it.
- `# @graphql-variables <json>` must resolve to a JSON object.
- suzi sends `{"query","variables","operationName"}`, omitting absent keys, and adds `Content-Type: application/json` unless you set one.
- An empty query or invalid variables fail before HTTP: exit `2` at parse time, `1` after resolution. Errors never include resolved variables or secrets.

## File and form bodies

- `# @body-file <path>` sends a file's exact bytes. The default `Content-Type` is `application/octet-stream`; an explicit one is kept.
- `# @form-field <name>=<value>` and `# @form-file <name>=<path>` build `multipart/form-data`.
  - Both repeat, keep their order, and may share names. Names must be valid header tokens. Fields split on the first `=`.
  - Field values support variables, secrets, defaults, and built-ins; resolved secrets are redacted.
  - A form file's `filename` is its basename reduced to `[A-Za-z0-9._-]` (fallback `file`).
  - suzi always sets the multipart `Content-Type` and a random boundary, overriding yours.
- Paths are relative to the `.http` file's directory and cannot leave it. Empty, absolute, or escaping paths are parse errors.
- Use only one body kind: literal, `@body-file`, or form.
- Missing, unreadable, or non-regular files, or ones that escape through a link, fail the request before HTTP (exit `1`) and name the path.
- File contents are never printed. `--dry-run` shows placeholders such as `@body-file <path> (<N> bytes)`, checking the path and size but not reading the file. `--dry-run --json` has the same text in `request.body`.
- `--replay` does not read these files, but still resolves URLs, headers, and form fields so secrets stay redacted.

## Streaming

`--stream` streams SSE (`text/event-stream`) and NDJSON (`application/x-ndjson`) and runs other types buffered. `# @stream` requires one of them and fails the request otherwise.

- `# @stream` takes no arguments and cannot combine with `@download` (exit `2`). `--dry-run` and `--replay` never stream.
- SSE events end at a blank line; `data:` lines are joined by `\n`. Comments and blocks without data are skipped. NDJSON emits each complete non-blank line. An unfinished last event or line is dropped.
- Each event prints `STREAM  <request>  event=<n>  +<elapsed_ms>ms` and indented redacted data: on stdout in human mode, on stderr with `--json`. With `--json --error-json` the live lines are omitted.
- JSON adds `response.stream: {"content_type","event_count","events":[{"index","elapsed_ms","data"}]}`. MCP returns only this object.
- A timeout or disconnect after streaming starts fails the request (`failed to read response body: ...`). It keeps completed events and the partial body, skips assertions and captures, and is not retried. Status retries and the OAuth `401` refresh still happen before the body is read.
- If any selected request uses `@capture`, live lines are off for the whole run, because captured values are only known afterwards.
- A secret split across two events is not matched. A credential first seen in a later response is redacted in final output but not in lines already printed.

## Downloads

`# @download <path>` saves the raw response bytes to a literal path (no templates). Relative paths resolve from the working directory; absolute paths are allowed.

- Parent directories are created and the file is replaced atomically. New files use mode `0600` on Unix; a restrictive existing mode is kept.
- Downloads may exceed 4 MiB. Assertions, captures, and credential scanning see only the first 4 MiB, decoded as text; the file holds the raw bytes. Sensitive headers are always scanned.
- JSON shows `body: ""`, `truncated: false`, and `"download":{"path","bytes"}`. Human output adds `  download: <path> (<N> bytes)`.
- A write error fails the request (exit `1`), names the path, and happens after the request was sent.
- `--dry-run` and `--replay` write no file; replay reports the metadata from the fixture.
- **The file is raw and may be sensitive. Do not print or share it.**

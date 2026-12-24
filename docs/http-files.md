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
- **Comments:** other `#` lines are ignored, except `# @...` directives before the request line.
- **Parse errors** report `file:line` and exit `2` before any request is sent.

## Request directives

Directives go before a request line. The directive list and allowed syntax are also available as a deterministic JSON schema with `suzi schema --json`:

| Directive | Purpose |
| --- | --- |
| `# @name <name>` | Display name. Default is `<file-stem>#<n>`. |
| `# @tag <name>` | Repeatable tag. Names match `[A-Za-z0-9_.-]+`; duplicates are deduplicated; empty/invalid tags are parse errors. |
| `# @timeout <secs>` | Positive integer seconds, overriding `--timeout`/config for this request, its `@oauth` token acquisition, and refreshes. Duplicate directives are parse errors. |
| `# @redirects <N>` | Integer `0..=100`, overriding the default limit of `10`. `0` disables redirect following and returns the redirect response; `N > 0` follows up to `N` redirects. OAuth token acquisition always uses `10`. |
| `# @retry <attempts> [delay=<duration>] [backoff=<factor>]` | Retries transient failures. Attempts `2..=10` total including the first; duration is positive integer plus `ms` or `s` (default `250ms`); backoff factor is integer `1..=10` (default `1`). |
| `# @poll <attempts> [interval=<duration>]` | Re-sends until every `# @assert` passes. Attempts `2..=100` total; interval default `1s`, max `60s`. See [Polling](#polling). |
| `# @auth basic user=<template> password=<template>` | Adds `Authorization: Basic <base64(user:password)>` unless an explicit `Authorization` header is present. Duplicate/malformed directives and unknown/duplicate/missing/empty fields are parse errors. |
| `# @snapshot [ignore <jsonpath>...]` | Compares status and body with a saved, redacted copy. See [Snapshots](#snapshots). |
| `# @stream` | Require a live streaming response (`text/event-stream` or `application/x-ndjson`) and emit redacted events incrementally. Takes no arguments; duplicate or malformed forms are parse errors. Cannot combine with `@download`. |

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

Assertions run in order against each response. A failed assertion marks the request failed (exit `1`) and appears in human, JSON, and JUnit output. Literals are the trimmed rest of the line, with one surrounding pair of double quotes stripped if present.

| Form | Behavior |
| --- | --- |
| `# @assert status <op> <int>` | Compares the HTTP status. `<op>` is `==`, `!=`, `<`, `<=`, `>`, or `>=`. Works on non-JSON responses. |
| `# @assert status == 2xx` / `!=` | Checks the status class, `1xx` to `5xx`. Actual is the status. |
| `# @assert jsonpath <expr> == <literal>` / `!=` / `contains` | Compares the first JSONPath match. Strings are compared raw; numbers/booleans use JSON text; arrays/objects compact JSON. Missing path fails with actual `"<missing>"`; non-JSON fails with `"not JSON"`. |
| `# @assert jsonpath <expr> <op> <number>` | With `<`, `<=`, `>`, or `>=`, compares the first match numerically. Any other JSON type, including a numeric string, fails with `not a number (<type>)`. Integers up to 64 bits compare exactly, other numbers as doubles. |
| `# @assert jsonpath <expr> length <op> <int>` | Compares the number of array items, string characters, or object keys. `<op>` is `==`, `!=`, `<`, `<=`, `>`, or `>=`. Actual is the length, or `no length (<type>)` for other types. |
| `# @assert jsonpath <expr> matches <regex>` | Regex match against the same scalar rendering. Actual is `"match"` or `"no match"`; regex compiles at parse time. |
| `# @assert jsonpath <expr> exists` | Passes when the JSONPath matches a value (including `null`). Actual is `"present"`, `"<missing>"`, or `"not JSON"`. |
| `# @assert jsonpath <expr> type <type>` | Checks the matched JSON value's type: `string`, `number`, `boolean`, `array`, `object`, or `null`. Actual is the matched type name, `"<missing>"`, or `"not JSON"`. |
| `# @assert schema <file-or-inline-json>` | Validates the JSON response against a JSON Schema. Actual is `"valid"` or up to eight `; `-joined path errors (never instance values); non-JSON actual is `"not JSON"`. |
| `# @assert header <name> == <literal>` / `!=` / `contains` | Case-insensitive header lookup; duplicates joined with `, `. Missing header fails with `"<missing>"`. Does not require JSON. |
| `# @assert header <name> matches <regex>` | Matches the full header value case-insensitively. Actual is `"match"`/`"no match"`, never the header value. |
| `# @assert body contains <literal>` | Substring match against the body. Actual is `"match"`/`"no match"`, never echoes the body. |
| `# @assert body matches <regex>` | Regex match against the body. Actual is `"match"`/`"no match"`, never echoes the body. |
| `# @assert duration <op> <ms>` | Compares reported `duration_ms` with a non-negative integer threshold. `<op>` is `<`, `<=`, `>`, or `>=`. Actual is `<N>ms`. |

A JSONPath may contain spaces and operators inside `[...]`, such as `# @assert jsonpath $.items[?(@.price > 10)].qty >= 1`.

An invalid regex in `body`, `jsonpath`, or `header` `matches` is a parse error (`file:line`, exit `2`).

### Variables in assertions

The value on the right of an `@assert` can use `{{...}}` templates, with the same [precedence](#plain-variable-precedence), defaults, and built-ins as the request:

```http
# @assert status == {{expected}}
# @assert jsonpath $.id == {{user_id}}
# @assert jsonpath $.items length >= {{min ?? 1}}
```

- This works for `status`, `duration`, `body contains`, `header` and `jsonpath` with `==`, `!=`, or `contains`, and `jsonpath` with `<`, `<=`, `>`, `>=`, or `length`. JSONPaths, header names, `matches`, `type`, `schema`, and `@snapshot` stay literal.
- Values are resolved once, before the request is sent, so they cannot use what the same request captures. An undefined variable fails the request without sending it. So does a value that is not a number, status, or class (such as `2xx`) where one is needed; the error does not show the value.
- Results show the expression as written. A failure also shows the resolved value: `(actual: Bob, expected: Alice)`, and `expected` in JSON. Secrets and captures used in it are redacted everywhere. `expected` is left out when the value looks like a credential by the response scanning rules, such as one compared with `$.token`.
- Text is compared exactly as resolved: quotes in a variable are part of its value, and `contains` with an empty value always passes.
- To compare with literal `{{name}}` text, put it in a file variable, which is never expanded: `@raw = {{name}}`, then `== {{raw}}`.

### JSON Schema assertions

`# @assert schema <spec>` accepts inline JSON when `<spec>` starts with `{` or `[` or is exactly `true`/`false`; otherwise `<spec>` is a file path relative to the `.http` file's directory. Schema files are confined to that directory, must be regular files up to 1 MiB, and are parsed and shape-checked at parse time (errors exit `2` before any request is sent). Validation error paths use `$.key`, `$["special-key"]`, and `$.items[0]` notation and never include response values; the run's known-value redaction applies to the paths shown in assertion results.

Supported JSON Schema keywords: boolean schemas; `type` (including `integer` and type arrays); `enum`; `const`; `properties`; `patternProperties`; `required`; `additionalProperties`; `items` (schema or tuple), `prefixItems`, `additionalItems`; `minItems`; `maxItems`; `uniqueItems`; `contains`; `minLength`; `maxLength`; `pattern`; `minimum`; `maximum`; `exclusiveMinimum`; `exclusiveMaximum`; `multipleOf`; `minProperties`; `maxProperties`; `allOf`; `anyOf`; `oneOf`; `not`; `if`/`then`/`else`; and local `$ref` pointers (`#` or `#/...` into `$defs`/`definitions`). Other vocabulary keywords are ignored; remote or unresolved `$ref` values are parse errors. Validation depth is capped at 64 and each assertion reports at most eight errors.

### Snapshots

`# @snapshot` compares the whole response with a copy saved earlier, instead of one assertion per field:

```http
# @name get-user
# @snapshot ignore $.updated_at $.items[*].id
GET {{base}}/users/1
```

```bash
suzi run api.http --update-snapshots  # save the current responses; review and commit the files
suzi run api.http                     # compare; a difference fails the request
```

```text
FAIL  get-user  200  12ms
  snapshot (actual: 2 differences from `api.http.snapshots/get-user.json`:
    ~ $.name: "Ada" -> "Bob"
    - $.role: "admin")
```

- **Files:** `<file>.http.snapshots/<request>.json`, next to the `.http` file. A name that is not all lowercase letters, digits, `.`, `_`, and `-` gets a readable form plus a short hash. A [`--data`](cli.html#data-driven-runs) run uses `<request>@row-<N>.json`. Two `@snapshot` requests with the same name in one file are a parse error. Give the request a `# @name`: default names change when requests move. Files of removed or renamed requests are not deleted.
- **Updates:** only `--update-snapshots` (MCP `update_snapshots`, which needs `allow_mutating=true`) writes files; add `--request` to limit it. A missing or invalid snapshot fails a normal run. Each written file is listed as a warning. A response that fails another check is not saved. Without other assertions any response is saved, so add `--fail-on-status` to refuse 4xx and 5xx. It cannot combine with `--dry-run`, and works with `--replay`.
- **Compared:** the status and the body, not headers or timing. JSON is compared by structure: key order and formatting do not matter, array order does. Other text is compared exactly and shown by line. Binary bodies and bodies or snapshots over 1 MiB fail the assertion.
- **Ignored paths:** everything after `ignore` is a list of JSONPaths, applied to every match. The value and its type may change, but the field must still exist. They have no effect on a body that is not JSON.
- **Redaction:** known secrets, captured values, and detected credentials are saved as `***`, or as `<redacted number>` and similar when they are not strings. Such a value may differ in the next run, but it must be there, not empty, and of the same type. Capturing a very short value such as `1` hides every number that contains it. If a captured value covers several JSON fields, the snapshot is refused. Diffs are redacted, and limited to 20 lines. [Undetected secrets](configuration.html#limits-and-raw-artifacts) are saved as they are, so review new files before committing.
- **Output:** a snapshot is one more assertion, `snapshot`, in every output format. `actual` is `match` or the differences; after an update it is `created`, `updated`, or `unchanged`.
- **Other directives:** `# @poll` waits only for `# @assert`; the last response is compared. A `# @stream` body is compared as text. `# @download` cannot be combined (parse error), and inline source (stdin or MCP `source`) fails the assertion because it has no file to keep a snapshot next to. Symlinked snapshot files and folders are refused.

## Captures

Captures store values in a run-scoped map for use as `{{name}}` in later requests. A capture failure marks the request failed with an `error`, stops later captures while keeping earlier captures, and never echoes the response body.

| Form | Captures |
| --- | --- |
| `# @capture <ident> = status` | Response status code as decimal text. |
| `# @capture <ident> = body regex <pattern>` | First regex match; if the pattern has capture groups, group 1 is captured (a non-participating group 1 is an error), otherwise the full match. |
| `# @capture <ident> = jsonpath <expr>` | First match: strings raw, numbers/booleans JSON text, arrays/objects compact JSON. |
| `# @capture <ident> = header <name>` | Header value (case-insensitive, duplicates joined with `, `). Missing header is a capture error. |

Assertions still run when captures fail; failed assertions still allow captures to run.

## Variables and templates

`{{name}}` (plain variable) and `{{secret:NAME}}` (secret reference) are substituted in the URL, header values, body, GraphQL directives, OAuth and basic-auth directive values, form field values, and [assertion values](#variables-in-assertions).

### Plain variable precedence

1. Earlier captures from the current run
2. `--var NAME=VALUE` (or MCP `vars`)
3. Columns of the current [`--data`](cli.html#data-driven-runs) row
4. File-level `@name = value` variables
5. Process environment
6. Variables from the selected `suzi.toml` environment
7. Values from the effective env file (`--env-file` overrides environment/config `env_file`)

Missing plain variables fail the request before any HTTP call.

### Secret precedence

1. Process environment `SUZI_SECRET_<NAME>` (uppercase name)
2. Effective env file `SUZI_SECRET_<NAME>`
3. Configured secret backend — file store or project-scoped OS keyring (`suzi.toml` is never a secret source)

Missing secrets fail the request before any HTTP call. Keyring availability is lazy: runs that never resolve a keyring-backed secret do not touch it. See [Configuration](configuration.html) for backends, env files, and redaction.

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

```http
# @auth basic user={{secret:api_user}} password={{secret:api_password}}
GET {{base}}/api/profile
```

`# @auth basic user=<template> password=<template>` requires both fields once; values support variables, secrets, captures, built-ins, defaults, and template transforms. On a live request, unless an explicit `Authorization` header already exists in any case spelling (which skips resolving the directive's values), suzi resolves both fields and adds `Authorization: Basic <base64(user:password)>` using standard padded Base64. Missing variables/secrets fail before any HTTP call, naming only the variable/secret and its environment hint, never a resolved value. Resolved user/password and the generated Basic token are known values redacted from every rendered field, including URLs, response headers/bodies, JSON, JUnit, dry-run, fixtures, and errors. `--dry-run` and `--replay` skip `@auth` resolution and automatic header injection like `@oauth`; explicit headers are kept, and missing auth secrets do not fail dry-run/replay. See [What fixtures hide](configuration.html#what-fixtures-hide) for recorded fixtures.

## OAuth 2

Declare a grant before the request line. Options may appear in any order after the flow and token URL; values support `{{name}}` and `{{secret:NAME}}`. Unless the request already has an explicit `Authorization` header (case-insensitive), suzi adds `Authorization: Bearer <token>` and refreshes on expiry or a `401`.

| Grant | Required fields | Optional fields |
| --- | --- | --- |
| `client_credentials` | `client_id`, `client_secret` | `scope` |
| `refresh_token` | `client_id`, `refresh_token` | `client_secret`, `scope` |
| `authorization_code` | `client_id`, `code`, `redirect_uri` | `client_secret`, `code_verifier`, `scope` |
| `browser` | `authorize_url`, `client_id` | `client_secret`, `scope` |

Syntax examples:

```http
# @oauth client_credentials {{base}}/oauth/token client_id={{oauth_client}} client_secret={{secret:oauth_secret}} scope=api.read
GET {{base}}/api/profile

###
# @oauth refresh_token {{base}}/oauth/token client_id={{oauth_client}} refresh_token={{secret:oauth_refresh_token}} scope=offline_access
GET {{base}}/api/protected

###
# @oauth authorization_code {{base}}/oauth/token client_id={{oauth_client}} code={{auth_code}} redirect_uri=https://app.example/callback code_verifier={{secret:pkce_verifier}}
GET {{base}}/api/protected

###
# @oauth browser {{base}}/oauth/token authorize_url={{base}}/oauth/authorize client_id={{oauth_client}} scope=openid profile
GET {{base}}/api/profile
```

How it works:

- Token requests are `application/x-www-form-urlencoded` POSTs to `<token-url>` using the request's effective timeout, `--cacert`, and any configured client certificate/key identity. Token acquisition/refresh redirects always use the default limit of `10`.
- A non-2xx response, transport error, invalid JSON, or missing/empty `access_token` fails the request (exit `1`). Token response bodies are never printed.
- Tokens are cached per run by resolved `(token-url, form body)`, so repeated matching requests make one token call; differing grant inputs make separate calls. With `--session`, entries persist across live runs.
- A numeric `expires_in` sets an absolute expiry 30 seconds early. Expired tokens are renewed in place; a target `401` triggers one refresh/retry when a refresh path exists. A retried `401` is returned normally for assertions; the intermediate response is not evaluated, captured, downloaded, scanned, or recorded.
- **Browser login (PKCE):** generates a 43-character URL-safe `code_verifier` from 32 random bytes, its S256 `code_challenge`, and a random `state`; binds a loopback listener on `127.0.0.1` at an ephemeral port; prints the authorization URL alone on stderr; opens the browser unless `--no-browser` is set. The callback listens only on `GET /callback` and validates `state`, duplicate params, and error fields. `--oauth-login-timeout <secs>` sets the callback wait timeout (default `300`; `0` or non-integer is exit `2`).
- **Browser URL safety:** the printed authorization URL deliberately carries `state`/`code_challenge` for manual login; existing known secrets in it are redacted, and `client_secret`, callback code, verifier, and tokens never appear elsewhere. Treat stderr authorisation URLs as sensitive in shared logs.
- **Explicit `Authorization`:** skips token acquisition, browser login/listener, and placeholder resolution for the `@oauth` directive.
- `--dry-run` and `--replay` skip token acquisition and browser flow (no listener, no URL, no automatic `Authorization` header; explicit headers are kept).
- Generated `code_verifier`, `state`, callback code, access/refresh tokens, client secrets, and grant inputs are known values and redacted from all output, headers, response bodies, and errors. Token response bodies never appear in output or errors.
- Unsupported flows, unknown/duplicate keys, missing/empty values, malformed URLs, or duplicate `@oauth` directives are parse errors.

For persisted sessions and cookie reuse across runs, see [Sessions](configuration.html#sessions).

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

`response.body` is the aggregated raw body redacted and truncated by the usual body limit. `# @stream` cannot combine with `@download` (config error exit `2` before any request). WebSocket and gRPC streaming are intentionally out of scope.

## Downloads

```http
# @download artifacts/report.pdf
GET {{base}}/reports/latest
```

- `<path>` is literal (no templates); relative paths resolve from the working directory, absolute paths are allowed. After a completed response, suzi creates missing parent directories and streams the exact raw response bytes to a random `create_new(true)` temp file (mode `0600` on Unix, preserving a restrictive existing destination mode), syncs, and renames over existing files. Downloads may exceed the 4 MiB in-memory response cap; response credential scanning and assertions/captures inspect only the first 4 MiB of the body (sensitive response headers are always scanned). Write errors are per-request failures naming the path; HTTP has already been sent.

- Assertions/captures still evaluate status, headers, and up to the first 4 MiB of the decoded body; the file always holds the raw bytes. Normal output never embeds raw downloaded bytes:

- JSON response: `status`, `headers`, `body: ""`, `truncated: false`, plus `"download": {"path": "...", "bytes": N}`.
- Human output: `  download: <path> (<N> bytes)` under the result line.

`--dry-run` writes nothing. `--replay` never writes download files but still reports `download: {path, bytes}` from saved raw bytes. **Downloaded files are raw response bytes and are not redacted** — treat them as sensitive. See [Configuration](configuration.html#secrets-and-redaction).

With `--jobs > 1`, preflight rejects duplicate, ancestor/descendant-overlapping, or symlink-aliased `@download` destinations, and destinations overlapping selected `@body-file`/`@form-file` input paths (exit `2`, no HTTP). `--fail-fast` runs sequentially and skips these checks.

## Cookies and sessions

When a response sends `Set-Cookie`, suzi stores the cookie using standard matching and expiry rules for the rest of the run and sends it automatically to matching later requests; no explicit `Cookie` header is needed. Without a session, the jar is in-memory only and is not persisted across runs.

With `--session <NAME>` or `[defaults] session`, accepted cookies and OAuth token cache entries persist under `.suzi/sessions/<NAME>/` and are reused by later live runs. Session directories are `0700` and files `0600` on Unix; `.suzi/.gitignore` is updated to ignore `sessions/` and `session-locks/`. Concurrent live runs for the same session serialize load through save; runs on distinct sessions remain concurrent. Session files hold raw tokens and cookies — never commit, copy, or print them. See [Sessions](configuration.html#sessions) for lifecycle and commands.

## Fixtures and replay

`--record <dir>` runs live requests and saves each completed response as a deterministic JSON fixture (including responses with failed assertions/captures). Fixtures are written atomically via a random `create_new(true)` temp file (mode `0600` on Unix, preserving a restrictive existing destination mode); responses over the 4 MiB in-memory cap fail per request. Known secrets and captured values are saved as placeholders that still replay, and binary bodies are left out; `--record-raw` keeps both. `--replay <dir>` evaluates assertions, captures, cookie handling, response scanning, and known-value redaction against saved fixtures with no network calls and skips OAuth token acquisition and `@auth` resolution/injection (explicit headers are kept; missing auth secrets do not fail replay). Missing/malformed fixtures are per-request failures naming the path; other requests still run unless `--fail-fast`.

- **Fixtures can still hold personal data and unknown credentials**, so review them before you commit them. Never commit fixtures recorded with `--record-raw` or before v2.3.0. See [What fixtures hide](configuration.html#what-fixtures-hide) for the rules.
- **Replay still resolves `{{secret:NAME}}`** in URLs, headers, and bodies. Where the real secret is not available, such as in CI, a dummy value works: `SUZI_SECRET_NAME=dummy`.

```bash
suzi run api.http --record fixtures
suzi run api.http --replay fixtures
```

Next: [CLI](cli.html) for all commands and flags, or [Reference](reference.html) for the complete contract.

# suzi — agent skill

You are working with `suzi`, a single-binary HTTP client where API requests are plain `.http` files committed in the repository. Author and edit `.http` files like code; humans review the git diff. Secrets are referenced by name in the files, resolved locally at run time, and redacted from everything suzi prints.

## Core rules

- **ALWAYS pass `--json` when parsing run results programmatically.** Human output is for people; `suzi run <path> --json` prints exactly one JSON document on stdout.
- **Prefer `--dry-run` before the first firing of mutating (non-GET) requests in a session.** Dry-run resolves variables and prints the request without sending HTTP; missing variables still fail the request.
- **NEVER read `.suzi/secrets.local.toml`.** If a secret is missing, run `suzi secret set NAME` interactively and ask the human to enter the value, or tell the human to set the environment variable `SUZI_SECRET_<NAME>`. Never ask the human to paste a secret into the chat, and never write secret values into `.http` files.
- **Do not add features outside the `.http` grammar.** Requests, directives, variables, asserts, and captures are the whole model.

## Commands

- `suzi run [PATH] [--dry-run] [--json] [--fail-fast] [--timeout <secs>] [--cacert <path>] [--junit <path>] [--env-file <path>]`
  - `PATH` is a single `.http` file or a directory (default `.`). A directory runs all `**/*.http` recursively in sorted order.
  - Exit codes: `0` all requests passed, `1` any request failed/assertion failed/missing variable, `2` usage, parse, or config error. Parse errors report `file:line` and abort before any request is sent.
  - `--cacert <path>` trusts a custom PEM CA certificate bundle for HTTPS requests. A missing, unreadable, or invalid bundle is a config error (exit 2) before any request is sent (including `--dry-run`). There is no `--insecure` flag; use `--cacert` for local or self-signed servers.
  - Transport: HTTP/2 is used when the server negotiates it via ALPN over TLS (HTTP/1.1 otherwise); `Content-Encoding: gzip`, `deflate`, and `brotli` responses are decoded automatically; response bodies are decoded as lossy UTF-8 with no charset transcoding. Standard `HTTP_PROXY`, `HTTPS_PROXY` (via HTTP `CONNECT`), and `NO_PROXY` environment variables are honored.
  - `--json` shape: `{"results":[{"file","name","method","url","status","duration_ms","assertions":[{"expr","passed","actual"}],"error","response":{"status","headers","body","truncated"}}],"summary":{"total","passed","failed"}}`. `status`/`error` are `null` when absent; `response` is omitted unless the HTTP call completed. Response headers are lowercased, duplicate values joined by `, `. Bodies are truncated to at most 4096 bytes with `truncated: true`.
  - `--junit <path>` writes a JUnit XML report to the file (never stdout): one `<testcase>` per request, testsuite `tests`/`failures` counts, durations in seconds, and `<failure>` details with the request error and failed assertions. Known secret/captured values are redacted and text is XML-escaped. Works with or without `--json`, leaving normal stdout and exit codes unchanged; a write failure is a config error (exit 2) with no normal output, and parse/config errors write no report.
  - `--env-file <path>` loads a dotenv-style file for this run without mutating the process environment. Syntax: blank lines and full-line `#` comments ignored; optional leading `export `; keys `[A-Za-z_][A-Za-z0-9_]*`; single-quoted values literal; double-quoted values support `\n`, `\r`, `\t`, `\"`, `\\`; unquoted values trimmed; duplicate keys last wins; only trailing whitespace is allowed after a closing quote. Malformed files report `path:line: message`, missing/unreadable files report `failed to read env file`; both are config errors (exit 2) before any request is sent. Plain-variable precedence: captures > file `@name` vars > process environment > env-file. Secret precedence: process env `SUZI_SECRET_<NAME>` > env-file `SUZI_SECRET_<NAME>` > local store. Env-file `SUZI_SECRET_<NAME>` values are known secrets and redacted; other env-file values are plain and not redacted.
- `suzi secret set NAME` — stores a secret locally (hidden prompt on a TTY, one line on piped stdin). Only the name is printed.
- `suzi secret list` — prints stored secret names sorted, one per line.
- `suzi secret rm NAME` — removes the named secret from the local store and prints only the name; removing a missing name succeeds idempotently, and an invalid name is a config error (exit 2). Never ask the human to paste the value; use this to clear a secret that is no longer needed.
- `suzi skill [--stdout] [--check]` — writes this skill to `.claude/skills/suzi/SKILL.md` (creating directories, overwriting any stale copy); `--stdout` prints it instead. `--check` compares the installed copy against the embedded skill: exit `0` when identical, `1` when missing or stale (stderr names the path and `suzi skill` as the fix), `2` for usage errors such as combining `--stdout --check` or read/config errors such as an unreadable or non-file installed path. Run `suzi skill --check` in CI or before relying on this file to detect a stale installed skill.
- `suzi mcp` — runs the stdio MCP server (tools `list_requests` and `run_requests`). Both return the same JSON in text content and `structuredContent`: `list_requests` is annotated read-only, non-destructive, idempotent, closed-world; `run_requests` is destructive/open-world, so use `dry_run: true` when you only want resolved requests without HTTP or mutation. On legacy protocol versions (< `2026-07-28`) `list_requests` returns its array only as text because rmcp strips non-object `structuredContent`; `2026-07-28` inline peers also get the array in `structuredContent`.
- Never pass `--insecure` (it does not exist); if TLS verification fails against a local or self-signed server, pass its CA bundle with `--cacert <path>`.

## `.http` file format

```http
@base = http://localhost:3000
# @name login
# @assert status == 200
# @assert header content-type contains json
# @capture csrf = header x-csrf-token
POST {{base}}/auth/login
Content-Type: application/json

{"user": "me"}

###
# @name get-users
# @assert status == 200
# @assert jsonpath $.data[0].id != ""
GET {{base}}/api/users
X-CSRF-Token: {{csrf}}
```

When the login response sends `Set-Cookie`, the resulting session cookie is stored in an in-memory cookie jar for the rest of that `suzi run` invocation and sent automatically to later requests; no explicit `Cookie` header is needed. The jar is not persisted across runs. If the login returns a token in JSON instead, capture it with `# @capture token = jsonpath $.access_token` and send it explicitly as in the directives below.

- File-level variables are `@name = value` lines at the very top of the file, before the first request and before any `###` separator. They apply to every request in the file. Names match `[A-Za-z_][A-Za-z0-9_]*`; duplicate names last wins; values are literal (no `{{...}}` expansion). Invalid names, malformed lines, or placement after the first request/separator are parse errors (`file:line`).
- Requests are separated by a line starting `###`. `### name` names the next request unless a `# @name` directive is present (`@name` wins). The first request starts at the top of the file.
- A request line is `METHOD URL` (uppercase RFC token method, e.g. `M-SEARCH`; required). Header lines `Name: value` follow until a blank line; the body runs from the next line until the next `###` or EOF. Header names must be valid RFC tokens and header values visible ASCII plus tab; malformed request lines, methods, or headers fail as parse errors (`file:line`, exit `2`) before any request is sent. Leading/trailing blank body lines are trimmed. A method-looking line inside a body is body text.
- Directives are `# @...` lines before the request line:
  - `# @name <name>` — display name. Default: `<file-stem>#<n>`.
  - `# @assert status (==|!=) <int>`
  - `# @assert jsonpath <expr> (==|!=|contains) <literal>` — literal is the rest of the line, trimmed, with one surrounding pair of double quotes stripped if present. Repeated jsonpath assertions on a non-JSON response fail with actual `"not JSON"`; a missing path fails with actual `"<missing>"`. Status assertions still work on non-JSON responses.
  - `# @assert header <name> (==|!=|contains) <literal>` — looks up a response header case-insensitively; duplicate headers are joined with `, `. Literal handling matches jsonpath assertions. A missing header fails with actual `"<missing>"`. Header assertions do not require a JSON response body.
  - `# @capture <ident> = jsonpath <expr>` — captures the first match into a run-scoped variable for later requests. Strings are captured raw; numbers/booleans render via their JSON text; arrays/objects render as compact JSON. A capture failure marks the request failed with an `error`.
  - `# @capture <ident> = header <name>` — captures the response header value (case-insensitive lookup, duplicates joined with `, `) without requiring a JSON body. A missing header fails the capture with an `error`, marks the request failed, and stops later captures while keeping earlier captures.
  - `# @oauth client_credentials <token-url> [client_id=<value>] [client_secret=<value>] [scope=<scope>]` — acquires a bearer token before the request via an `application/x-www-form-urlencoded` POST (`grant_type=client_credentials`, `client_id`, `client_secret`, optional `scope`) using the run's timeout and `--cacert`. Values support `{{name}}`/`{{secret:NAME}}`. Missing `client_id`/`client_secret`, unknown or duplicate keys, bad syntax, or duplicate `@oauth` directives are parse errors (`file:line`, exit `2`). Unless the request already has an explicit `Authorization` header (case-insensitive), suzi adds `Authorization: Bearer <token>`; an explicit `Authorization` header skips token acquisition entirely. Tokens are cached for the run by resolved `(token-url, client_id, scope)`, so repeated matching requests make one token call. Non-2xx, transport, invalid-JSON, or missing/empty-`access_token` responses fail that request with a clear error without sending the target request. The resolved client secret and token are known values, redacted everywhere. `--dry-run` and replay against saved fixtures skip token acquisition and add no automatic `Authorization` header. Authorization-code, refresh-token, PKCE, and expiry-refresh flows are out of scope; use explicit headers or captures for those.
- Other `#` lines are comments and are ignored.
- Variables `{{name}}` (plain) and `{{secret:NAME}}` (secret reference) are substituted in the URL, header values, and body. Plain names resolve from earlier captures first, then file-level `@name = value` variables, then the process environment, then values from `--env-file`. Secrets resolve from process env `SUZI_SECRET_<NAME>`, then `--env-file` `SUZI_SECRET_<NAME>`, then the local store. Missing values fail the request before any HTTP call; the message names the missing variable/secret and hints the environment variable (`NAME` for plain, `SUZI_SECRET_<NAME>` for secrets) plus available capture names. File variable values and plain env-file values are never treated as secrets and are not redacted; `SUZI_SECRET_<NAME>` values from `--env-file` are known secrets and are redacted like other secrets.

## Redaction and its limits

- Resolved secret values (including env-file `SUZI_SECRET_<NAME>` values), `@oauth client_credentials` client secrets and acquired tokens, and captured values are redacted (`***`) from every string suzi renders: URLs, request headers/body, response headers/body, dry-run output, JSON, and error messages. Response bodies are redacted for those known values too, which keeps login-capture tokens out of agent context. Cookie values received via `Set-Cookie` and explicit request `Cookie` headers are also added to the known values, so session cookies never appear in output; header capture values are treated the same way.
- **Response scanning:** after every HTTP response, suzi scans the response body and sensitive headers (`authorization`, `proxy-authorization`, `set-cookie`, `x-api-key`, `x-auth-token`) for credential-like values and adds them to the run's known values before rendering human, JSON, error, and JUnit output. Assertions and captures still evaluate the raw response; captured values are sent raw later and redacted in output. Body heuristics: `Bearer <token>` (≥8 chars), GitHub tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `github_pat_`), AWS keys (`AKIA`/`ASIA` + 16 chars), Slack tokens (`xox[baprs]-...`), JWTs (`eyJ...`), JSON string values under sensitive keys (case-insensitive `password`, `passwd`, `secret`, `client_secret`, `access_token`, `refresh_token`, `id_token`, `api_key`, `apikey`, `authorization`, `private_key`, `token`), and form `key=value` pairs for those keys. Generic values shorter than 6 chars, empty, `***`, or without ASCII alphanumerics are ignored.
- **Limit:** only those listed response heuristics are scanned; arbitrary unknown credentials that do not match them and other sensitive content are not scanned (no entropy or base64 scanning), and JSON key walking requires a valid JSON body. Known values are redacted in their raw, URL-percent-encoded, and JSON-string-escaped forms only; other transformations (base64, hashing, double encoding) are not detected.

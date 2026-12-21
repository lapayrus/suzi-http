# suzi-http v2 — plan and roadmap

## Context

`suzi` is a single-binary Rust CLI for API requests stored as plain `.http` files in the user's repo. v1 shipped the CLI, embedded agent skill, thin MCP server, loopback UI, secret-by-name resolution with broad redaction, OAuth 2 grants, GraphQL, env files, JUnit, record/replay fixtures, response credential scanning, and transport parity.

Baseline at the start of v2: `master` at `342316d`, 194 tests passing (115 unit + 79 integration), all 26 roadmap items Done, all issues #1–#58 closed.

**v2 theme:** turn a capable hardened CLI into an ergonomic, scriptable, production-safe HTTP workflow that agents and humans can share daily.

**North star:** a team can keep real API workflows in plain `.http` files, select the right subset/environment from CI or an agent, exercise auth/session and file/binary payloads without manual glue, and never leak a secret in suzi output.

## What hurts today

| Pain point | Gap in v1 | v2 answer |
| --- | --- | --- |
| Projects repeat flags and hand-roll environment switching | Only `--env-file`, `--timeout`, `--cacert`; no shared project defaults or named environments | V2-01 config + named environments |
| Running a suite always runs everything | No tags, request-name filter, or CLI listing | V2-02 selection, tags, `suzi list` |
| Assertions miss real failures | Only status/jsonpath/header `==`/`!=`/`contains`; no regex, body, or latency checks | V2-03 richer assertions |
| Text responses cannot feed tokens/IDs | Captures only jsonpath/header | V2-04 status + body-regex captures |
| Dynamic tests cannot generate IDs/timestamps/defaults | No built-ins, no variable fallback | V2-05 dynamic variables + defaults |
| Async/flaky APIs and slow endpoints | Global timeout only; no retries | V2-06 `@retry` + per-request `@timeout` |
| Real uploads are string-only | No file-backed or multipart request bodies | V2-07 file/multipart bodies |
| Downloads corrupt binary data | Response bodies read as lossy UTF-8; no file save | V2-08 `@download` + byte fixtures |
| Private/local APIs and redirect control | CLI CA only, no mTLS; fixed redirect limit 10 | V2-09 mTLS + per-request redirects |
| Browser OAuth requires manual code copying | Authorization-code grant needs externally supplied code/verifier | V2-10 browser PKCE login |
| Tokens expire mid-run | Cached tokens never refreshed | V2-11 expiry/401 auto-refresh |
| Every run starts logged out | Cookies/tokens in-memory only, not persisted | V2-12 opt-in sessions |
| Agents/UI cannot target subsets or environments | MCP/UI only glob/all + dry-run | V2-13 MCP controls, V2-14 UI controls |
| Agent output is too fixed | Body always capped at 4096; human output never shows successful response details | V2-15 body limit + verbose |
| Secrets live in a plaintext local file | No OS keyring option | V2-16 keyring backend |
| Shell/release ergonomics missing | No completions, no CI/release workflow | V2-17 completions, V2-18 CI/release |

## Principles and compatibility

- Stay a single binary; requests stay plain `.http` files in git; no cloud, sync, daemon, or app-managed workspace/IDs.
- No `--insecure`; trust is configured with `--cacert` / client certificates.
- **Additive by default:** existing CLI flags, `.http` syntax, exit codes, JSON shape fields, fixture format, and redaction behavior must remain compatible. New JSON fields are additive.
- **Secrets stay by name:** no secret values in `.http` files, `suzi.toml`, or output. Env vars and env files keep highest precedence. Docs/skill must update with every grammar/flag change.
- New dependencies only when clearly justified (e.g. `clap_complete`, `keyring`, a small randomness/getrandom source for PKCE/state); prefer existing crates/std.
- Errors before network remain `exit 2` for usage/parse/config; per-request failures remain `exit 1`; `0` only when every run request passed.
- Raw secret-bearing artifacts (fixtures, downloads, persisted sessions) are opt-in and documented; local sessions/fixtures get private permissions/gitignore where practical.

## Roadmap at a glance

All 18 tasks are planned for milestone `v2` and tracked in the existing `suzi-http roadmap` project (project #3). Suggested execution order is P0 → P1 → P2, respecting dependencies shown.

| ID | Title | Priority | Phase | Labels | Depends on |
| --- | --- | --- | --- | --- | --- |
| V2-01 | `feat: add project config and named environments` | P0 | Interop | `enhancement`, `priority: p0`, `area: cli`, `area: runner`, `area: parser`, `area: documentation` | — |
| V2-02 | `feat: add request selection, tags, and suzi list` | P0 | Interop | `enhancement`, `priority: p0`, `area: parser`, `area: cli`, `area: runner`, `area: documentation` | — |
| V2-03 | `feat: add body, regex, and duration assertions` | P0 | CI | `enhancement`, `priority: p0`, `area: parser`, `area: runner`, `area: output` | — |
| V2-04 | `feat: capture status and body regex matches` | P1 | CI | `enhancement`, `priority: p1`, `area: parser`, `area: runner` | — |
| V2-05 | `feat: add dynamic built-in variables and defaults` | P1 | Interop | `enhancement`, `priority: p1`, `area: parser`, `area: runner`, `area: secrets` | — |
| V2-06 | `feat: add @retry and per-request @timeout directives` | P1 | Transport | `enhancement`, `priority: p1`, `area: parser`, `area: runner`, `area: http` | — |
| V2-07 | `feat: support file-backed and multipart request bodies` | P1 | Transport | `enhancement`, `priority: p1`, `area: parser`, `area: runner`, `area: http` | — |
| V2-08 | `feat: add @download for binary response files` | P2 | Transport | `enhancement`, `priority: p2`, `area: parser`, `area: runner`, `area: output`, `area: http` | V2-07 (byte body model) |
| V2-09 | `feat: add mTLS client certificates and per-request redirect controls` | P1 | Transport | `enhancement`, `priority: p1`, `area: cli`, `area: parser`, `area: runner`, `area: http` | V2-01 (config keys) |
| V2-10 | `feat: add browser OAuth authorization-code login with PKCE` | P1 | Auth | `enhancement`, `security`, `priority: p1`, `area: parser`, `area: runner`, `area: cli`, `area: secrets` | — |
| V2-11 | `feat: refresh OAuth tokens automatically on expiry or 401` | P1 | Auth | `enhancement`, `security`, `priority: p1`, `area: runner`, `area: secrets`, `area: http` | — |
| V2-12 | `feat: persist cookies and OAuth sessions across runs opt-in` | P2 | Auth | `enhancement`, `security`, `priority: p2`, `area: cli`, `area: runner`, `area: secrets`, `area: http` | V2-01, V2-11 |
| V2-13 | `feat: extend MCP tools with selection, tags, environments, and run options` | P1 | Agent | `enhancement`, `priority: p1`, `area: mcp`, `area: runner`, `area: cli` | V2-01, V2-02 |
| V2-14 | `feat: add request selection and environment controls to the browser UI` | P2 | Agent | `enhancement`, `priority: p2`, `area: cli`, `area: output` | V2-01, V2-02 |
| V2-15 | `feat: add verbose human output and configurable body limits` | P2 | CI | `enhancement`, `priority: p2`, `area: cli`, `area: output` | V2-01 (config key) |
| V2-16 | `feat: add keyring-backed secret storage` | P2 | Hardening | `enhancement`, `security`, `priority: p2`, `area: secrets`, `area: cli`, `area: runner` | V2-01 |
| V2-17 | `feat: add shell completions subcommand` | P2 | Agent | `enhancement`, `priority: p2`, `area: cli`, `area: documentation` | — |
| V2-18 | `ci: add cross-platform check and v2 release workflow` | P1 | CI | `chore`, `testing`, `priority: p1`, `area: cli`, `area: output` | — |

## Issue drafts (exact texts for GitHub approval)

Create an umbrella issue `v2 plan: suzi-http`, then the 18 issues below, all attached to milestone `v2` and project #3. Issue bodies below are exact drafts.

### Umbrella issue

Title: `v2 plan: suzi-http`

Body:

````markdown
# suzi-http v2 plan

Canonical contract: [SUZI_HTTP_V2_PLAN.md](https://github.com/lapayrus/suzi-http/blob/master/SUZI_HTTP_V2_PLAN.md).

Theme: turn the hardened v1 CLI into an ergonomic, scriptable, production-safe HTTP workflow that agents and humans can share daily.

Roadmap: V2-01 … V2-18 tracked in the `suzi-http roadmap` project under milestone `v2`. Existing v1 contracts, syntax, flags, exit codes, and redaction behavior remain compatible; new behavior is additive.
````

### V2-01

Title: `feat: add project config and named environments`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Add an opt-in `suzi.toml` project config and named environment selection without changing behavior when no config file exists.

- Load `suzi.toml` from the working directory by default; `--config <PATH>` overrides it. A missing implicit config is fine; an explicit missing path, unreadable file, or malformed config is a config error (exit 2) before any request.
- Schema (unknown keys are config errors):
  ```toml
  [defaults]
  timeout_secs = 30
  env_file = ".env.local"
  cacert = "ca.pem"

  [environments.dev]
  env_file = ".env.dev"
  base_url = "http://localhost:3000"

  [environments.prod]
  env_file = ".env.prod"
  base_url = "https://api.example.com"
  ```
- Add `suzi run --env <NAME>` to select `[environments.<NAME>]`; unknown `--env` is a config error (exit 2) before any request.
- Effective settings precedence: CLI flags > selected environment > `[defaults]` > built-in defaults. `--env-file`, `--timeout`, and `--cacert` keep their existing meaning and override config.
- All keys in an environment table except `env_file` are plain variables available to `{{name}}` templates. They are never secrets and never redacted (same as file `@name` variables). `SUZI_SECRET_*` places in env files remain the only secret source; document that `suzi.toml` must never contain secret values.
- Plain-variable precedence remains: captures > file `@name` vars > process env > selected environment variables > env-file/config env file. Secret precedence remains: process env `SUZI_SECRET_<NAME>` > env-file `SUZI_SECRET_<NAME>` > local store.
- Relative `env_file` and `cacert` paths resolve from the directory containing the config file; when no config is used, existing cwd-relative behavior is unchanged. Secret store root remains the working directory.
- `--dry-run` and `--replay` keep existing behavior and still honor config settings where applicable; config errors abort before any request or network call.
- Update README and `src/skill/skill.md`; add unit and integration tests for precedence, unknown/malformed config, relative paths, no-config compatibility, and secret redaction.
````

### V2-02

Title: `feat: add request selection, tags, and suzi list`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Let users and CI run only the relevant requests and list what exists without sending traffic.

- Parser: add repeatable `# @tag <name>` per request; valid tag is `[A-Za-z0-9_.-]+`, repeated tags are deduplicated, invalid/empty tags are parse errors (`file:line`, exit 2). Requests carry their tags in parser output.
- `suzi run` selection flags:
  - `--tag <TAG>` repeatable: match requests having any listed tag.
  - `--request <NAME>` repeatable: match requests whose name equals any listed name.
  - When both flags are supplied, a request must match at least one tag AND at least one name.
  - Selection is applied after all files parse; parse errors still abort everything before network.
  - If no requests match the selection, return a config error (exit 2) naming the filters, before any HTTP call.
  - Selection does not auto-run capture dependencies; running a later request without its earlier capture behaves like the current missing-variable failure.
  - Record/replay duplicate-key validation applies to the selected requests; only selected responses are recorded/replayed.
- Add `suzi list [PATH] [--tag <TAG>] [--request <NAME>] [--json]`: parse files and print matching requests without resolving variables or sending HTTP.
  - JSON shape is an array of `{file,name,method,url,tags}`; URL masking matches MCP/UI (`{{secret:NAME}}` becomes `***`, plain placeholders stay literal).
  - Human output prints one line per request: `<file>  <name>  <METHOD>  <url>` followed by `  tags=<comma-joined>` when tags exist.
  - `suzi list` exits 0 even when no request matches; parse/config errors exit 2.
- Do not change default `suzi run` behavior when no selection flags are passed.
- Update README/skill; test tags parsing, selection combinations, no-match run error, list JSON/human/masking, fixture selection, and backwards compatibility.
````

### V2-03

Title: `feat: add body, regex, and duration assertions`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Extend assertion syntax for real API checks while keeping existing status/jsonpath/header assertions unchanged.

- Add `# @assert body contains <literal>` using the existing literal rule (rest trimmed, one surrounding pair of double quotes stripped).
- Add `# @assert body matches <regex>`; compile the regex at parse time and return a parse error (`file:line`, exit 2) on invalid regex.
- Add `matches` as a supported operator for `jsonpath` and `header` assertions:
  - `# @assert jsonpath <expr> matches <regex>` matches the same scalar rendering used by jsonpath comparisons.
  - `# @assert header <name> matches <regex>` matches the full case-insensitive response header value (duplicate headers joined by `, ` as today).
  - Regexes compile at parse time; invalid regex is a parse error.
- Add duration assertions `# @assert duration <op> <ms>` where `<op>` is `<`, `<=`, `>`, or `>=` and `<ms>` is a non-negative integer. Compare against the request's reported `duration_ms` (target request elapsed time; when V2-06 retries land, elapsed time includes attempts and retry delays, excluding OAuth token acquisition).
- Failed regex/body assertions report actual `"no match"` (never echo response bodies or large header values); failed duration assertions report actual `<N>ms`. Existing assertions keep their actual values.
- Assertions render in human, JSON, and JUnit output with existing redaction and XML escaping; failed body/regex assertions mark the request failed (exit 1) as today.
- Update README/skill and add parser/unit/integration tests for every new form, parse errors, failures, redaction, duration thresholds, and unchanged old assertions.
````

### V2-04

Title: `feat: capture status and body regex matches`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Allow captures from non-JSON responses and response status without ad-hoc JSON wrappers.

- Add `# @capture <ident> = status` capturing the response status code as decimal text.
- Add `# @capture <ident> = body regex <pattern>`:
  - Compile the regex at parse time; invalid regex is a parse error (`file:line`, exit 2).
  - Capture the first match; when the pattern contains capture groups, capture group 1 (a non-participating group is a capture error); otherwise capture the full match.
  - No match is a capture error that marks the request failed (`error`) and stops later captures for that request while keeping earlier captures; failure text must not echo the response body.
- Keep existing `jsonpath` and `header` captures, ordering, overwrite behavior, and stop-on-first-capture-error semantics.
- Every captured value is added to known values and redacted in raw, URL-percent-encoded, JSON-escaped, and Base64 forms, and is sent raw in later requests exactly like existing captures.
- Update README/skill; test status/body-regex captures, group selection, missing group/match, invalid regex parse errors, chaining, and redaction.
````

### V2-05

Title: `feat: add dynamic built-in variables and defaults`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Support common dynamic values and safe fallbacks in templates without adding JavaScript-like scripting.

- Built-in variables resolve in URLs, header values, bodies, and directives where `{{name}}` works today:
  - `{{$uuid}}` — lowercase hyphenated UUID v4.
  - `{{$timestamp}}` — Unix epoch seconds as decimal text.
  - `{{$isoTimestamp}}` — UTC RFC 3339 timestamp `YYYY-MM-DDTHH:MM:SSZ`.
  - `{{$randomInt <min> <max>}}` — inclusive integer range; bounds are non-negative decimal integers with `min <= max`.
- Repeated identical built-in expressions in one request resolve to the same value (for example, the same `$uuid` in URL and body); the next request gets fresh values. Different expressions resolve independently.
- Unknown `$name`, malformed built-ins, or invalid random bounds fail the request before any HTTP call (exit 1) with an error naming the expression, consistent with existing variable-resolution failures.
- Add plain-variable defaults `{{name ?? <fallback>}}` (spaces around `??` optional): use trimmed literal fallback only when `name` is unavailable from captures/file/process/config/env-file. Fallback cannot contain nested templates; empty fallback is allowed. `{{secret:NAME}}` does not accept defaults and errors as a missing/unsupported secret template.
- Built-in values are not automatically known secrets and are not redacted unless captured; defaults behave like plain variables. Dry-run shows generated/resolved values as with normal variables.
- Update README/skill; test UUID/timestamp/range formats, same-request caching, fresh next request, precedence with defaults, malformed expressions, and secret behavior.
````

### V2-06

Title: `feat: add @retry and per-request @timeout directives`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Give flaky or slow requests bounded retries and per-request timeouts.

- Add `# @timeout <secs>` per request: positive integer; overrides `--timeout`/config for target request execution and its `@oauth` token acquisition for that request. Duplicate directives are parse errors; dry-run/replay do not make network calls.
- Add `# @retry <attempts>` with optional `delay=<duration>` and `backoff=<factor>`:
  - `<attempts>` is total attempts including the first, range 2..=10; duplicate directive is a parse error.
  - `<duration>` is a positive integer with `ms` or `s` suffix (for example `250ms`, `2s`); default `250ms`.
  - `<factor>` is an integer 1..=10; default `1` (constant delay). Delay before attempt N is `delay * factor^(N-2)`, capped at 60 seconds; no jitter.
  - Retry only on transport errors and HTTP statuses `429`, `500`, `502`, `503`, and `504`. Other statuses are final immediately.
  - Reuse the same resolved request and OAuth token across attempts. Intermediate responses are not evaluated for assertions/captures, not written to fixtures, and not rendered; only the final attempt produces the result (response, capture/assert evaluation, fixture, and redaction scanning).
  - If all attempts end in transport errors, the request fails with an error naming attempt count and the last redacted error. If the final attempt returns a retryable HTTP status, return that response normally for assertion evaluation.
  - `duration_ms` includes all target attempts and delays; success/failure exit semantics are unchanged.
- Dry-run, replay, and record behavior: dry-run/replay perform no retries; record stores only the final target response.
- Invalid directives are parse errors (`file:line`, exit 2). Update README/skill; test retry counts/status eligibility, delay/backoff parsing, exhausted transport errors, timeout override, no retries on 400, fixtures, and redaction.
````

### V2-07

Title: `feat: support file-backed and multipart request bodies`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Support real file uploads without embedding binary payloads in `.http` files.

- Add per-request directive `# @body-file <PATH>`:
  - `<PATH>` is a relative path resolved from the `.http` file's directory; absolute paths, empty paths, and escaping above the request directory are parse errors.
  - The request body is the exact raw file bytes. A literal body plus `@body-file` is a parse error; duplicate directives are parse errors.
  - If no explicit `Content-Type` header exists, add `Content-Type: application/octet-stream`.
  - Missing, unreadable, or non-file paths are per-request failures before HTTP (exit 1) naming the path; no network call is made for that request.
- Add repeatable multipart directives:
  - `# @form-field <name>=<value>` — value supports `{{name}}`/`{{secret:NAME}}`; split on first `=`; field values are UTF-8 text.
  - `# @form-file <name>=<path>` — `<path>` uses the same relative, confined path rules as `@body-file`; file is sent raw with filename set to its basename (sanitized to `[A-Za-z0-9._-]`, fallback `file`).
  - Field names must be valid tokens; duplicate field names are allowed. `@body-file` is mutually exclusive with form directives; literal body text with form directives is a parse error. At least one form directive is required when using form directives.
  - Build a standards-compliant `multipart/form-data` body using CRLF boundaries and a boundary that cannot collide with part content. Suzi sets/overrides `Content-Type: multipart/form-data; boundary=<boundary>` for these requests.
- File contents are never printed in output. Dry-run human output shows placeholders: `@body-file <path> (<N> bytes)` and for forms the resolved/redacted field values plus `@form-file <name>=<path> (<N> bytes)`; JSON output shape does not expose request body. Replay evaluates saved responses without reading body files; dry-run reads them to validate/report size/errors.
- Resolved field secrets remain known/redacted as today. Update README/skill; test raw bytes with binary/NUL data, relative path resolution independent of cwd, multipart parsing on a local test server, missing file errors with zero HTTP, directive conflicts, dry-run placeholders, and redaction.
````

### V2-08

Title: `feat: add @download for binary response files`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Let a request save its exact response bytes to a file instead of corrupting binary data through lossy UTF-8 text handling.

- Add per-request directive `# @download <PATH>`:
  - `<PATH>` is a literal path (no templates); empty path or duplicate directive is a parse error. Resolve relative paths from the working directory.
  - Save exact response bytes atomically: write a temp file in the destination directory, then rename; create missing parent directories. Write/rename errors are per-request failures (exit 1) naming the path after the HTTP response completed.
- When `@download` is present, response output must not embed raw binary bytes:
  - JSON response keeps `status`, `headers`, `body: ""`, `truncated: false`, and adds `"download": {"path": "<display path>", "bytes": <N>}`.
  - Human output reports the saved path and byte count on the result line/detail; JUnit remains pass/fail based.
  - Assertions/captures still evaluate status, headers, and the lossy UTF-8 text view used for other requests where applicable.
- Fixture format extension: add optional `body_base64` (base64 of raw response bytes). When present, its bytes are authoritative and `body` may be empty; legacy fixtures without it keep working. Record stores raw bytes for `@download` requests (and can use the same field for any non-UTF-8/binary response); replay decodes it. Replay/dry-run do not write downloaded files; replay still reports the saved `download` metadata from bytes that would be written.
- Downloads are raw and may contain sensitive data; document this and keep them out of normal output/redaction expectations (normal output redacts paths/metadata as known values). Update README/skill; test exact binary bytes with NUL/invalid UTF-8, overwrite atomicity, parent creation, JSON shape, fixture base64 roundtrip, replay no-write behavior, and write errors.
````

### V2-09

Title: `feat: add mTLS client certificates and per-request redirect controls`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Support private APIs with client certificates and per-request redirect behavior.

- Add CLI `--client-cert <PEM>` and `--client-key <PEM>` (both required together) and config `[defaults] client_cert` / `client_key`. Paths resolve like other config paths.
- Validate readable, non-empty, valid PEM certificate-chain + private key identity before any request; missing pair, unreadable, or invalid input is a config error (exit 2) naming the path, never printing key contents. Replay skips loading like `--cacert`; dry-run still validates config inputs.
- Build the reqwest client with the client identity for all live requests, including OAuth token calls. Do not add any TLS verification disable option.
- Add per-request `# @redirects <N>` where `N` is an integer 0..=100: override the default 10 redirect limit for that target request; `0` returns the redirect response without following. Duplicate/invalid directives are parse errors (`file:line`, exit 2). OAuth token acquisition keeps the default redirect policy.
- Update README/skill (including supported PEM key constraints from rustls/reqwest); add integration tests using local TLS server with generated client/server certs, missing/malformed cert config exit 2 zero HTTP, redirect chain behaviors for `0`, `1`, and default, and config-file values.
````

### V2-10

Title: `feat: add browser OAuth authorization-code login with PKCE`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Remove manual authorization-code/PKCE copying from local OAuth logins while keeping headless use possible.

- Add `# @oauth browser <token-url> authorize_url=<url> client_id=<value> [client_secret=<value>] [scope=<scope>]` using the same option syntax as existing OAuth flows. `authorize_url` and `client_id` are required; values support `{{name}}`/`{{secret:NAME}}`; unknown/duplicate keys, missing required keys, malformed URLs, or duplicate `@oauth` directives are parse errors (`file:line`, exit 2). A request with explicit `Authorization` still skips OAuth entirely.
- Login flow:
  - Generate a 43-char URL-safe `code_verifier` from cryptographic randomness, S256 `code_challenge`, and a random `state` (at least 16 bytes, URL-safe).
  - Bind a loopback HTTP listener on `127.0.0.1` ephemeral port; redirect URI is `http://127.0.0.1:<port>/callback`.
  - Build authorize URL with existing query params preserved plus `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `state`, and optional `scope`.
  - Print the authorization URL to stderr (redacted; `client_secret` never appears) and try to open the default browser (`xdg-open`, `open`, or `cmd /C start`). Add CLI `--no-browser` to print and wait without opening, and `--oauth-login-timeout <secs>` (default 300, must be >0) for the callback wait.
  - Callback accepts only GET `/callback`; validates `state`; returns plain-text success/failure page with no external resources and no secrets; OAuth `error`/`error_description`, missing code/state, wrong state, or timeout fail the request (exit 1) and prevent target send. Listener stops after success/failure.
  - Exchange code at `<token-url>` via the existing authorization-code form including `code_verifier` and `redirect_uri`; add Bearer unless explicit Authorization; cache tokens per run using existing cache rules.
- Add generated `code_verifier`, `state`, `code`, acquired tokens, and any returned `refresh_token` as known/redacted values; token response bodies never enter output/errors. Dry-run/replay skip the flow and listener; record saves only the final target response.
- Add small crypto-random/base64 dependency only if needed; update README/skill; integration-test local authorize+token servers via `--no-browser`: successful state/PKCE exchange, error/wrong-state/missing-code/timeout failures, explicit Authorization skip, token response redaction, dry-run/replay skip.
````

### V2-11

Title: `feat: refresh OAuth tokens automatically on expiry or 401`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Keep long runs and multi-request workflows authenticated without manual re-acquisition.

- Extend cached OAuth token state with absolute expiry computed from token response `expires_in` seconds minus a 30-second safety skew, plus the latest `refresh_token` returned by the token endpoint and the resolved token URL/grant inputs. Token cache key remains the existing resolved `(token_url, form body)`; refresh updates the cached value/metadata in place so later matching requests reuse the refreshed token.
- Before sending an OAuth-protected request, if cached expiry is known and already past/near expiry:
  - `client_credentials`: request a new token with the same grant.
  - `refresh_token` and `authorization_code`/`browser`: if a refresh token is available (latest returned or originally configured), POST a `refresh_token` grant using latest refresh token plus the original client id/client secret/scope as applicable. Rotation: if the refresh response returns a new `refresh_token`, update cache; otherwise keep the old one.
  - If refresh is impossible or fails, mark the request failed before target send with a redacted error (no token response body).
- On a target response with status 401 and OAuth active (no explicit Authorization): refresh once (when a refresh path exists) and retry the target request once with the new Bearer token. Never loop more than one refresh/retry per request; if the retried response is still 401, return that response normally for assertion evaluation. If refresh fails, mark the request failed. Client-credentials flows may reacquire; flows without any refresh token do not retry and return the 401 response.
- Token acquisition/refresh responses are never output; acquired/refreshed access tokens, refresh tokens, and client secrets remain known/redacted values. Existing per-run cache reuse, dry-run/replay skip, and record-only-target-response behavior stay intact.
- Update README/skill; test expiry pre-refresh (`expires_in` numeric), 401 one-retry behavior and call counts, refresh-token rotation, no retry for explicit Authorization or no-refresh-token flow, refresh failure exit 1, and redaction.
````

### V2-12

Title: `feat: persist cookies and OAuth sessions across runs opt-in`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Let repeated CLI/agent runs reuse login state when the user explicitly opts in, without persisting by default.

- Add `--session <NAME>` for `suzi run` and config `[defaults] session = "name"` (CLI overrides config). Names must match `[A-Za-z0-9_.-]+`; invalid names are config errors (exit 2).
- Session location: `<root>/.suzi/sessions/<name>/` (directory mode 0700 on Unix; files 0600). When sessions are used, create/append `sessions/` to `.suzi/.gitignore` so it is ignored by git. Never follow symlinks for session files; load/save atomically via temp+rename.
- Persist:
  - OAuth token cache entries (access token, expiry metadata, refresh token where present) keyed opaquely by resolved token URL + grant form (do not store raw client_secret/refresh_token in the cache key) so later runs skip reacquiring valid tokens and can refresh with persisted refresh tokens.
  - Cookies accepted from `Set-Cookie` responses using standard cookie matching/expiry rules so later runs reuse sessions; cookie values remain known/redacted in output.
- Live runs with a session load session state before any request; missing session is empty; malformed/corrupt session data is a config error (exit 2) before any request. Save updated state after the live run finishes (even if some requests/assertions failed, stopping at `--fail-fast`); save/write failure is a config error (exit 2) like fixture writes. Dry-run and replay do not read or write session state.
- Add `suzi session list` (names only, sorted) and `suzi session rm <NAME>` (idempotent on missing; invalid name exit 2; never prints contents). Config `secrets`/session errors use exit 2.
- Session files contain raw tokens and cookies; document that they are sensitive and local-only, and keep them out of output/commands. Update README/skill; test cookie reuse across separate runs, OAuth token reuse across runs and refresh from persisted state, corrupt session config error, Unix permissions/gitignore, list/rm, replay/dry-run no side effects, and redaction.
````

### V2-13

Title: `feat: extend MCP tools with selection, tags, environments, and run options`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Give MCP clients the same targeting and environment controls as the CLI while preserving existing no-argument behavior.

- `list_requests` gains optional fields: `tags?: string[]` (OR; empty/omitted means no tag filter) and `request?: string[]` (exact request names, OR); when both are present a request must match both filters. Existing `pattern?` remains. Response entries become `{file,name,method,url,tags}` with `tags: []` by default; secret masking stays unchanged.
- `run_requests` gains optional fields: `tags?: string[]`, `request?: string[]`, `env?: string` (named environment from `suzi.toml`), `config?: string` (explicit config path), `fail_fast?: bool` (default false). Existing `pattern?` and `dry_run?` remain; omitted optional fields preserve current behavior.
- Config/selection validation errors (missing/malformed config, unknown env, invalid argument types, no matching requests) return a tool error without running requests. Completed runs return the same JSON document as `suzi run --json`, including existing redaction and summary.
- Tool annotations, structuredContent/text content behavior, protocol compatibility, and secret redaction remain unchanged; update README/skill with the expanded tool schemas and examples.
- Add unit/integration tests for no-argument compatibility, tag/name filtering, `env` + config, `fail_fast`, validation errors, tags shape, and secret masking.
````

### V2-14

Title: `feat: add request selection and environment controls to the browser UI`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Expose tags, filtering, and named environments in the local browser UI without changing its loopback-only security model.

- `GET /api/requests` entries include `tags` (same shape as MCP list); add `GET /api/environments` returning `{"environments": ["dev", "prod"]}` from the project config (sorted names; empty array when no config; config errors return 400 JSON).
- `POST /api/run` JSON body accepts optional fields: `dry_run?: bool`, `tags?: string[]`, `request?: string[]`, `env?: string`; omitted/empty preserves existing behavior and unknown JSON fields stay ignored (existing behavior). Reject wrong types, unknown env, or no-match selection with 400 `{"error":"..."}` without running. Completed runs still return 200 with the JSON run document even when requests fail.
- UI: show tags and support text/tag filtering plus Run/Dry-run buttons for the filtered selection or individual request, and an environment selector populated from `/api/environments` (default option plus named envs). Keep embedded self-contained inline HTML/CSS/JS, no external resources, `textContent` rendering, and existing Host/Origin/Content-Type checks; no CORS/auth added.
- Keep `/api/requests` secret placeholder masking and `/api/run` redaction unchanged. Update README/skill; test route validation, selection/env behavior, HTML self-contained safety, and redaction.
````

### V2-15

Title: `feat: add verbose human output and configurable body limits`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Make output useful for humans reviewing successful calls and for agents that need full or tightly bounded bodies.

- Add `suzi run --body-limit <BYTES|full>` and config `[defaults] body_limit` (CLI overrides config); default remains 4096 bytes. `full` disables truncation; non-negative integer limits bytes; invalid values are usage/config errors (exit 2) before running.
- Apply limit to JSON `response.body` and human verbose output; truncate on UTF-8 char boundaries as today and set `truncated: true` iff bytes were removed (`full` always false). Existing default JSON output stays byte-for-byte compatible for bodies under limit.
- Add `suzi run --verbose` (human output only; accepted but no effect with `--json`): after each completed request line, print indented redacted response status, headers (lowercased map), and response body subject to body-limit; failed assertion details still appear; dry-run keeps current dry-run rendering; exit codes unchanged. JUnit unchanged.
- Update README/skill; unit/integration tests for default behavior, limit 0/limit boundary/multi-byte UTF-8, `full`, verbose redaction and headers/body, invalid config/flag, and JSON compatibility.
````

### V2-16

Title: `feat: add keyring-backed secret storage`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Let users store secrets in the OS credential store instead of a plaintext local TOML file.

- Add config `[secrets] backend = "file" | "keyring"` default `"file"`; `suzi.toml` discovery follows V2-01. In keyring mode, `secret set/list/rm` and run-time secret resolution use the OS keyring scoped to the current project root (isolated per project) and do not read/write `.suzi/secrets.local.toml`.
- Precedence is unchanged: process env `SUZI_SECRET_<NAME>` > env-file `SUZI_SECRET_<NAME>` > configured backend value. Runs with no secret references must not require keyring availability; resolving a secret or running secret commands when the backend is unavailable is a config error (exit 2) with a clear redacted message.
- `secret set`/`list`/`rm` behavior stays compatible (tty/stdin input, names-only output, idempotent rm, invalid names exit 2); keyring failures never print secret values. In keyring mode do not create the plaintext secrets file.
- Use the `keyring` crate with cross-platform features compatible with V2-18 CI; keep a project-scoped name index in the keyring (or an equivalent private metadata mechanism) so `secret list` works without scanning unrelated credentials.
- Update README/skill with setup/headless Linux caveats and backend selection; tests use keyring's mock credential builder/isolated service so CI needs no OS keyring, covering set/get/list/rm, precedence, lazy availability for no-secret runs, and redaction.
````

### V2-17

Title: `feat: add shell completions subcommand`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Make `suzi` ergonomic in interactive shells.

- Add `suzi completions <SHELL>` where shell is one of `bash`, `zsh`, `fish`, `powershell`, `elvish` (case-insensitive or exact; document). Print the generated completion script to stdout and exit 0; missing/unknown shell is a clap usage error (exit 2). Never write files or touch the network.
- Use `clap_complete` generated from the existing clap command definition so future flags/subcommands stay in sync; add the dependency if needed.
- Update README/skill with install snippets (bash/zsh/fish); tests for generated scripts containing `suzi`, subcommands, and key flags, and usage errors.
````

### V2-18

Title: `ci: add cross-platform check and v2 release workflow`

Body:

````markdown
Part of the v2 plan — SUZI_HTTP_V2_PLAN.md.

Add CI, formatting/lint gates, and reproducible release artifacts for the v2 release.

- Add `.github/workflows/ci.yml` for pushes and pull requests: Linux, macOS, and Windows matrix on stable Rust with cargo caching; run formatting check, clippy with warnings denied, and `cargo test --locked` (tests remain offline and deterministic). Normalize repository formatting and resolve clippy baseline issues as part of this task so gates can be enabled.
- Add `.github/workflows/release.yml` triggered by `v*` tags (and workflow_dispatch for dry checkout): build optimized release binaries for Linux x86_64 (gnu; musl if practical), macOS x86_64 + aarch64, and Windows x86_64 using the existing rustls base (no OpenSSL); package archives with binary, README, and license; generate `SHA256SUMS`; create a GitHub Release with assets and generated notes using `GITHUB_TOKEN` with minimal `contents: write` permission.
- Prepare release version metadata: bump `Cargo.toml`/lock version to `2.0.0` (and ensure `suzi --version` reports it) as part of the release task or document the exact release step; update README install instructions for downloaded binaries.
- No package-manager publishing (Homebrew/AUR/crates.io) or code signing in this issue; record those as future work if desired.
- Verify workflow YAML syntax/local `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --locked`; document manual tag workflow check.
````

## GitHub rollout (only after explicit OK)

Per repo rule, exact issue/milestone/project text above needs explicit approval before posting or editing GitHub. On approval:

1. Create milestone **`v2`** with description: `v2 plan: ergonomics, real payloads, auth/session lifecycle, agent interfaces, and release automation.`
2. Reuse project #3 **`suzi-http roadmap`** (`PVT_kwHOEbvIFc4BwfWt`), not a new project. Update its description to:

   ```markdown
   # suzi-http roadmap

   Canonical v1 contract: [SUZI_HTTP_PLAN.md](https://github.com/lapayrus/suzi-http/blob/master/SUZI_HTTP_PLAN.md).
   Canonical v2 plan: [SUZI_HTTP_V2_PLAN.md](https://github.com/lapayrus/suzi-http/blob/master/SUZI_HTTP_V2_PLAN.md).

   - **v0.1.1 / v1.1**: completed hardening and agentic-first maturity work.
   - **v2**: ergonomics, real payloads, auth/session lifecycle, agent interfaces, and release automation.

   Items are grouped by Phase: Interop, Transport, Auth, Agent, CI, Hardening. Priority: P0 = v2 blocker, P1 = v2 required, P2 = v2 polish.
   ```

3. Create umbrella issue `v2 plan: suzi-http`, attach milestone `v2`, add to project; create V2-01 … V2-18 in table order with exact bodies/labels, milestone `v2`, add to project; set Status `Todo`, Phase/Priority from the table; link child issues under the umbrella as sub-issues.
4. Commit/push this plan file to `master` (or via docs PR) so issue links resolve.
5. Implement sequentially using the established workflow: branch-only subagent implementation, main agent reviews/fixes (max 3 review rounds per issue), opens/merges PRs, adds newly discovered issues to the roadmap, and works all v2 items.

## Verification and release definition of done

- All 18 v2 issues closed and merged to `master`; existing 194 tests remain passing and each issue adds unit/integration coverage for its contract and edge cases.
- `cargo test --offline`, `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings` (once V2-18 lands), and `suzi skill --check` pass locally/CI.
- README and `src/skill/skill.md` match every shipped flag/directive/output shape.
- Manual smoke on a local server covers: config/env selection, tag selection/list, new assertions/captures, retries/timeouts, multipart/body-file/download, mTLS/redirects, browser PKCE with `--no-browser`, token refresh, sessions, MCP/UI selection, verbose/body-limit, keyring mock/real, completions, and release build.
- Security review confirms no secret values in human/JSON/JUnit/error output; session/fixture protections and docs are explicit.

## Deferred ideas (not in v2.0)

- Response charset transcoding beyond lossy UTF-8.
- JSON Schema assertions.
- Encrypted fixtures / shareable mock-server mode.
- Parallel job execution across independent files.
- `@poll` assertion-loop helper.
- curl/OpenAPI import.
- Homebrew/AUR/crates.io publishing and binary signing.
- UI authentication (UI remains loopback-only).

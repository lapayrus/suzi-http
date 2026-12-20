# suzi-http v1 — plan

## Context

Build `suzi` (crate `suzi-http`): a single-binary Rust CLI where API requests live as plain `.http` files committed in the user's repo. Coding agents author and edit them like code; humans review git diffs. Core contract: **secrets are referenced by name only, resolve locally at run time, and are redacted from everything suzi prints** — an agent can work against authenticated APIs without a token entering its context. v1 surface: CLI + embedded agent skill + thin MCP server. Success bar: replaces the user's curl/Postman daily habit within a month. No GUI, no cloud, no daemon, no app-managed workspace/IDs (that is Yaak's model — do not copy it). Greenfield: repo `/home/lapayrus/Work/Personal/suzi-http` contains only an initialized `.git` (branch `master`, no commits). Toolchain verified: cargo/rustc 1.100.1.

## File format (contract — implement exactly)

`.http` files, VS Code REST Client syntax plus suzi directives:

```http
# @name login
# @capture token = jsonpath $.access_token
POST {{base_url}}/auth/login
Content-Type: application/json

{"user": "me"}

###
# @name get-users
# @assert status == 200
# @assert jsonpath $.data[0].id != ""
GET {{base_url}}/api/users
Authorization: Bearer {{token}}
```

- Requests separated by a line starting `###` (`###` alone, or `### name` sets the next request's name unless `# @name` also present; `@name` wins). First request starts at file top.
- Request = request line `METHOD SP URL` (uppercase method, required), then header lines `Name: value` until a blank line, then body lines until the next `###` or EOF. Leading/trailing blank body lines trimmed. Only `###`/EOF terminates a body — a `METHOD`-looking line inside a body is body text.
- Directives (lines starting `# @`), per request, before the request line:
  - `# @name <ident>` — display name (default: `<file-stem>#<n>` where n is 1-based request index in file).
  - `# @assert status (==|!=) <int>` and `# @assert jsonpath <expr> (==|!=|contains) <literal>` (literal = rest of line, trimmed; one pair of surrounding double quotes stripped if present). Multiple allowed.
  - `# @capture <ident> = jsonpath <expr>` — captures first match (scalar rendered raw; number/bool via `to_string`; array/object compact JSON) into run-scoped vars. Multiple allowed.
- All other `#` lines are comments, ignored.
- Variables: `{{name}}` (plain) and `{{secret:NAME}}` (secret ref). Applied to URL, header values, body. Parse error → exit 2 with `file:line`.
- Secret values and captured values are BOTH redacted (`***`) from every string suzi renders (URL, headers, body, dry-run, JSON output, error messages). Response bodies are NOT scanned in v1 (document this limit in the skill).

## Variable resolution order (deterministic)

1. Captured values from earlier requests in the same `suzi run` invocation.
2. Process environment (`std::env::var`).
3. Error: request fails before any HTTP call, message lists the missing name and available captures/env hints. Never send a partially substituted request.

## Secrets (`secrets.rs`)

- Store: `<root>/.suzi/secrets.local.toml`, `[secrets]` table, `NAME = "value"`. Root = cwd.
- On any `suzi` command that needs the store: missing file = empty store (no error). If `.suzi/.gitignore` missing, create it containing one line `secrets.local.toml` (git honors nested gitignore).
- Precedence per name: env var `SUZI_SECRET_<NAME>` (uppercase) > store value > missing.
- `suzi secret set NAME`: hidden prompt via `rpassword` when stdin is a TTY; otherwise read one line from stdin and trim the trailing newline. Overwrites existing silently. Only the name is printed, never the value.
- `suzi secret list`: names only, one per line.

## Runner (`run.rs`)

- `suzi run <path>`: single `.http` file, or directory → all `**/*.http` sorted by path, requests in file order, sequential. No `.http` files found in a directory → exit 2. Parse error anywhere → exit 2, no requests sent.
- Per request: resolve vars → fire with `reqwest::blocking` (rustls, default 10 redirects, timeout default 30 s, `--timeout <secs>` override) → evaluate `@assert`s in order → evaluate `@capture`s (captures happen even if an assert failed? NO: asserts fail the request; captures only from successful status parsing — capture regardless of assert outcome, because login requests may assert on something else; failed HTTP connection = no captures).
- Default: continue past failures, print each result; `--fail-fast` stops at first failure. Exit code: 0 all passed, 1 any request failed/assert violated, 2 usage/parse/config error.
- `--dry-run`: no HTTP call; per request print method, URL, headers, body — all redacted. Respects the same var resolution (missing vars reported, exit 1 for that request).
- `--json`: output is one JSON document, top level:
  `{"results":[{"file","name","method","url","status","duration_ms","assertions":[{"expr","passed","actual"}],"error","response":{"status","headers","body","truncated"}}],"summary":{"total","passed","failed"}}`. `response` present only on completed HTTP calls; `body` truncated to 4096 bytes with `"truncated": true`; URL/headers redacted. Without `--json`: one line per request `PASS/FAIL  <name>  <status-or-error>  <duration>ms` plus a summary line; assertion failure details indented beneath.

## CLI (`cli.rs`, clap derive)

Subcommands: `run [PATH] [--dry-run] [--json] [--fail-fast] [--timeout <secs>]`, `secret set NAME`, `secret list`, `skill [--stdout]`, `mcp`. `skill` writes the skill to `.claude/skills/suzi/SKILL.md` (creating dirs); `--stdout` prints it. Unknown/missing args → clap usage error, exit 2.

## Agent skill (`src/skill/skill.md`, embedded)

Content outline (write it as agent instructions, not docs): what suzi is and the repo-file model; ALWAYS pass `--json` when parsing results programmatically; prefer `--dry-run` before first firing of mutating (non-GET) requests in a session; NEVER read `.suzi/secrets.local.toml` — if a secret is missing, run `suzi secret set NAME` interactively asking the human, or tell the human to set `SUZI_SECRET_<NAME>`; directive syntax reference with the login→capture→authorized-call example; redaction limits (response bodies not scanned).

## MCP server (`mcp.rs`)

Use the official Rust SDK crate `rmcp` (current stable, tokio, stdio transport). Two tools, thin wrappers over the same library calls (refactor run logic into `run.rs` public functions the CLI and MCP both call):
- `list_requests(pattern?)` → `[{file, name, method, url}]` (URL redacted), pattern = glob over file paths.
- `run_requests(pattern?, dry_run)` → the same JSON document as `suzi run --json`.
Secrets never returned by either tool.

## Architecture

Single crate, lib modules + thin `main`: `parser.rs` (→ `Vec<RequestFile>`, `Request{name, method, url_template, headers: Vec<(String,String)>, body: Option<String>, directives}`), `vars.rs` (template scan/resolve, regex `\{\{[^}]+\}\}`), `secrets.rs`, `redact.rs` (collect values once, replace everywhere), `run.rs` (HTTP exec, captures, assertions), `output.rs` (human + JSON), `cli.rs`, `skill.rs`, `mcp.rs`. Binary name `suzi`. JSON via serde; assertions on `serde_json::Value` from response body (non-JSON body → jsonpath asserts fail with "not JSON" error, status asserts still work).

## Critical files & anchors

- `src/parser.rs` — directive/`###`/body-termination grammar above; most test surface lives here.
- `src/run.rs` — shared execution core for CLI and MCP; capture + assert semantics.
- `src/redact.rs` — the product's core promise; used by output, errors, dry-run.
- `src/skill/skill.md` — the agent-facing contract; keep commands/syntax in sync with CLI.
- `Cargo.toml` — features: reqwest `blocking`,`json`,`rustls-tls` (no default-tls), so the binary stays static-friendly.

## Verification

- `cargo test` at repo root. Unit tests: parser (multi-request files, `### name`, body till EOF, directives, malformed → error with line), vars (order: capture > env; missing → error text), redaction (secret + captured value in URL/header/body/error → `***`), secret precedence (`SUZI_SECRET_X` beats store). Integration test: spawn a `std::net::TcpListener` echo server on 127.0.0.1:0 in-process (hand-rolled HTTP/1.1, no dev-dep) and cover: status assert pass/fail → exit codes; jsonpath assert; capture chain (login 200 → token captured → second request carries it, and the token value does NOT appear in run output); missing secret → request fails, zero HTTP calls fired (assert server saw nothing); `--dry-run` output contains `***` and the resolved URL; directory run summary counts.
- Edge cases the grilling named, as explicit tests: (a) secret never in output — grep run stdout/stderr for the secret value, expect absent; (b) `--json` shape has no raw secret anywhere; (c) request referencing missing secret errors before send.
- Manual smoke, exact commands:
  1. `cd /tmp && mkdir suzi-demo && cd suzi-demo && suzi skill`
  2. `printf 'tok123\n' | suzi secret set api_token`
  3. Write `demo.http`: `# @name ping` + `# @assert status == 200` + `GET http://127.0.0.1:8123/ping` + header `Authorization: Bearer {{secret:api_token}}`; serve `python -m http.server 8123` (404 expected — assert on status presence, not 200, or temporarily assert `!= 500`).
  4. `suzi run demo.http --dry-run` → shows `Authorization: Bearer ***`, never `tok123`.
  5. `suzi run demo.http --json` → exit 0, valid JSON, redacted URL.
- Redaction proof runs in CI-safe offline tests; no network needed for `cargo test`.

## Assumptions & contingencies

- Platform: Linux (user's box, Arch/omarchy); `rpassword` TTY prompt is fine.
- Crate availability: use current stable versions at execution time. **Fallback:** if `jsonpath-rust` proves awkward, implement the needed subset by hand on `serde_json::Value` (dot keys, `[n]`, wildcards — ~150 lines) rather than changing the assert grammar.
- **Fallback (pre-decided):** if `rmcp` integration friction exceeds roughly a day of work, ship v1 without the MCP server (skill + CLI already cover the daily-driver loop) and note it in the README as v1.1. Everything else must still land.
- Secret-echo risk: if a server echoes the token in a response, suzi v1 does not scan response bodies — documented limit, not a bug.
- Scope guard for the implementer: if any feature outside the grammar/commands above seems "obviously needed" (OAuth flows, environments files, GraphQL, mocking, GUI), do NOT add it — record it in the README's ideas list instead.

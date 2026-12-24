# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `# @poll <attempts> [interval=<N>ms|<N>s]` re-sends a request until every assertion passes, for async jobs and waiting for a server to start. `list --detailed --json` and `describe_requests` gain an additive `poll` field.
- `suzi run -` and `suzi list -` read `.http` source from stdin.
- `suzi run --var NAME=VALUE` overrides plain variables; only captures take precedence.
- `suzi run --watch` re-runs when `.http` files, `suzi.toml`, or the env file change.
- `suzi import curl <FILE|->` converts pasted curl commands, replacing credentials with `{{secret:NAME}}` placeholders. All import formats accept `-` for stdin.
- `suzi mock <DIR>` serves recorded fixtures on `127.0.0.1`.
- `suzi run --fail-on-status` and MCP `fail_on_status` fail 4xx/5xx responses from requests that have no assertions. Off by default.
- Responses that nothing was asserted about are marked: `"unasserted": true` in JSON, `(unasserted)` in human output, and a `<system-out>` note in JUnit. Verdicts and exit codes are unchanged.
- MCP: `run_requests` accepts inline `source` and `vars`, and the read-only `get_schema` tool returns the directive and config schema.

### Changed

- Directory discovery skips hidden folders, `node_modules`, `target`, and, inside a git repository, `.gitignore` matches. This applies to `run`, `list`, `--watch`, `suzi ui`, and the MCP default pattern. Naming a file or folder directly still works, and `--no-ignore` on `run` and `list` restores the old search.
- `--jobs N` no longer runs in batches: each worker starts the next request as soon as it is free, so one slow request no longer holds up the others.
- `--jobs N` reuses connections: each worker keeps its connections open between requests instead of opening a new one every time. Cookies are still isolated per request.
- Release builds use thin LTO, one codegen unit, and stripped symbols.

## [2.2.0] - 2026-12-24

### Added

- `suzi import <openapi|postman|har> <FILE> [--out <DIR>]` bootstraps `.http` files from OpenAPI JSON/YAML, Postman v2.1 collections, and HAR archives with `@name`, tags, headers, example bodies, status assertions, and file variables; replaces hardcoded secrets with deterministic `{{secret:NAME}}` placeholders, warns on unsupported constructs, validates generated output before writing, refuses overwrites, and supports `--error-json` (`context.command = "import"`).

- Assertion upgrades: `# @assert jsonpath <expr> exists` and `# @assert jsonpath <expr> type <string|number|boolean|array|object|null>` for presence and type checks (including null/arrays/objects), plus `# @assert schema <file-or-inline-json>` JSON Schema validation with parse-time inline/file shape checks, confined `.http`-relative schema files (1 MiB cap), path-only errors capped at eight, and known-value redaction of error paths. Existing JSONPath comparisons remain unchanged; schema/docs/skill/snapshot updated.
- Retryable responses honor `Retry-After` delta-seconds and HTTP-date values capped at 60 seconds; absent or invalid headers use exponential backoff with bounded jitter up to 20% (also capped at 60 seconds).
- Structured machine-readable errors: stable codes (`parse`, `config`, `usage`, `no_match`, `missing_var`, `transport`, plus coherent extras such as `assertion`, `capture`, `io`, `cancelled`, `internal`), global CLI opt-in `--error-json`/`--json-errors` envelope on stderr preserving default human stderr, exit codes, and successful `--json` stdout, and coded MCP tool error envelopes in both text content and `structuredContent` (successful payloads unchanged). Envelopes carry safe optional context (`command`/`tool`, `argument`, `file`, `line`, `column`, `request`, `variable`, `environment`), are redacted with known secret/captured values, never expose resolved secrets, and sanitize invalid MCP argument values.

- Discovery and inspection surfaces: `suzi env list [--json]` lists sorted environment names, `suzi config show [--json]` prints effective settings with every `env_vars` value redacted as `***`, and `--discover-config` opts into parent-directory `suzi.toml` lookup for monorepo service runs (closest config wins, stops after the nearest `.git` directory, explicit `--config` overrides, and MCP confines discovery to its server root). Read-only MCP tools `list_environments`, `list_secrets`, and `list_sessions` return names only (never values or session contents), with structured outputs and actionable malformed-config errors.
- Opt-in dependency-aware request selection: `suzi run --with-deps`, MCP `run_requests` `with_deps`, and UI `POST /api/run` `with_deps` (default off) transitively prepend earlier same-file capture producers for selected requests, preserve file order, deduplicate, fail closed with actionable errors on later-only/self/cross-file unresolved producers, and warn about added potentially mutating requests (MCP's live mutation guard still rejects them unless `allow_mutating=true`; UI surfaces redacted top-level `warnings`). Detailed metadata (`list --detailed --json`, `describe_requests`) gains additive `requires`/`provides` lists, and default selection behavior is unchanged.
- `suzi list --detailed --json` and read-only MCP tool `describe_requests` expose masked structured request metadata (including 1-based `index`, headers, body type/template, tags, assertions, captures, required/provided variables, OAuth/GraphQL/form/download directives, and `mutating`) without resolving or exposing secrets; existing `list --json`/`list_requests` output is unchanged.
- `suzi schema --json` emits a deterministic schema of `.http` directives and `suzi.toml` settings with a stable snapshot fixture.
- Secret-safe basic auth (`# @auth basic user=<template> password=<template>`) and nested template transforms (`{{base64:...}}`, `{{urlencode:...}}`, `{{json:...}}`): explicit `Authorization` headers win case-insensitively, resolved auth inputs/tokens and transform outputs derived from secrets or captures are redacted across human/JSON/JUnit/dry-run/error output, `@auth` fixtures are sanitized on record, dry-run/replay skip `@auth` like `@oauth`, schema/docs/skill updated, and tests cover construction, precedence, missing secrets, transforms, redaction, and record/replay safety.
- Comprehensive documentation site under `docs/` (GitHub Pages) covering installation, `.http` files, CLI, configuration, coding-agent integration, local UI, versions, contributing, and the full reference, built from Markdown sources in `docs-src/`.
- Opt-in parallel execution for independent requests: `suzi run --jobs <N>` and MCP `run_requests` `jobs` run statically independent requests in bounded parallel waves with isolated cookie jars and deterministic file/request output order; preflight rejects sessions, `@oauth`, `@capture`, and conflicting `@download`/`@body-file`/`@form-file` inputs, and `--fail-fast` forces sequential execution.
- Opt-in streaming responses: `--stream` auto-detects live SSE (`text/event-stream`) and NDJSON (`application/x-ndjson`) responses while `# @stream` requires streaming; incremental events are redacted and timestamped, aggregates appear in `response.stream` JSON, MCP exposes `stream=true`, completed events survive timeout/disconnect, and runs with any selected `@capture` suppress incremental output so captured values cannot leak before final rendering.

### Changed

- Serialized persisted-session runs per session name across concurrent CLI, UI, and MCP runs using a process- and cross-process-safe lock under `.suzi/session-locks/` (ignored via `.suzi/.gitignore`), keeping different sessions concurrent and keeping lock files out of `session list`.
- Hardened `suzi ui`: the startup URL now carries a per-start token required on `/` and all `/api/*` routes (`X-Suzi-Token` header or `token` query parameter), `/api/requests` includes each request's 1-based `index`, `/api/run` accepts exact `targets` (`file` + `index`) so duplicate request names across files are distinct, every response sends framing-protection headers, concurrent connections are capped at 32, and request-header reads time out after 5 seconds.

## [2.1.0] - 2026-12-22

### Added

- Agent-first `suzi install` command for installing the embedded skill and/or stdio MCP server entry into Claude Code, Codex, OpenCode, omp, Pi, Cursor, Gemini CLI, GitHub Copilot CLI, Cline, and Devin, with project/global scopes, interactive or scriptable flags, aliases, and atomic config merges that preserve existing settings.
- Portable agent skill frontmatter (`name`, `description`) and updated embedded skill guidance for `suzi install`.

### Changed

- Redesigned `suzi ui` with light/dark themes, method/tag badges, accessible labels and table headers, text/tag filtering, per-request and filtered Run/Dry-run actions, environment selection, responsive mobile cards, and a redacted JSON result panel.
- Updated README and `docs/REFERENCE.md` for the installer and UI redesign; bumped to 2.1.0.

## [2.0.0] - 2026-12-22

Initial public release.

### Added

- Single-binary `suzi` CLI for repo-native `.http` request files with request selection (`--tag`, `--request`), `list`, shell completions, and deterministic exit codes.
- Variables with captures, file variables, process environment, `suzi.toml` environments, dotenv-style `--env-file`, dynamic built-ins, and defaults.
- Assertions for status, JSONPath, headers, body regex, and duration; captures from status, JSONPath, headers, and body regex.
- File and OS keyring secret backends with environment precedence; known-value redaction across output, including URL, JSON, Base64, and percent-encoded forms; response credential scanning.
- HTTP/2, compression, system proxies, custom CA bundles, mutual TLS, redirect policies, per-request timeouts, and retry directives.
- OAuth 2 client credentials, refresh token, authorization code, and browser PKCE flows with token caching, expiry/401 refresh, and opt-in persisted sessions.
- GraphQL requests, raw body files, multipart form fields/files, and atomic downloads.
- JSON, human, and JUnit output with configurable body limits; record/replay fixtures for offline runs.
- Embedded agent skill (`suzi skill`), stdio MCP server (`suzi mcp`), and loopback-only browser UI (`suzi ui`).
- Cross-platform CI (Linux, macOS, Windows) and tag-driven release workflow producing prebuilt archives and `SHA256SUMS`.

[Unreleased]: https://github.com/lapayrus/suzi-http/compare/v2.2.0...master
[2.2.0]: https://github.com/lapayrus/suzi-http/releases/tag/v2.2.0
[2.1.0]: https://github.com/lapayrus/suzi-http/releases/tag/v2.1.0
[2.0.0]: https://github.com/lapayrus/suzi-http/releases/tag/v2.0.0

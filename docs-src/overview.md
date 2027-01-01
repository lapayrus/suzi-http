# How suzi works

Requests are text files in your repository. One binary reads them, looks up the secrets on your machine, sends them, and hides the secrets again in everything it prints.

## Why suzi

- **Requests live in git.** No workspace import/export, no account, no cloud sync. Your API workflows are plain `.http` files next to the code they test.
- **Secrets do not enter your terminal history or agent context.** A request says `{{secret:api_token}}`, never the value. `suzi` resolves it locally and replaces it with `***` in URLs, headers, bodies, errors, JSON, JUnit, and dry-run output. It also scans responses for common credential shapes.
- **Built for agents.** `suzi install` adds the embedded agent skill and/or MCP server to ten coding-agent harnesses, and `suzi mcp` exposes `list_requests`, `describe_requests`, `run_requests`, `validate`, `get_schema`, and read-only names-only `list_environments`, `list_secrets`, and `list_sessions` over stdio. `suzi run --json`, `suzi list --detailed --json`, `suzi check --json`, `suzi schema --json`, `suzi env list --json`, and `suzi config show --json` share stable machine-readable output; commands without a `--json` flag remain human-oriented.
- **Fits CI and local development.** One binary runs assertions, captures, OAuth flows, cookies, GraphQL, multipart uploads, mTLS, retries, JUnit reports, and offline fixture replay.
- **A local UI when you want one.** `suzi ui` serves a fast, light/dark, loopback-only page for browsing and running requests. There is no daemon and nothing listens beyond `127.0.0.1`.

## How it works

1. **Parse first.** All selected `.http` files are parsed before any request is sent. A parse error exits `2` with nothing on the wire.
2. **Resolve deterministically.** Plain variables prefer earlier captures, then `--var`, `--data` columns, file variables, process env, the selected environment, and env-file values. Secrets prefer process env, then env-file, then the configured backend. A missing value fails the request before any HTTP call.
3. **Execute in order.** Live requests run sequentially by default with cookies, redirects, retries, OAuth token handling, and optional persisted sessions; captures from earlier requests become available to later ones. `--jobs N` runs requests on up to N workers: each waits for the requests whose captures it uses and gets their cookies, and output keeps file/request order. `--stream` or `# @stream` emits redacted SSE/NDJSON events incrementally as they arrive.
4. **Evaluate and capture.** Assertions run in order; captures still run when assertions fail. A capture failure marks the request failed.
5. **Redact before rendering.** Known values — resolved secrets, captures, cookies, OAuth tokens, downloaded and response-scanned credentials — are replaced in URL, headers, bodies, errors, JSON, JUnit, and dry-run output. Raw, percent-encoded, JSON-escaped, HTML-escaped, hex, and Base64 variants are covered; see the [threat model](secrets.html#threat-model) for limits.
6. **Share one core.** The CLI, `suzi mcp`, and `suzi ui` call the same parsing, execution, and output pipeline, so redaction and semantics do not drift between surfaces.

## Secrets and safety

Secret values never belong in `.http` files, `suzi.toml`, git, or agent chat. Use `{{secret:NAME}}` references, `SUZI_SECRET_NAME` environment variables, or a dotenv file, and see [Secrets and redaction](secrets.html) for the backends and precedence.

**Raw artifacts are opt-in:** `# @download` files, `--record-raw` fixtures, and `--session` directories intentionally hold raw response or token data. Treat them as sensitive: do not commit, share, or print them. `--record` fixtures have [placeholders for known secrets](fixtures.html#what-fixtures-hide), but review them for personal data. Fixture and download temp files use mode `0600` on Unix (preserving restrictive existing modes), and non-download response bodies over 4 MiB fail per request. Normal human, JSON, JUnit, MCP, and UI output still applies known-value redaction. The MCP server confines matched `.http` files, run path options, config-derived paths, and `@download` destinations to its working-directory root, blocks live non-GET/`@download`/OAuth-token-exchange requests unless `allow_mutating=true`, and refuses interactive browser OAuth unless `no_browser=false` and `allow_mutating=true`.

## What you can do

| Area | Capabilities |
| --- | --- |
| Import | `suzi import <format> <FILE> [--out DIR]` (OpenAPI, Postman, HAR, curl) bootstraps `.http` files with names, variables, example bodies, and status assertions; secrets are emitted only as `{{secret:NAME}}` placeholders and unsupported constructs warn |
| Export | `suzi export curl [PATH] --request NAME` prints a request as a `curl` command for POSIX shells; secrets become shell variables, never values |
| Files and selection | Plain `.http` files, file variables, `###` separators, `# @name`, `# @tag`, `--tag`/`--request` filters, `--with-deps` dependency-aware selection, `suzi list` (including masked `--detailed --json` metadata), `suzi schema --json`, shell completions |
| Variables | Captures, `--data` rows from CSV or JSON, file variables, process environment, `suzi.toml` environments, dotenv-style `--env-file`, built-ins (`$uuid`, `$timestamp`, `$isoTimestamp`, `$randomInt`), `{{name ?? fallback}}` defaults |
| Assertions and captures | Status, JSONPath comparisons/existence/type checks, JSON Schema validation with redacted error paths, header, body regex, duration; captures from status, JSONPath, header, and body regex; sequential capture chaining; cookie jar |
| Auth | OAuth 2 `client_credentials`, `refresh_token`, `authorization_code`, and browser PKCE login; token caching, refresh on expiry or `401`; secret-safe `@auth basic`; nested template transforms (`base64`, `urlencode`, `json`); opt-in persisted sessions |
| Transport | HTTP/2 via ALPN, gzip/deflate/brotli decoding, system proxies, custom CA bundles, mutual TLS, redirect policy, per-request timeouts and retries |
| Payloads | JSON, GraphQL, raw binary `@body-file`, `multipart/form-data` fields and files, streamed private-temp `@download` responses |
| Protocols | HTTP/1.1, HTTP/2, [WebSocket](http-files.html#websocket) exchanges, and unary [gRPC](http-files.html#grpc) calls |
| Output and CI | Human output, `--json` (`--compact` for short passing results), `--verbose`, DNS/connect/headers/download timing, `--junit`, body limits, `--fail-fast`, `--fail-on-status`, structured `--error-json` envelopes, opt-in parallel requests (`--jobs N`, ordered output, captures and cookies follow dependencies), opt-in SSE/NDJSON streaming (`--stream`, `@stream`), stable exit codes (`0` pass, `1` request failure, `2` usage/config) |
| Fixtures and replay | `--record` writes private-temp response fixtures; `--replay` evaluates assertions and captures offline with no network calls |
| Secrets | File store (`0600`, gitignored), OS keyring, or trusted command backend (`[secrets.commands]` with `suzi trust`); process env and env-file overrides; redaction of raw, URL-percent-encoded, JSON-escaped, and Base64 forms; response credential scanning |
| Agent and UI surfaces | Interactive installer for 10 harnesses (skill and/or MCP), embedded skill (`suzi skill`, `suzi skill --check [--harness NAME]`), stdio MCP server (`list_requests`, `describe_requests`, `run_requests`, `validate`, `get_schema`, read-only `list_environments`, `list_secrets`, `list_sessions`), loopback-only `suzi ui` |

## How suzi compares

| | suzi | Postman | Bruno |
| --- | --- | --- | --- |
| Requests live in | `.http` files in your repository | Collections in a Postman workspace, with Git support | Collection files in your repository |
| Main interface | CLI, MCP server, agent skill, small local UI | Desktop and web app, CLI for CI | Desktop app, CLI for CI |
| Good fit when | API checks live beside the code and agents or CI run them | A team shares workspaces, docs, and mocks on one platform | You want a click-first app with files in Git |

Use `suzi` when your API workflow should run from a terminal, a CI job, or a coding agent without showing it your secrets. Use Postman or Bruno when you want a full desktop app.

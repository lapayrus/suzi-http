# suzi

[![CI](https://github.com/lapayrus/suzi-http/actions/workflows/ci.yml/badge.svg)](https://github.com/lapayrus/suzi-http/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lapayrus/suzi-http)](https://github.com/lapayrus/suzi-http/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)

**HTTP requests as code. Secrets stay secrets.**

`suzi` is a single-binary HTTP client for `.http` files committed to your repository. Humans and coding agents edit requests like code, review them in git diffs, and run them locally with one command. Secrets are referenced by name only, resolved at run time, and redacted from everything `suzi` prints.

[![Watch the demo](docs/demo-poster.png)](docs/demo.mp4)

_Watch the [demo (MP4)](docs/demo.mp4): from install to CI in eight steps and 96 seconds._

## Why suzi

- **Requests live in git.** No workspace import/export, no account, no cloud sync. Your API workflows are plain `.http` files next to the code they test.
- **Secrets do not enter your terminal history or agent context.** A request says `{{secret:api_token}}`, never the value. `suzi` resolves the value locally and replaces it with `***` in URLs, headers, bodies, errors, JSON, JUnit, and dry-run output. It also scans responses for common credential shapes.
- **Built for agents.** `suzi install` interactively adds the embedded agent skill and/or MCP server to the harnesses you choose — Claude Code, Codex, OpenCode, omp, Pi, Cursor, Gemini CLI, GitHub Copilot CLI, Cline, and Devin — and `suzi mcp` exposes `list_requests`, `describe_requests`, `run_requests`, `validate`, `get_schema`, and names-only `list_environments`, `list_secrets`, and `list_sessions` over stdio. `suzi run --json`, `suzi list --detailed --json`, `suzi check --json`, `suzi schema --json`, `suzi env list --json`, and `suzi config show --json` provide stable machine-readable output; commands without `--json` remain human-oriented.
- **Fits CI and local development.** One binary runs assertions, captures, OAuth flows, cookies, GraphQL, multipart uploads, mTLS, retries, JUnit reports, and offline fixture replay.
- **A local UI when you want one.** `suzi ui` serves a fast, minimalist, light/dark loopback-only page for browsing and running requests. There is no daemon and nothing listens beyond `127.0.0.1`.

### How it compares

| | suzi | Postman | Bruno |
| --- | --- | --- | --- |
| Requests live in | `.http` files in your repository | Collections in a Postman workspace, with Git support | Collection files in your repository |
| Main interface | CLI, MCP server, agent skill, small local UI | Desktop and web app, CLI for CI | Desktop app, CLI for CI |
| Good fit when | API checks live beside the code and agents or CI run them | A team shares workspaces, docs, and mocks on one platform | You want a click-first app with files in Git |

Use `suzi` when your API workflow should run from a terminal, a CI job, or a coding agent without showing it your secrets. Use Postman or Bruno when you want a full desktop app.

## Install

Linux and macOS:

```bash
curl --proto '=https' -fsSL https://lapayrus.github.io/suzi-http/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://lapayrus.github.io/suzi-http/install.ps1 | iex
```

The script verifies the download against the release's `SHA256SUMS` and installs to `~/.local/bin` (`%LOCALAPPDATA%\Programs\suzi` on Windows) without `sudo`. Set `SUZI_VERSION` or `SUZI_INSTALL_DIR` to change the version or directory. See [Install](https://lapayrus.github.io/suzi-http/install.html) for details.

Or use a package manager: `brew install lapayrus/tap/suzi`, or `cargo install suzi-http --locked` to build from source.

To install by hand, take an archive and `SHA256SUMS` from the [GitHub Release](https://github.com/lapayrus/suzi-http/releases/latest): Linux x86_64 and ARM64 (glibc, or static musl for Alpine), macOS Intel and Apple Silicon, and Windows x86_64.

Or build from source with a stable Rust toolchain:

```bash
cargo build --release --locked
# binary at target/release/suzi
```

Requires stable Rust with edition 2024 support. The binary uses rustls, so OpenSSL is not required.

## Quick start

In a new project, two commands reach a passing request, offline:

```bash
suzi init                                        # example request, suzi.toml, .gitignore entry; overwrites nothing
suzi run example.http --replay example-fixtures
```

`suzi doctor` lists every setup problem at once, with a fix for each. For your own API:

```bash
# Store a secret locally (hidden prompt on a TTY; one line via pipe otherwise)
suzi secret set api_token

# Interactively install the skill and/or MCP server into your agent harnesses
suzi install

# Or target harnesses non-interactively (Claude Code + Codex, skill and MCP)
suzi install --harness claude,codex --skill --mcp
```

Create `api.http`:

```http
@base = http://localhost:3000

# @name login
# @tag smoke
# @assert status == 200
# @capture token = jsonpath $.access_token
POST {{base}}/auth/login
Content-Type: application/json

{"user": "me", "api_key": "{{secret:api_token}}"}

###
# @name get-users
# @tag smoke
# @assert status == 200
# @assert jsonpath $.data[0].id != ""
GET {{base}}/api/users
Authorization: Bearer {{token}}
```

Then run it:

```bash
suzi run api.http --dry-run --request login
suzi run api.http --dry-run --request get-users --with-deps  # include earlier same-file capture producers
suzi run api.http                     # live run with assertions and captures
suzi run api.http --json              # machine-readable result document
suzi list api.http --tag smoke        # inspect matching requests without sending
suzi list api.http --detailed --json  # masked request metadata
suzi doctor                           # every setup problem at once: config, secrets, gitignore, skill
suzi update                           # latest release, plus the agent skills it installed
suzi check api.http                   # every parse error and likely mistake at once
kubectl logs api | suzi redact        # hide secrets in arbitrary text
suzi redact --explain response.json   # list where/rule/count, never values
suzi coverage --spec openapi.yaml     # operations that no request tests
suzi run api.http --spec openapi.yaml # check responses against the OpenAPI document
suzi run api.http --update-snapshots  # save responses that `# @snapshot` compares with
suzi schema --json                    # deterministic directive/config schema
suzi import openapi spec.yaml --out requests  # bootstrap .http files from OpenAPI/Postman/HAR/curl
suzi export curl api.http --request login  # share a request; secrets become shell variables
suzi env list --json                  # environment names from suzi.toml
suzi config show --json               # effective redacted settings (env_vars are ***)
suzi run service.http --discover-config  # opt in to closest parent suzi.toml
suzi run api.http --record fixtures   # save responses, without known secrets
suzi run api.http --replay fixtures   # replay with no network
suzi mock fixtures --port 4000        # serve recorded responses as a local API
suzi run api.http --var base=http://localhost:4000  # override a variable
suzi run api.http --data users.csv    # once per CSV or JSON row, columns as variables
suzi run api.http --watch             # re-run on every save
printf 'GET http://localhost:3000/health\n' | suzi run -  # one-off request, no file
```

The login response's `access_token` is captured locally, sent to the next request in the `Authorization` header, and redacted from output. The value never appears in the `.http` file or in `suzi`'s printed results.

## What you can do

| Area | Capabilities |
|---|---|
| Import | `suzi import <format> <FILE> [--out DIR]` (OpenAPI, Postman, HAR, curl) bootstraps `.http` files with names, variables, example bodies, and status assertions; secrets are emitted only as `{{secret:NAME}}` placeholders and unsupported constructs warn |
| Export | `suzi export curl [PATH] --request NAME` prints a request as a `curl` command for POSIX shells; secrets become shell variables, never values |
| Files and selection | Plain `.http` files, file variables, `###` request separators, `# @name`, `# @tag`, `--tag`/`--request` filters, opt-in same-file dependency selection (`--with-deps`), `suzi list` (including masked `--detailed --json` metadata with `requires`/`provides`), `suzi check` (all parse errors and lint warnings at once), `suzi init` and `suzi doctor` (project setup), `suzi schema --json`, shell completions |
| Variables | Captures, `--data` rows from CSV or JSON, file variables, process environment, `suzi.toml` environments, dotenv-style `--env-file`, built-ins (`$uuid`, `$timestamp`, `$isoTimestamp`, `$randomInt`), `{{name ?? fallback}}` defaults |
| Assertions and captures | Status, JSONPath comparisons/existence/type checks, JSON Schema validation with redacted error paths, header, body regex, duration, whole-response `# @snapshot` with redacted files and diffs; captures from status, JSONPath, header, and body regex; sequential capture chaining; cookie jar |
| Auth | OAuth 2 `client_credentials`, `refresh_token`, `authorization_code`, and browser PKCE login; token caching, automatic refresh on expiry or `401`; opt-in persisted sessions |
| Transport | HTTP/2 via ALPN, gzip/deflate/brotli decoding, system proxies, custom CA bundles, mutual TLS, redirect policy, per-request timeouts and retries, `# @poll` until assertions pass |
| Streaming | Opt-in SSE (`text/event-stream`) and NDJSON (`application/x-ndjson`) via `--stream` (auto-detect) or `# @stream` (required): incremental redacted events with timestamps and 1-based indexes, aggregated `response.stream` JSON, timeout/disconnect keeps completed events and fails the request |
| WebSocket | `WEBSOCKET` requests that send messages, wait for expected ones with `=== expect`, and assert on or capture from them; redacted, recordable, and replayable |
| gRPC | `GRPC` requests for unary methods: JSON in and out with your `.proto` file, gRPC status names in assertions, and offline checks of methods and fields |
| Payloads | JSON, GraphQL, raw binary `@body-file`, `multipart/form-data` fields and files, streamed private-temp `@download` responses |
| Output and CI | Human output, `--json` (`--compact` for short passing results), `--verbose`, DNS/connect/headers/download timing, `--junit`, body limits, `--fail-fast`, `--fail-on-status`, opt-in parallel requests (`--jobs N`, ordered output, captures and cookies follow dependencies), stable exit codes (`0` pass, `1` request failure, `2` usage/config) |
| Fixtures and replay | `--record` writes private-temp response fixtures; `--replay` evaluates assertions and captures offline with no network calls; `suzi mock` serves the same fixtures over loopback HTTP |
| OpenAPI checks | `suzi coverage --spec <FILE>` lists tested and untested operations without sending anything; `suzi run --spec <FILE>` checks response status, content type, and JSON body, and reports what it could not check |
| Secrets | File store (`0600`, gitignored), OS keyring, or trusted command backend (`[secrets.commands]` with `suzi trust`); process env and env-file overrides; redaction of raw, URL-percent-encoded, JSON-escaped, and Base64 forms; response credential scanning; custom `[redact]`/`# @redact` rules and PII pack; `suzi redact` for arbitrary text; JSON `redactions` explanations |
| Agent and UI surfaces | Interactive installer (`suzi install`) for 10 harnesses (skill and/or MCP), embedded skill (`suzi skill`, `suzi skill --check [--harness NAME]`), stdio MCP server (`list_requests`, `describe_requests`, `run_requests`, names-only `list_environments`, `list_secrets`, `list_sessions`, `get_schema`, `validate`), opt-in upward `suzi.toml` discovery (`--discover-config`), redacted `env list`/`config show`, modern loopback-only `suzi ui` (variables, record/replay, opt-in With deps) |

The full contract, flags, directives, config reference, and redaction limits are in [docs/REFERENCE.md](docs/REFERENCE.md) and the [documentation site](https://lapayrus.github.io/suzi-http/).

## Machine-readable errors

Pass global `--error-json` (alias `--json-errors`) to any CLI command to emit structured error envelopes on stderr without changing exit codes or successful `--json` stdout:

```json
{"error":{"code":"missing_var","message":"missing variable `token` ...","context":{"command":"run","file":"api.http","request":"get-users","variable":"token"}}}
```

Stable codes cover `parse`, `config`, `usage`, `no_match`, `missing_var`, and `transport` (plus `assertion`, `capture`, `io`, `cancelled`, `internal`). Context is safe metadata (`command`/`tool`, `argument`, `file`, `line`, `column`, `request`, `variable`, `environment`) and is redacted with the run's known secrets and captures. MCP tool errors (`isError: true`) return the same envelope in text content and `structuredContent` while successful payloads stay unchanged. Errors with a likely fix, such as a mistyped request, tag, environment, or directive, add a `hint` field (a `hint:` line in human output). Exit codes are the same with or without the flag.

## How it works

```mermaid
flowchart LR
  A[".http files"] --> B["Parse every file first"]
  B --> C["Resolve variables and secrets"]
  C --> D["Execute requests: HTTP, OAuth, retries, cookies"]
  D --> E["Evaluate assertions, then captures"]
  E --> F["Redact known values + response credentials"]
  F --> G["Human / JSON / JUnit / MCP / UI"]
```

1. **Parse first.** All selected `.http` files are parsed before any request is sent. A parse error exits `2` with nothing on the wire.
2. **Resolve deterministically.** Plain variables prefer earlier captures, then file variables, process env, the selected environment, and env-file values. Secrets prefer process env, then env-file, then the configured backend. A missing value fails the request before any HTTP call.
3. **Execute in order.** By default live requests run sequentially using a shared `reqwest`/rustls client with cookies, redirects, retries, OAuth token handling, and optional persisted sessions; captures from earlier requests become available to later ones. `--jobs N` runs requests on up to N workers: each waits for the requests whose captures it uses and gets their cookies, and output keeps file/request order.
4. **Evaluate and capture.** Assertions run in order; captures still run when assertions fail. A capture failure marks the request failed.
5. **Redact before rendering.** Known values (resolved secrets, captures, cookies, OAuth tokens, downloaded/response-scanned credentials) are replaced in URL, headers, bodies, errors, JSON, JUnit, and dry-run output. The raw, URL-percent-encoded, JSON-escaped, and Base64 variants are covered.
6. **Share one core.** The CLI, `suzi mcp`, and `suzi ui` call the same parsing, execution, and output pipeline, so redaction and semantics do not drift between surfaces.

`--record` fixtures get placeholders for known secrets and captured values and still replay; review them for personal data before you commit them. Downloaded files, session directories, and `--record-raw` fixtures are intentionally raw opt-in artifacts and are not scrubbed. Fixture and download temp files are created with mode `0600` on Unix (preserving restrictive existing modes), and non-download response bodies over 4 MiB fail per request to bound memory. For `@download` responses, assertions/captures and response credential body scanning cover only the buffered first 4 MiB (sensitive response headers are always scanned). The MCP server confines matched `.http` files, run path options, config-derived paths, and `@download` destinations to its working-directory root, blocks live non-GET/`@download`/OAuth-token-exchange requests unless `allow_mutating=true`, and refuses interactive browser OAuth unless `no_browser=false` and `allow_mutating=true`.

### Code layout

| Path | Responsibility |
|---|---|
| `src/parser.rs` | `.http` grammar, directives, request model |
| `src/vars.rs` | Template resolution, built-ins, defaults |
| `src/secrets.rs`, `src/trust.rs` | File, keyring, and command secret resolution; precedence; approval hashes |
| `src/redact/` | Known-value collection, redaction variants, response scanning |
| `src/run/` | Request execution, split by area (see [CONTRIBUTING.md](CONTRIBUTING.md#project-layout)) |
| `src/output.rs`, `src/redact/` | Human, JSON, and JUnit renderers |
| `src/config.rs`, `src/session.rs` | `suzi.toml` loading and persisted session state |
| `src/cli.rs`, `src/schema.rs` | Command parsing, reports, exit codes, `.http`/`suzi.toml` schema |
| `src/skill.rs`, `src/skill/`, `src/install.rs`, `src/mcp.rs`, `src/ui.rs` | Agent skill, harness installer, MCP server, loopback UI |
| `tests/integration.rs` | Offline end-to-end tests using in-process loopback servers |

## Contributing

Contributions are welcome. Good entry points are bug fixes, tests, docs, and focused features that keep the repo-native model simple.

- Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, checks, and the change checklist.
- Bugs and feature ideas belong in [GitHub Issues](https://github.com/lapayrus/suzi-http/issues); templates are provided.
- By participating, you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security issues privately through [SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability or paste real secrets into reports.

Local verification matches CI:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

## Documentation

- **Documentation site:** [lapayrus.github.io/suzi-http](https://lapayrus.github.io/suzi-http/) — guides for installation, `.http` files, CLI, configuration, coding agents, local UI, versions, and contributing.
- [docs/REFERENCE.md](docs/REFERENCE.md): complete CLI, config, file format, transport, secrets/redaction, MCP, and UI reference.
- [docs-src/](docs-src/): Markdown sources for the documentation site; build with `npm --prefix docs-src ci && npm --prefix docs-src run build`.
- [CONTRIBUTING.md](CONTRIBUTING.md): development workflow and project layout.
- [CHANGELOG.md](CHANGELOG.md): release history.
- [docs/demo.mp4](docs/demo.mp4): 96-second step-by-step demo video, rendered from [docs-src/demo](docs-src/demo); poster at [docs/demo-poster.png](docs/demo-poster.png).
- [src/skill/skill.md](src/skill/skill.md) or `suzi skill --stdout`: agent-facing workflow and safety rules, with topic files in [src/skill/references](src/skill/references) (`--reference <name>`). Install it into your harnesses with `suzi install`.
- Release workflow: [`.github/workflows/release.yml`](.github/workflows/release.yml) builds archives and `SHA256SUMS` from `v*` tags. `packaging/` holds the Homebrew and AUR file generator and the install script tests.

## License

MIT. See [LICENSE](LICENSE). Contributions are accepted under the same license.

<div class="hero">
<p class="eyebrow">suzi v2.2.0 · single binary · Linux · macOS · Windows</p>
<h1>HTTP requests as code. Secrets stay secrets.</h1>
<p><code>suzi</code> is a single-binary HTTP client for <code>.http</code> files committed to your repository. Humans and coding agents edit requests like code, review them in git diffs, and run them locally with one command. Secrets are referenced by name only, resolved at run time, and redacted from everything <code>suzi</code> prints.</p>
<p class="pill-row"><span class="pill">CLI</span><span class="pill">stdio MCP server</span><span class="pill">Embedded agent skill</span><span class="pill">Local UI</span><span class="pill">CI reports</span><span class="pill">Offline replay</span></p>
<p class="hero-actions"><a class="button button-primary" href="install.html">Get started</a><a class="button button-secondary" href="reference.html">Read the reference</a></p>
</div>

<figure class="demo">
<video controls preload="metadata" poster="demo-poster.png" width="1280" height="720" playsinline aria-label="suzi product demo video">
<source src="demo.mp4" type="video/mp4">
<a href="demo.mp4">Download the 80-second demo (MP4)</a>
</video>
<figcaption>Write a request, debug a failed assertion, drive suzi from a coding agent over MCP, and watch secrets stay redacted — in one 80-second run.</figcaption>
</figure>

<details>
<summary>Demo transcript</summary>
<ul>
<li><strong>Write and run:</strong> author <code>api.http</code> with file variables, assertions, and captures, then run it in verbose mode.</li>
<li><strong>Debug:</strong> a failed JSONPath assertion shows the expression and actual value; fix the assertion and rerun.</li>
<li><strong>Agent:</strong> a coding agent calls <code>list_requests</code>, <code>describe_requests</code>, and <code>run_requests</code> over MCP and reports only redacted values.</li>
<li><strong>Secrets:</strong> <code>{{secret:api_token}}</code> resolves locally from a project secret store; known values are redacted in raw, URL-encoded, JSON-escaped, and Base64 forms.</li>
<li><strong>Every surface:</strong> the local browser UI and CI output — JUnit, JSON, record, and replay — share the same pipeline.</li>
<li><strong>Outro:</strong> download v2.2.0 and start with <code>suzi install</code>.</li>
</ul>
</details>

## Why suzi

- **Requests live in git.** No workspace import/export, no account, no cloud sync. Your API workflows are plain `.http` files next to the code they test.
- **Secrets do not enter your terminal history or agent context.** A request says `{{secret:api_token}}`, never the value. `suzi` resolves it locally and replaces it with `***` in URLs, headers, bodies, errors, JSON, JUnit, and dry-run output. It also scans responses for common credential shapes.
- **Built for agents.** `suzi install` adds the embedded agent skill and/or MCP server to ten coding-agent harnesses, and `suzi mcp` exposes `list_requests`, `describe_requests`, `run_requests`, `validate`, and read-only names-only `list_environments`, `list_secrets`, and `list_sessions` over stdio. `suzi run --json`, `suzi list --detailed --json`, `suzi check --json`, `suzi schema --json`, `suzi env list --json`, and `suzi config show --json` share stable machine-readable output; commands without a `--json` flag remain human-oriented.
- **Fits CI and local development.** One binary runs assertions, captures, OAuth flows, cookies, GraphQL, multipart uploads, mTLS, retries, JUnit reports, and offline fixture replay.
- **A local UI when you want one.** `suzi ui` serves a fast, light/dark, loopback-only page for browsing and running requests. There is no daemon and nothing listens beyond `127.0.0.1`.

### How suzi compares

| | suzi | GUI-first API clients (Postman, Bruno, …) |
| --- | --- | --- |
| Requests live in | `.http` files in your repository | App-managed collections or workspaces |
| Main interface | CLI, stdio MCP server, embedded agent skill, local browser UI | Desktop GUI plus separate collection runner for CI |
| Secret handling | Named references resolved locally; known values redacted from all output; response credential scanning; names-only inspection (`env list`, `config show`, `secret list`, MCP discovery tools) | Environment/variable stores in the app or external secret managers |
| Automation | `--json`, `--junit`, exit codes, tag/name selection, offline `--replay` | Collection runner/CLI companion or platform runner |
| Footprint | One binary, no account, no cloud, no daemon | Desktop app or hosted platform |

Use a GUI client when you want a click-first workspace and team collaboration surface. Use `suzi` when your API workflow should live beside your code, run from a terminal or CI job, and be safe to drive from an agent.

## Start in a minute

In a new project, two commands reach a passing request, offline:

```bash
suzi init
suzi run example.http --replay example-fixtures
```

[`suzi doctor`](cli.html#suzi-doctor) lists every setup problem at once. For your own API:

Store a secret, install the agent integration, and run a file:

```bash
# Store a secret locally (hidden prompt on a TTY; one line via pipe otherwise)
suzi secret set api_token

# Interactively install the skill and/or MCP server into your agent harnesses
suzi install

# Run all .http files in the current directory
suzi run .

# Dry-run one file: resolve variables, print requests, send nothing
suzi run api.http --dry-run

# Machine-readable output for scripts and agents
suzi run api.http --json

# Inspect masked request metadata and the directive/config schema
suzi list api.http --detailed --json
suzi schema --json
suzi import openapi spec.yaml --out requests

# Inspect environment names and redacted effective config
suzi env list --json
suzi config show --json
```

For monorepo service directories, `--discover-config` opts into finding the closest parent `suzi.toml` (explicit `--config` always wins; discovery stops at the nearest `.git` boundary).

A minimal `api.http`:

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

The login response's `access_token` is captured locally, sent to the next request in `Authorization`, and redacted from output. The value never appears in the `.http` file or in `suzi`'s printed results.

## Explore the docs

<div class="card-grid">
<a class="card" href="install.html"><strong>Install</strong><span>Prebuilt binaries for Linux, macOS, and Windows, SHA256SUMS verification, source builds, and shell completions.</span></a>
<a class="card" href="http-files.html"><strong>.http files</strong><span>Variables, directives, assertions, captures, OAuth, GraphQL, multipart uploads, downloads, retries, and cookies.</span></a>
<a class="card" href="cli.html"><strong>CLI</strong><span>Every command and flag, selection rules, JSON/JUnit output, exit codes, secret and session commands.</span></a>
<a class="card" href="configuration.html"><strong>Configuration</strong><span><code>suzi.toml</code> (including opt-in parent discovery), environment/config inspection, env files, file and keyring secret stores, redaction, sessions, TLS, and fixtures.</span></a>
<a class="card" href="agents.html"><strong>Coding agents</strong><span>Install the skill and MCP server into ten harnesses and use suzi safely from an agent.</span></a>
<a class="card" href="ui.html"><strong>Local UI</strong><span>Loopback-only browser UI and its JSON API: requests, environments, filtering, dry-run, and redacted results.</span></a>
</div>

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
| Output and CI | Human output, `--json` (`--compact` for short passing results), `--verbose`, DNS/connect/headers/download timing, `--junit`, body limits, `--fail-fast`, `--fail-on-status`, structured `--error-json` envelopes, opt-in parallel requests (`--jobs N`, ordered output, captures and cookies follow dependencies), opt-in SSE/NDJSON streaming (`--stream`, `@stream`), stable exit codes (`0` pass, `1` request failure, `2` usage/config) |
| Fixtures and replay | `--record` writes private-temp response fixtures; `--replay` evaluates assertions and captures offline with no network calls |
| Secrets | File store (`0600`, gitignored) or OS keyring; process env and env-file overrides; redaction of raw, URL-percent-encoded, JSON-escaped, and Base64 forms; response credential scanning |
| Agent and UI surfaces | Interactive installer for 10 harnesses (skill and/or MCP), embedded skill (`suzi skill`, `suzi skill --check [--harness NAME]`), stdio MCP server (`list_requests`, `describe_requests`, `run_requests`, read-only `list_environments`, `list_secrets`, `list_sessions`), loopback-only `suzi ui` |

## How it works

1. **Parse first.** All selected `.http` files are parsed before any request is sent. A parse error exits `2` with nothing on the wire.
2. **Resolve deterministically.** Plain variables prefer earlier captures, then file variables, process env, the selected environment, and env-file values. Secrets prefer process env, then env-file, then the configured backend. A missing value fails the request before any HTTP call.
3. **Execute in order.** Live requests run sequentially by default with cookies, redirects, retries, OAuth token handling, and optional persisted sessions; captures from earlier requests become available to later ones. `--jobs N` runs requests on up to N workers: each waits for the requests whose captures it uses and gets their cookies, and output keeps file/request order. `--stream` or `# @stream` emits redacted SSE/NDJSON events incrementally as they arrive.
4. **Evaluate and capture.** Assertions run in order; captures still run when assertions fail. A capture failure marks the request failed.
5. **Redact before rendering.** Known values — resolved secrets, captures, cookies, OAuth tokens, downloaded and response-scanned credentials — are replaced in URL, headers, bodies, errors, JSON, JUnit, and dry-run output. Raw, percent-encoded, JSON-escaped, HTML-escaped, hex, and Base64 variants are covered; see the [threat model](configuration.html#threat-model) for limits.
6. **Share one core.** The CLI, `suzi mcp`, and `suzi ui` call the same parsing, execution, and output pipeline, so redaction and semantics do not drift between surfaces.

## Secrets and safety

Secret values never belong in `.http` files, `suzi.toml`, git, or agent chat. Use `{{secret:NAME}}` references, `SUZI_SECRET_NAME` environment variables, or a dotenv file, and let the [configuration guide](configuration.html) handle secret backends and precedence.

**Raw artifacts are opt-in:** `# @download` files, `--record-raw` fixtures, and `--session` directories intentionally hold raw response or token data. Treat them as sensitive: do not commit, share, or print them. `--record` fixtures have [placeholders for known secrets](configuration.html#what-fixtures-hide), but review them for personal data. Fixture and download temp files use mode `0600` on Unix (preserving restrictive existing modes), and non-download response bodies over 4 MiB fail per request. Normal human, JSON, JUnit, MCP, and UI output still applies known-value redaction. The MCP server confines matched `.http` files, run path options, config-derived paths, and `@download` destinations to its working-directory root, blocks live non-GET/`@download`/OAuth-token-exchange requests unless `allow_mutating=true`, and refuses interactive browser OAuth unless `no_browser=false` and `allow_mutating=true`.

## Project

- [Versions](versions.html) — release history, versioning policy, assets, and supported platforms.
- [Contributing](contributing.html) — local checks, project layout, and docs workflow.
- [Reference](reference.html) — the complete contract for CLI, config, file format, transport, secrets, MCP, and UI API.
- [Source on GitHub](https://github.com/lapayrus/suzi-http) · [Releases](https://github.com/lapayrus/suzi-http/releases) · [Issues](https://github.com/lapayrus/suzi-http/issues)

Ready? [Install suzi](install.html) and write your first `.http` file.

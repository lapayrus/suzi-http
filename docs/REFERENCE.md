# suzi-http reference

Full CLI, config, file format, transport, secrets/redaction, MCP, and UI reference. New here? Start with the [README](../README.md).

Single-binary Rust CLI for API requests stored as plain `.http` files in your repo. Requests are authored and edited like code (by humans or coding agents), reviewed in git diffs, and run locally. Secrets are referenced by name only, resolved at run time, and redacted from everything suzi prints.

## Install

### Install script

```bash
curl --proto '=https' -fsSL https://lapayrus.github.io/suzi-http/install.sh | sh
```

```powershell
irm https://lapayrus.github.io/suzi-http/install.ps1 | iex
```

| Variable | Meaning | Default |
| --- | --- | --- |
| `SUZI_VERSION` | Version to install, with or without a leading `v` | The latest release |
| `SUZI_INSTALL_DIR` | Directory for the binary | `~/.local/bin`; `%LOCALAPPDATA%\Programs\suzi` on Windows |

The scripts are `docs/install.sh` (POSIX `sh`; needs `curl`, `tar`, and `sha256sum` or `shasum`) and `docs/install.ps1` (Windows PowerShell 5.1 or later; needs `curl.exe`), served by GitHub Pages. They:

- select the target from the OS and architecture; on Linux, `-gnu` with glibc 2.39 or newer and `-musl` otherwise; on Windows ARM64, the x86_64 build;
- download over HTTPS only, redirects included;
- install nothing if the checksum differs, or the archive is missing from the release or from `SHA256SUMS`;
- run the new binary with `--version` before it replaces an existing one, which stays in place on any failure;
- use no `sudo` and change no shell profile or `PATH`;
- do nothing if the script itself was only partly downloaded.

### Package managers

Homebrew, on macOS and Linux:

```bash
brew install lapayrus/tap/suzi
```

[crates.io](https://crates.io/crates/suzi-http), which builds from source and needs a current stable Rust and a C compiler:

```bash
cargo install suzi-http --locked
```

### Prebuilt binaries

Every GitHub Release publishes prebuilt binaries (built with rustls, so no OpenSSL is required):

- Linux x86_64 (`x86_64-unknown-linux-gnu`) and, from v2.3.0, ARM64 (`aarch64-unknown-linux-gnu`); both need glibc 2.39 or newer
- From v2.3.0, static Linux builds for Alpine and older distributions: x86_64 (`x86_64-unknown-linux-musl`) and ARM64 (`aarch64-unknown-linux-musl`)
- macOS x86_64 (`x86_64-apple-darwin`) and Apple Silicon (`aarch64-apple-darwin`)
- Windows x86_64 (`x86_64-pc-windows-msvc`)

Each archive is named `suzi-<version>-<target>.tar.gz` (`.zip` for Windows) and contains the `suzi` binary, `README.md`, and `LICENSE`. The release also carries `SHA256SUMS`. Verify the archive before installing.

```bash
# Linux x86_64 (replace version as needed)
version=2.4.0
target=x86_64-unknown-linux-gnu
curl -LO "https://github.com/lapayrus/suzi-http/releases/download/v${version}/suzi-${version}-${target}.tar.gz"
curl -LO "https://github.com/lapayrus/suzi-http/releases/download/v${version}/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf "suzi-${version}-${target}.tar.gz"
install -m 755 "suzi-${version}-${target}/suzi" ~/.local/bin/suzi
```

```powershell
# Windows x86_64
$version = "2.4.0"
$target = "x86_64-pc-windows-msvc"
$zip = "suzi-$version-$target.zip"
Invoke-WebRequest "https://github.com/lapayrus/suzi-http/releases/download/v$version/$zip" -OutFile $zip
Invoke-WebRequest "https://github.com/lapayrus/suzi-http/releases/download/v$version/SHA256SUMS" -OutFile SHA256SUMS
# Verify (Get-FileHash $zip -Algorithm SHA256).Hash against the zip's line in SHA256SUMS.
Expand-Archive $zip -DestinationPath .
# Move suzi-$version-$target\suzi.exe into a directory on PATH.
```

On macOS, verify with `shasum -a 256` against the matching line of `SHA256SUMS` instead of `sha256sum`.

From v2.3.0, every archive and `SHA256SUMS` has a GitHub build attestation, which shows that this repository's workflow built the file. Verify with the GitHub CLI (signed in); a non-zero exit means do not install:

```bash
gh attestation verify <file> --repo lapayrus/suzi-http
```

The binaries are **not** code signed: macOS builds have no Apple Developer ID signature or notarization, and the Windows build has no Authenticode signature. macOS Gatekeeper may block a browser-downloaded binary until you allow it under System Settings > Privacy & Security. Windows SmartScreen may warn about an unknown publisher, and Smart App Control or organization policy may block it.

### Build from source

```bash
cargo build --release
# binary at target/release/suzi (target\release\suzi.exe on Windows)
```

### Release workflow

`.github/workflows/release.yml` builds the release assets on every `v*` tag push (for example `v2.4.0`), verifies that the tag and built `--version` match the package version, runs an offline smoke test of each binary (musl builds inside Alpine; the cross-compiled macOS ARM64 build gets an architecture check only), creates the archives, generates `SHA256SUMS`, generates the Homebrew and AUR files from `SHA256SUMS`, attests every file, and publishes a GitHub Release with generated notes. A failed attestation stops the job before the release is created. The Homebrew and AUR files (`suzi.rb`, `PKGBUILD`, `SRCINFO`) are left out for pre-release tags such as `v2.3.0-rc.1`. Running the workflow manually (`workflow_dispatch`) builds, tests, and uploads the archives as workflow artifacts and never creates a release or an attestation, even when run on a tag.

Manual tag workflow check:

```bash
gh workflow run release.yml --ref master   # dry build: inspect the uploaded artifacts, no release
git tag v2.4.0
git push origin v2.4.0                     # build and publish the GitHub Release
gh release view v2.4.0                     # confirm archives, LICENSE, README, SHA256SUMS
```

CI (`.github/workflows/ci.yml`) runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --locked` on Linux, macOS, and Windows for pushes and pull requests. It also tests the install scripts and the Homebrew and AUR file generator in `packaging/`, and builds the crate package.

After the release is published, one job each can publish to crates.io, a Homebrew tap, and the AUR. Each is skipped unless its repository variable (`PUBLISH_CRATES_IO`, `PUBLISH_HOMEBREW`, `PUBLISH_AUR`) is `true`, and for pre-release tags. crates.io and Homebrew are set up, the AUR is not; see [Publishing setup](https://lapayrus.github.io/suzi-http/contributing.html#publishing-setup). Apple and Windows code signing are not set up either.

## Quick start

```bash
# Store a secret locally (hidden prompt on a TTY; one line via pipe otherwise)
suzi secret set api_token

# Interactively install the skill and/or MCP server into your agent harnesses
suzi install

# Or target harnesses non-interactively (skill and MCP by default)
suzi install --harness claude,codex

# Run all .http files in the current directory
suzi run .

# Dry-run one file: resolves variables, prints requests, sends nothing
suzi run api.http --dry-run

# Machine-readable output for agents and scripts
suzi run api.http --json

# Run only requests tagged smoke, or selected by name
suzi run api.http --tag smoke
suzi run api.http --request login --request get-users

# List matching requests without resolving variables or sending HTTP
suzi list api.http --tag smoke
suzi list api.http --json
suzi list api.http --detailed --json

# Report every parse error and likely mistake at once, without sending HTTP
suzi check api.http

# Hide detected secrets in text or JSON; --explain lists where/rule/count, never values
kubectl logs api | suzi redact
suzi redact --explain response.json

# List the operations of an OpenAPI document that no request tests
suzi coverage --spec openapi.yaml

# Check live responses against the same document
suzi run api.http --spec openapi.yaml

# Run once per row of a CSV or JSON file, with columns as variables
suzi run api.http --data users.csv

# Print the deterministic `.http` directive and `suzi.toml` schema
suzi schema --json

# Select a named environment from ./suzi.toml
suzi run api.http --env dev

# Load plain variables and SUZI_SECRET_* values from a dotenv-style file
suzi run api.http --env-file .env.local

# Trust a custom PEM CA bundle for HTTPS (e.g. a local dev server)
suzi run api.http --cacert ca.pem

# Record completed responses as fixtures, then replay offline
suzi run api.http --record fixtures
suzi run api.http --replay fixtures

# Persist cookies and OAuth tokens across live runs in a named session
suzi run api.http --session dev

# Print a shell completion script to stdout (also: zsh, fish, powershell, elvish)
suzi completions bash
```

Example `api.http`:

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

Run with `suzi run api.http`; `@base` resolves from the file header. Plain variables resolve from earlier captures first, then file-level `@name = value` variables, then the process environment, then selected environment variables from `suzi.toml`, then `--env-file` values. Built-ins (`$uuid`, `$timestamp`, `$isoTimestamp`, `$randomInt`) and `{{name ?? fallback}}` defaults work wherever `{{name}}` does (see File format). If the login response sends `Set-Cookie`, the cookie is kept using standard matching/expiry rules for the rest of that run and sent automatically to matching later requests (no explicit `Cookie` header needed). Without a session, cookies are in-memory only and not persisted across runs. With `--session <NAME>` (or `[defaults] session`), accepted cookies and the OAuth token cache persist across live runs (including refresh tokens where present) under `.suzi/sessions/<NAME>/`. Explicit `Cookie` request headers also work.

## CLI

```
suzi run [PATH|-] [--dry-run] [--json] [--compact] [--fail-fast] [--fail-on-status] [--jobs <N>] [--timeout <secs>] [--verbose] [--stream] [--body-limit <BYTES|full>] [--cacert <path>] [--client-cert <PEM>] [--client-key <PEM>] [--junit <path>] [--env-file <path>] [--record <dir>] [--record-raw] [--replay <dir>] [--update-snapshots] [--spec <file>] [--config <path>] [--discover-config] [--env <name>] [--session <NAME>] [--no-browser] [--oauth-login-timeout <secs>] [--tag <tag>]... [--request <name>]... [--with-deps] [--var <NAME=VALUE>]... [--data <FILE>] [--watch] [--no-ignore]
suzi list [PATH|-] [--tag <tag>]... [--request <name>]... [--json] [--detailed] [--no-ignore]
suzi init [--json]
suzi doctor [--json]
suzi check [PATH|-] [--data <FILE>] [--json] [--no-ignore]
suzi redact [PATH|-] [--explain] [--config <path>] [--discover-config] [--env <name>]
suzi coverage --spec <FILE> [PATH|-] [--fail-under <PERCENT>] [--json] [--no-ignore]
suzi schema [DIRECTIVE]... [--json]
suzi import <openapi|postman|har|curl> <FILE|-> [--out <DIR>]
suzi export curl [PATH|-] --request <NAME> [--env <NAME>] [--config <PATH>] [--discover-config]
suzi mock <DIR> [--port <PORT>]
suzi env list [--json] [--config <path>] [--discover-config]
suzi config show [--json] [--env <name>] [--config <path>] [--discover-config]
suzi secret set NAME
suzi secret list [--json]
suzi secret rm NAME
suzi trust [--config <path>] [--discover-config]
suzi session list
suzi session rm NAME
suzi skill [--stdout [--reference <NAME>]] [--check] [--harness <NAME>]...
suzi install [--harness <NAME>]... [--project|--global] [--skill] [--mcp]
suzi update [--check|--skills] [--json]
suzi completions <SHELL>
suzi mcp
suzi ui [PATH] [--port <PORT>]
```

- `import <openapi|postman|har|curl> <FILE|-> [--out <DIR>]` bootstraps `.http` files from an OpenAPI JSON/YAML document, Postman v2.1 collection, HAR archive, or curl commands; `-` reads stdin. `curl` reads one or more pasted curl commands (terminal history, API docs, browser "Copy as cURL"). Shell `$NAME` references outside single quotes become `{{NAME}}`; `-u` becomes `# @auth basic` (a user without a password is commonly an API key, so it becomes a placeholder too), `-F` becomes form directives, `-d @file` becomes `# @body-file`, and `-m` becomes `# @timeout`. Credentials become `{{secret:NAME}}` placeholders, and ignored options warn by name only. Without `--out` writes generated source to stdout; with `--out` creates `DIR` and writes `<sanitized-stem>.http` without overwriting an existing file (exit `2`). Generated requests include `# @name`, tags, headers, example bodies, status assertions, and file variables (`@base`); output is parser-validated before writing. Secret values are never copied: sensitive headers/auth, URL userinfo and sensitive query values, Postman variables, and sensitive JSON/form body fields become deterministic `{{secret:NAME}}` placeholders; unsupported constructs are skipped with `warning:` lines on stderr. Success exits `0`; malformed input, no importable requests, invalid output, or output errors exit `2` with `context.command = "import"` under `--error-json`.
- `suzi export curl [PATH|-] --request <NAME>`: prints one request as a `curl` command for POSIX `sh`, without sending anything or resolving secrets.
  - `{{secret:NAME}}` becomes `${NAME}` (`${SUZI_SECRET_NAME}` when the name is taken or belongs to the shell). A leading `: "${NAME:?}" &&` line stops the command when a variable is not set.
  - Plain variables follow `suzi run --request` precedence. Values from the file header, the selected `suzi.toml` environment, or a `??` fallback are copied unless the variable is listed in `[redact] variables`; captures and values from the process environment or env file stay `${NAME}`.
  - Literal credentials that `suzi import` would replace, and file or config variables with credential-like names, become shell variables with a warning. So do credentials that a dry run hides, such as `Bearer <token>` or a known issuer's token, wherever they are in the request. A known secret value found anywhere else in the request is replaced with `***`, with a warning. Known values are those in the file secret store and `SUZI_SECRET_*`; keyring values are not read. Configured `[redact]` rules (`keys`, `headers`, `variables`, `packs`, regex rules) and per-request `# @redact` rules apply too.
  - Transforms of shell variables, `$uuid`, and timestamps are computed in the shell (`base64`, `od`, `awk`, `tr`, `date`). `$randomInt` is fixed at export, with a warning.
  - A shell variable placed in the URL without `urlencode` is not percent-encoded, with a warning.
  - `@oauth`, `@assert`, `@snapshot`, `@capture`, `@retry`, `@poll`, `@download`, and sessions are not exported; stderr says so. `cacert`, `client_cert`, and `client_key` from `suzi.toml` are.
  - Remaining differences: curl sends its own `User-Agent`, adds a `Content-Type` to file parts (warning), repeats methods other than `GET` and `POST` with a body after redirects where suzi switches to `GET` (warning), has no 30-second default timeout, and follows up to 50 redirects unless `# @redirects` is set.
  - Exit `0` on success, `2` when the name matches no request or several, or the request cannot be exported.

- `suzi redact [PATH|-] [--explain] [--config <path>] [--discover-config] [--env <name>]` applies the response-redaction engine to arbitrary text or a JSON file, reading stdin by default (or with `-`). It loads the project/user `[redact]` rules, `SUZI_SECRET_*` process environment values, configured `[redact] variables` values from the selected environment or process environment, and response scanning. Sensitive header-like `Name: value` lines (including configured `headers` globs and built-in sensitive header names) are treated as headers and scrubbed per line. Without `--explain`, it prints the input with secrets and contextual fields replaced by `***` and otherwise preserves its bytes/newlines. `--explain` prints one JSON array of `{where, rule, count}` entries grouped by location and rule, never values: JSON input uses paths such as `$.data.pin`, non-JSON text uses `$`, and headers use `header:<lowercase-name>`; repeated matches at one location are counted. It never reads `.suzi/` secret stores or the keyring and sends no HTTP. Config or read errors exit `2` with `context.command = "redact"` (without environment hints that would read the secret store).
- `run` accepts a single `.http` file or a directory (all `**/*.http` sorted, default `.`).
- Searching a directory skips hidden folders (names starting with `.`), `node_modules`, `target`, and, inside a git repository, anything matched by a `.gitignore` file, so requests shipped in dependencies never run by accident. The same rules apply to `run`, `list`, `check`, `--watch`, `suzi ui`, and the MCP default pattern. `--no-ignore` on `run`, `list`, and `check` turns them off. They never apply to the path you name: `suzi run node_modules/pkg/api.http` and `suzi run .hidden` work as given. `.gitignore` files in parent folders count up to the repository root; outside a git repository, a global gitignore, `.git/info/exclude`, and `.ignore` files have no effect. Hidden files such as `.smoke.http` are not skipped.
- `run -` and `list -`: reads `.http` source from stdin. Results use the file name `stdin.http`, and relative file directives resolve from the current directory.
- `--var <NAME=VALUE>`: overrides a plain variable for this run (repeatable). The value is literal and beats file variables, process environment, `suzi.toml`, and env files; only captures beat it. Values are not redacted, so never pass secrets this way.
- `--data <FILE>`: runs the selection once per row of a CSV, JSON, or NDJSON file, with its columns as variables. See [Data-driven runs](#data-driven-runs).
- `--watch`: re-runs whenever a matched `.http` file, `suzi.toml`, `--config`, `--env-file`, `--spec`, or `--data` changes, until interrupted. With `--json`, each run prints one JSON line. Live mutating requests are sent again on every change. Files named by `@body-file`, `@form-file`, `@proto`, or `@assert schema` are not watched. Cannot combine with stdin (`-`).
- `suzi mock <DIR> [--port <PORT>]`: serves fixtures written by `suzi run --record` on `127.0.0.1` and prints the base URL (default: an ephemeral port). It matches method, path, and query (in any order), then falls back to the first fixture for that method and path. Unknown paths return `404`, and recorded paths with another method return `405`. Where a fixture has a [placeholder](#record-and-replay-fixtures) in its path or query, any value matches, after exact matches. Fixtures load once at startup, `Host` must be loopback, and anything on this machine can read the responses. A missing, empty, or malformed fixture directory exits `2`.
- `--tag <tag>` (repeatable) selects requests having any listed tag; `--request <name>` (repeatable) selects requests whose name equals any listed name. With both flags, a request must match at least one tag AND at least one name. Selection is applied after all files parse (parse errors still abort before any HTTP call); if no requests match, suzi exits `2` naming the filters before any HTTP call. Selection does not auto-run capture dependencies by default: running a later request without its earlier capture fails like any missing variable. `--with-deps` (opt-in, default off, only meaningful with selection flags) statically derives plain dependency names from declared capture references (`{{name}}` templates; file variables, built-ins, and `{{secret:NAME}}` are not dependencies) and transitively prepends the latest earlier same-file producer for each selected request, preserving order and deduplicating. Dependency resolution fails closed with exit `2` and an actionable error before any HTTP request when a needed capture is produced only later in the same file (ordering conflict/cycle), by the request itself (self-cycle), or only in another file (cross-file boundary); a name with no producer anywhere is treated as an external variable and fails normally at run time if unresolved. Added potentially mutating requests (non-GET, `@download`, or `@oauth` without an explicit `Authorization` header) produce redacted warnings: human output prints `WARN  ...` lines before the summary and `--json` includes a top-level `warnings` array only when non-empty. CLI runs continue with the warning; MCP's live mutation guard still rejects the added mutating request unless `allow_mutating=true`, and dry runs proceed with warnings. The UI has no mutation guard beyond `[policy.environments.<env>] read_only` and surfaces warnings in its result document. With `--record`/`--replay`, duplicate-key validation and recording/replaying apply only to selected requests (including expanded dependencies). Without selection flags, `run` keeps its existing all-requests behavior.
- `list` parses `.http` files and prints matching requests without resolving variables or sending HTTP. `--json` prints an array of `{file,name,method,url,tags}`; URLs mask `{{secret:NAME}}` as `***` and keep plain placeholders literal. Human output is one line per request: `<file>  <name>  <METHOD>  <url>`, followed by `  tags=<comma-joined>` when tags exist. `list` exits `0` even when no request matches; parse or I/O errors, and a directory without `.http` files, exit `2`. `--detailed` requires `--json` and returns masked metadata per request: `file`, 1-based `index`, `name`, `method`, redacted `url`, `tags`, `headers` (`[{name,value}]`), `body_type` (`none`/`json`/`text`/`graphql`/`form`/`body_file`), `body_template`, `required_variables` (`[{name,secret}]`), `provided_variables` (`[{name,source}]` with `file`/`capture`), `requires` (sorted unique plain dependency names from request templates, excluding file variables, built-ins, and secrets), `provides` (sorted unique declared capture names), `assertions` (`[{expr}]`), `captures` (`[{name,kind,expr}]`), masked `auth`, `oauth`, `graphql`, `form`, `download`, `body_file`, `timeout`, `redirects`, `retry`, and `mutating` (non-GET, `@download`, or `@oauth` without an explicit `Authorization` header). Secret placeholders are `***` throughout; OAuth client secrets, refresh tokens, codes, and code verifiers are always `***` when present. No variable or secret is resolved.
- `schema [DIRECTIVE]... [--json]` prints the supported `.http` directives and `suzi.toml` settings; `--json` emits one deterministic `schema_version: 1` document with `http` directives and `config.tables` settings. Human mode prints the same content without JSON. Directive names, such as `suzi schema assert capture --json`, limit it to those directives and leave out `config`; an unknown name is a usage error (exit `2`).
- Exit codes: `0` all passed, `1` any request/assert failed or variable missing, `2` usage/parse/config error.
- `--dry-run`: resolve variables and print requests without HTTP calls; missing variables fail the request. A request that uses a value an earlier request captures also fails, because a dry run captures nothing; the error names the request that captures it. Host-binding refusals also fail the request with the rule and send nothing. With `--json`, each resolved result has a redacted `request` object (see `--json` below).
- `--no-browser`: for the browser OAuth grant, print the authorization URL to stderr and wait for the loopback callback without trying to open a browser. `--oauth-login-timeout <secs>`: seconds to wait for that callback (positive integer, default `300`; `0` or non-integers are usage errors, exit `2`). Explicit `Authorization` headers skip browser OAuth entirely, and `--dry-run`/`--replay` skip the flow without binding a listener or printing a URL.
- `--fail-fast`: stop after the first failed request. Combined with `--jobs > 1`, runs sequentially so no request is sent after the first failure and the parallel-only rejections below are skipped.
- `--fail-on-status`: fail a request that has no `# @assert` or `# @snapshot` when its final response status is 4xx or 5xx (error code `assertion`, exit `1`). Off by default: a request without assertions passes on any response, and is marked `unasserted` in every output format. A request with assertions is judged only by them, so `# @assert status == 404` still passes. Applies to live and `--replay` runs; `--dry-run` has no response to check.
- `--jobs <N>`: maximum concurrent requests (default `1`, sequential; positive integer, `0` or non-integers are usage errors exit `2` before any request). Parallel execution runs requests on up to N workers, each starting the next request that is ready as soon as it is free, and preserves deterministic file/request output order. A request that uses a captured value waits for every earlier request that captures that name, and gets the value a sequential run would give it; if the capture failed, it fails as in a sequential run. It starts with the cookies set by the requests it depends on, directly or through another request, applied in file order. A request that uses no capture starts with an empty cookie jar, so a login that only sets a cookie needs a `@capture` that later requests use, or a sequential run. Captured values are redacted in every result, including requests that finished before the capture. A worker reuses its open connections across requests, so a run needs about N connections per host. `--jobs > 1` is rejected as a config error (exit `2`) with sessions (`--session` or `[defaults] session`), any selected `@oauth` request, duplicate or ancestor/descendant-overlapping or symlink-aliased `@download` destinations, or a `@download` destination overlapping a selected `@body-file`/`@form-file` input; run those sequentially.
- `--body-limit <BYTES|full>`: response body cap, default 4096 bytes (or `[defaults] body_limit` in `suzi.toml`; the CLI flag overrides config). A non-negative integer limits bytes; `full` disables truncation. Applies to JSON `response.body` and dry-run `request.body`, and to human `--verbose` output; human `--dry-run` output is not truncated. Bodies are redacted, then truncated on a UTF-8 character boundary; `truncated` is `true` iff bytes were removed (`false` for `full`). Bounded rendering stops redacting once the output limit is exceeded; non-download response bodies over 4 MiB fail per request instead of being buffered in memory. Invalid values are usage/config errors (exit `2`) before any request.
- `--verbose`: increase human output detail; accepted but ignored with `--json`, and `--dry-run` keeps its current rendering. After each completed request line (and any failed assertion details), prints a `timing:` line with the measured phases (`dns`, `connect`, `headers`, `download`; see `--json`), then indented redacted response status, lowercased headers, and body subject to `--body-limit`. Error results without a response print no response block.
- `--timeout <secs>`: request timeout, default 30 seconds (or `[defaults] timeout_secs` from `suzi.toml`); the CLI flag overrides config. A per-request `# @timeout <secs>` directive overrides this for that request, its `@oauth` token acquisition, and OAuth refreshes.
- `--cacert <path>`: trust a custom PEM CA certificate bundle for HTTPS requests. A missing, unreadable, or invalid bundle is a config error (exit 2) reported before any request is sent. There is no `--insecure` flag; use `--cacert` with a local CA instead. Overrides `[defaults] cacert` in `suzi.toml`.
- `--client-cert <PEM>` and `--client-key <PEM>`: present a client certificate identity for mutual TLS on every live request, including `@oauth` token requests. Both flags must be provided together; supplying only one is a config error (exit 2) even when `suzi.toml` has the other. Overrides `[defaults] client_cert`/`client_key`. Unreadable, empty, invalid-PEM, invalid-identity, or mismatched certificate/key files are config errors (exit 2) naming the affected path(s) before any request is sent (including `--dry-run`); key contents are never printed. `--replay` skips reading certificate/key files like `--cacert` (structural pairing errors still exit 2). CLI paths resolve from the working directory; config paths resolve from the config file's directory. The certificate file must contain one or more PEM `CERTIFICATE` blocks (leaf first, followed by intermediates); the private key file must contain an unencrypted PEM private key block accepted by reqwest/rustls: PKCS#1 RSA (`RSA PRIVATE KEY`), SEC1 EC (`EC PRIVATE KEY`), or PKCS#8 (`PRIVATE KEY` with an algorithm supported by the rustls provider). `Identity::from_pem` rejects other PEM section kinds, and the key must match the leaf certificate and form a valid chain. There is no TLS verification-disable option; use `--cacert` for local/self-signed servers.
- `--env-file <path>`: load a dotenv-style file into a per-run map without modifying the process environment. Blank lines and full-line `#` comments are ignored; an optional leading `export ` is allowed; keys must match `[A-Za-z_][A-Za-z0-9_]*`; `=` is required. Single-quoted values are literal; double-quoted values support `\n`, `\r`, `\t`, `\"`, and `\\`; unquoted values are trimmed; `KEY=` is allowed; duplicate keys last wins; only trailing whitespace is allowed after a closing quote. Malformed files report `path:line: message`, missing/unreadable files report `failed to read env file`, and both are config errors (exit 2) before any request is sent. Overrides the selected environment's `env_file` and `[defaults] env_file` in `suzi.toml`. Plain-variable precedence: captures > file `@name` vars > process environment > selected `suzi.toml` environment variables > env-file. Secret precedence: process env `SUZI_SECRET_<NAME>` > env-file `SUZI_SECRET_<NAME>` > configured backend (file store, keyring, or command). Env-file `SUZI_SECRET_<NAME>` values are treated as known secrets and redacted; other env-file values and `suzi.toml` environment variables are plain variables and are not redacted unless listed in `[redact] variables`.
- `--config <path>`: load project config from `<path>` instead of `./suzi.toml`. Relative paths resolve from the current directory. Always wins over discovery.
- `--discover-config`: opt in to searching parent directories for the closest `suzi.toml` (monorepo service runs). Discovery checks the current directory first, then each parent, and stops after checking the nearest ancestor containing `.git` or the filesystem root. Default off: only `./suzi.toml` is considered.
- `--env <name>`: select `[environments.<name>]` from the project config; an unknown environment is a config error (exit 2) before any request.
- `--session <NAME>`: opt into persisted cookies and OAuth tokens across live runs (also `[defaults] session` in `suzi.toml`; CLI overrides config). Names must match `[A-Za-z0-9_.-]+`; invalid names are config errors (exit 2). State lives under `.suzi/sessions/<NAME>/` (directories mode 0700, files mode 0600 on Unix; `.suzi/.gitignore` is updated to ignore `sessions/` and `session-locks/`). Concurrent live runs for the same session serialize lock acquisition through load, run, and save using `.suzi/session-locks/<NAME>.lock`; runs on different session names do not block each other, and lock files are never listed as sessions. Live runs load state before any request (a missing session is empty; malformed/corrupt state is a config error, exit 2, before any request), reuse valid OAuth tokens and matching cookies, can refresh expired tokens with persisted refresh tokens, and save updated state after the run even when requests/assertions fail or `--fail-fast` stops early; save failures are config errors (exit 2). `--dry-run` and `--replay` never read or write session state. **Session files contain raw tokens and cookies and are sensitive, local-only material: never commit, print, or share `.suzi/sessions/**`; loaded cookie/token values remain redacted from output.**
- `suzi session list`: prints persisted session names sorted, one per line (names only; never reads or prints session contents). A missing sessions directory prints nothing and exits 0. MCP `list_sessions` returns `{"sessions":[...]}` (names only, never contents).
- `suzi session rm NAME`: removes the named session directory and prints only the name; removing a missing session is idempotent (exit 0), and an invalid name is a config error (exit 2). Never prints session contents.
- `suzi env list [--json] [--config <path>] [--discover-config]`: prints sorted `[environments.<name>]` names from the effective config, one per line, or `{"environments":[...]}` with `--json`. Names only; malformed config exits `2`.
- `suzi config show [--json] [--env <name>] [--config <path>] [--discover-config]`: prints effective redacted settings (`config` path or `null`, `discovered`, selected `env` or `null`, and `settings` with timeout, body limit, session, resolved paths, secret backend, `secret_commands`, `secret_hosts`, `policy` (`allow_hosts` after merging project and user lists, and `read_only` for the selected environment), `env_vars`, and merged `redaction` rules including approved project-config and user-config `allow` paths). Every `env_vars` value is always `***`; malformed config, unknown keys/values (including unapproved project `[[redact.allow]]`), or unknown `--env` exits `2`.
- `--record <dir>`: run live requests normally and, after the run, save each completed response (including responses whose assertions or captures failed) as a JSON fixture under `<dir>`, creating the directory if needed. Fixtures are written atomically via a random `create_new(true)` temp file (mode `0600` on Unix, preserving a restrictive existing destination mode), sync, and rename; responses over the 4 MiB in-memory cap fail per request, and duplicate fixture keys or directory/write errors are config errors (exit 2). With `--dry-run`, no requests are sent and no fixtures are written. Conflicting flags (`--record` with `--replay`) exit `2`. Known secrets and captured values are saved as placeholders; see [Record and replay fixtures](#record-and-replay-fixtures).
- `--record-raw`: with `--record`, save exact responses, including secrets and binary bodies. Without `--record` it exits `2`.
- `--replay <dir>`: skip network calls entirely and evaluate saved fixtures from `<dir>`, including assertions, captures, cookie handling, response credential scanning, and known-value redaction. A missing or malformed fixture is a per-request error naming the fixture path (exit `1`); other requests still run unless `--fail-fast` stops the run. Replay skips OAuth token acquisition and evaluates only saved target responses. `--replay` with `--dry-run` or `--record` exits `2`.
- `--update-snapshots`: save the responses of requests with `# @snapshot` as their new snapshots instead of comparing them. See [Snapshots](#snapshots). Conflicts with `--dry-run` (exit `2`).
- `--spec <file>`: check each live or replayed response against an OpenAPI 3.x document (YAML or JSON). See [Coverage and response checks](#coverage-and-response-checks). An unusable document exits `2` before any request.
- `suzi skill`: writes the embedded skill to `.claude/skills/suzi/`: a small `SKILL.md` plus `references/*.md` topic files that agents open on demand. Stale files are overwritten atomically (`SKILL.md` last) and symlinks are refused. `--stdout` prints the core instead, and `--stdout --reference <NAME>` prints one reference (`run`, `syntax`, `assertions`, `auth`, `config`, `fixtures`, `mcp`, `commands`, `redaction`). `--check` compares every installed file with the embedded skill: exit `0` when identical, `1` when any is missing or stale (stderr names the first one and the fix), `2` for usage errors such as combining `--stdout --check`, `--harness` without `--check`, or read/config errors such as an unreadable, symlinked, or non-file installed path. `--check` defaults to Claude Code's `.claude/skills/suzi/SKILL.md` (fix with `suzi skill`); repeatable or comma-separated `--harness <NAME>` names (aliases accepted) check each selected harness's project skill path instead (non-Claude hints suggest `suzi install --harness <name> --skill`). Use `suzi skill --check` in CI to detect a stale installed skill.
- `suzi install`: agent-first installer for the embedded skill (`SKILL.md` and the `references/` directory beside it) and/or stdio MCP server entry. Supported harnesses: `claude` (Claude Code), `codex` (Codex), `opencode` (OpenCode), `omp`, `pi` (Pi), `cursor` (Cursor), `gemini` (Gemini CLI), `copilot` (GitHub Copilot CLI), `cline` (Cline), and `devin` (Devin). Aliases: `claude-code`, `codex-cli`, `open-code`, `gemini-cli`, `github-copilot`, `copilot-cli`, `windsurf`. `--harness` accepts comma-separated or repeated names; without it on a TTY the command prompts for scope (project or global), harnesses (`all` or numbers), and skill/MCP/both. Non-interactive runs require `--harness`, default to the current project unless `--global` or `--project` is given, and install both components unless `--skill` or `--mcp` selects one. Existing JSON/TOML configs are merged without clobbering other servers or settings; malformed or non-object configs are left untouched and reported as errors with exit `2`. OpenCode `.jsonc` configs accept `//` line comments, `/* */` block comments, and trailing commas (rewritten as strict JSON). Copilot global skill/MCP paths honor `COPILOT_HOME` when set (empty ignored), otherwise `~/.copilot`. Cline MCP settings are global-only (`~/.cline/data/settings/cline_mcp_settings.json`, overridden by `CLINE_MCP_SETTINGS_PATH`); configuring Cline MCP in project scope is an error. Project paths: Claude Code `.claude/skills/suzi/SKILL.md` + `.mcp.json`; Codex `.agents/skills/suzi/SKILL.md` + `.codex/config.toml`; OpenCode `.opencode/skills/suzi/SKILL.md` + `opencode.json` (or `.jsonc`); omp `.omp/skills/suzi/SKILL.md` + `.omp/mcp.json`; Pi `.pi/skills/suzi/SKILL.md` + `.pi/mcp.json`; Cursor `.cursor/skills/suzi/SKILL.md` + `.cursor/mcp.json`; Gemini `.gemini/skills/suzi/SKILL.md` + `.gemini/settings.json`; Copilot `.github/skills/suzi/SKILL.md` + `.github/mcp.json`; Cline `.cline/skills/suzi/SKILL.md` (MCP global only); Devin `.devin/skills/suzi/SKILL.md` + `.devin/mcp_config.json`. Global skill paths live under the harness's home-directory config root (e.g. `~/.claude/skills/suzi/SKILL.md`, `~/.agents/skills/suzi/SKILL.md`, `~/.omp/agent/skills/suzi/SKILL.md`). Config writes are atomic temp-file+rename and preserve existing file permissions.
- `suzi completions <SHELL>`: prints a completion script for `bash`, `zsh`, `fish`, `powershell`, or `elvish` (exact lowercase) to stdout and exits `0`; a missing or unknown shell is a clap usage error (exit `2`). Never writes files or touches the network. Install snippets:

  ```bash
  # bash
  suzi completions bash > ~/.local/share/bash-completion/completions/suzi
  # or for the current shell only:
  source <(suzi completions bash)

  # zsh (ensure ~/.zfunc is in your fpath)
  suzi completions zsh > ~/.zfunc/_suzi

  # fish
  suzi completions fish > ~/.config/fish/completions/suzi.fish
  ```
- Project config (`suzi.toml`): loaded from the working directory by default for runs (also for MCP `run_requests` and UI runs); `--config <path>` overrides it and `--discover-config` opts into searching parent directories for the closest `suzi.toml` (stopping after the nearest `.git` directory or filesystem root). In MCP `run_requests`, `discover_config` is confined to the server root. A missing implicit config is fine; an explicit missing path, unreadable file, malformed TOML, unknown key, invalid value, or unknown `--env` is a config error (exit 2) before any request or network call. Effective settings precedence: CLI flags > selected environment > `[defaults]` > built-in defaults. Relative `env_file`, `cacert`, `client_cert`, and `client_key` paths in the config resolve from the directory containing the config file; CLI paths and the secret store root stay relative to the working directory. `[secrets] backend` selects `"file"` (default), `"keyring"`, or `"command"`; unknown keys/values are config errors naming the config path. `[secrets.commands]` maps valid secret names to arrays of strings: the program followed by its arguments, run directly without a shell, with closed stdin and a 30-second timeout; a program path containing `/` or `\` resolves from the config file's directory while bare names use `PATH`. Output over 1 MiB is rejected. Trailing one newline is trimmed; empty or non-UTF-8 output fails the request. Failures report only the secret, program, and exit code or timeout, never stdout or stderr. Values are cached once per run and redacted, and process env/env-file values still win without running the command. `secret set`/`rm` reject the command backend; `secret list`, `check`, and `doctor` never run commands. Project configs that define `[secrets.commands]` or project `[[redact.allow]]` entries require approval: run `suzi trust [--config <path>] [--discover-config]` to store the SHA-256 hash of the selected [secrets] backend and those canonical entries at `$XDG_CONFIG_HOME/suzi/trust.toml` or `~/.config/suzi/trust.toml`, keyed by the configured absolute config path (without resolving symlinks), outside the repository. Any change changes the hash and needs approval again; set `SUZI_TRUST=1` to opt in for CI. MCP and the UI cannot approve; without approval the config is a config error before any command runs. `[policy]` `allow_hosts` and `[policy.environments.<name>]` `read_only` are also read from the user config at `$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml`; the stricter rule wins (a host must match both allow lists when both set them, and `read_only = true` in either config applies), so project config cannot loosen user policy. `[redact]` adds team redaction rules (`keys`, `headers`, `variables`, `packs`, `[[redact.rules]]` with named `pattern` or `jsonpath`); `[[redact.allow]] jsonpath = "..."` is accepted in the user config outside the repo (`$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml`) or in project `suzi.toml` after `suzi trust` approval (or `SUZI_TRUST=1` in CI); an unapproved project entry is a config error. Limits: at most 128 key/header/variable entries, globs 1..=128 bytes, at most 64 regex/JSONPath rules combined with per-request `@redact` directives, regex 1..=512 bytes with a bounded compiled size and rejected if it matches empty text, JSONPath 1..=256 bytes, packs support `"pii"`. An allow path skips automatic findings at that JSON path, never resolved secrets, captures, or cookies. All keys in `[environments.<name>]` except `env_file` are plain `{{name}}` variables (valid identifiers with string values); `read_only` belongs under `[policy.environments.<name>]`, and a non-string value under `[environments.<name>]` is an error; they are never secrets and never redacted at run time unless named in `redact.variables`, but `config show` always redacts every `env_vars` value as `***`. `suzi env list [--json]` lists only `[environments.<name>]` names; `suzi config show [--json]` prints effective redacted settings (`config`, `discovered`, `env`, and `settings` including paths, backend, `secret_commands`, `secret_hosts`, `policy`, redacted `env_vars`, and `redaction`). **Never put secret values in `suzi.toml`** — use `SUZI_SECRET_<NAME>` in an env file, process environment, or `suzi secret set`.
- `suzi secret set NAME`: stores a secret in the configured backend (file store by default, or the project-scoped OS keyring when `[secrets] backend = "keyring"` in `./suzi.toml`; hidden prompt on a TTY, one line on piped stdin). Only the name is printed; secret values and keyring failures never print values, and failures are config errors (exit 2). The `command` backend is read-only and rejected before reading a value.
- `suzi secret list [--json]`: prints stored secret names sorted, one per line, or as `{"secrets":[...]}` with `--json` (names only). Reads only the current project's keyring index when keyring mode is selected; with the command backend it prints configured `[secrets.commands]` names without running commands. MCP `list_secrets` is the read-only equivalent (names only, never values, never creates `.suzi/` or `.gitignore`; malformed or unapproved config is a tool error).
- `suzi secret rm NAME`: removes the named secret from the configured backend (printing only the name); removing a missing name is idempotent and exits `0`; an invalid name is a config error (exit `2`). Secret commands load `./suzi.toml` from the working directory to choose the backend (there is no `--config` flag on `secret`); the command backend is read-only.
- `suzi trust [--config <path>] [--discover-config]`: approves the project config's `[secrets] backend`, `[secrets.commands]` programs, and `[[redact.allow]]` entries, printing `trusted <config>` and storing the hash outside the repo as described under Project config. It exits `2` when no config exists, the config is invalid, there is nothing to approve, or the trust file is malformed. Any change to those entries requires running it again; `SUZI_TRUST=1` opts in for CI without stored approval. MCP cannot approve.
- `--json`: one JSON document on stdout:
  `{"results":[{file,name,method,url,status,duration_ms,timing:{dns_ms,connect_ms,headers_ms,download_ms},assertions:[{expr,passed,actual}],error,response:{status,headers,body,truncated}}],"summary":{total,passed,failed},"redactions":[{where,rule,count}]}` (plus top-level `warnings` only when dependency expansion adds a potentially mutating request; warnings are redacted, and human output prints matching `WARN  ...` lines before the summary).
  `redactions` is always an array with no values in it, grouped by location and rule: response JSON paths such as `$.data.pin` (root `$` for non-JSON response/request text), `header:<lowercase-name>`, `file`, `name`, `method`, `url`, `error`, `assertion`, `request`, `stream`, `websocket`, `download`, and `warning`. `where` and `rule` are redacted with a reporting redactor that also includes contextual values, so no hidden value appears in them. `count` is the number of matches found for that rule at that location: detection scans stored result fields before body-limit truncation and compact omission, reports contextual findings once per distinct field finding, and covers header names, dry-run step names/conditions, and WebSocket names and direction groups; a value hidden only because a body was cut short may have no separate entry. For streamed responses, matches are recorded from raw event data before events and the rewritten body are redacted. It covers secrets, captures, configured rules, and PII packs; `suzi redact --explain` prints the same shape for standalone text.
  A result has `"unasserted": true` when a response arrived but the request has no assertions, so nothing about it was checked. The field is omitted otherwise. Human output ends that line with `(unasserted)`.
  `status`/`error` are `null` when absent; `response` is omitted unless the HTTP call completed. Response `headers` are lowercased with duplicates joined by `, `. Response bodies are truncated to the effective body limit (default 4096 bytes) with `truncated: true` iff bytes were removed; bounded redaction stops once the limit is exceeded, and non-download response bodies over 4 MiB fail per request. When the request has `# @download <path>`, the response keeps `status`, `headers`, `body: ""`, and `truncated: false`, and adds `download: {path, bytes}` (display path redacted like all other output and exact raw byte count); raw downloaded bytes are never embedded in JSON or human output. Downloads stream to a private random temp file (`0600` on Unix) and may exceed the 4 MiB cap; assertions/captures see up to the first 4 MiB.
  `timing` shows where the time went, in whole milliseconds; a phase that was not measured is `null`, never estimated:
  - `dns_ms`: DNS lookup for the connection that carried the response. `null` for an IP address or a reused connection.
  - `connect_ms`: TCP connect, any proxy tunnel, and TLS handshake for that connection, without DNS. `null` for a reused connection. Through a proxy, `dns_ms` and `connect_ms` describe the connection to the proxy.
  - `headers_ms`: from the start of the send until the response headers arrived (time to first byte). Includes `dns_ms`, `connect_ms`, sending the body, and every redirect; `dns_ms` and `connect_ms` cover only the connection that carried the final response.
  - `download_ms`: from the headers to the end of the body, including decompression, handling stream events, and writing a `@download`. `null` when the body did not complete.

  `timing` covers the last send only, while `duration_ms` keeps including `@retry` attempts, their delays, and a 401 refresh retry; with `@poll`, both cover the last attempt. The field is omitted when no response headers arrived, and with `--replay` and `--dry-run`.
  With `--dry-run`, each result that resolved has `request: {headers, body, truncated}`: the redacted headers and body that human dry-run output shows. Header names are lowercased with duplicates joined by `, `; `body` is `null` when there is none, and follows the body limit and `truncated` marker like a response. `@body-file` and form requests show the same placeholder lines as human output (never file contents), and `@graphql` shows the JSON body that would be sent. Automatic `@auth`/`@oauth` headers are not added, so they are absent. Results with an `error` have no `request`.
- `--compact` (with `--json`): short output for when pass or fail is enough; passing results omit `response` and `timing` and replace `assertions` with an `assertions_passed` count, and the document gains top-level `"compact": true`. Failed results are identical to plain `--json`, and `warnings`, `summary`, and `unasserted` are kept. A passing `@download` or streamed response keeps only `response.download` or `response.stream` (`content_type`, `event_count`). The dry-run `request` object is kept whole. An unasserted response counts as passing, whatever its status, unless `--fail-on-status` fails it. `--body-limit` still caps the bodies of failures; `--verbose` stays ignored with `--json`; `--junit` and incremental `--stream` lines are unchanged. Leave it off when you need a value from a passing response: getting it later means sending the request again. Without `--json` it is a usage error (exit `2`).
- `--junit <path>`: writes a JUnit XML report to `<path>` after the run (never to stdout), with one `<testcase>` per request, testsuite pass/fail counts (`tests`, `failures`), request names/files, and durations in seconds. Failed testcases include the request error and failed assertions (`expr` + actual), redacted and XML-escaped like all other output. Unasserted testcases carry `<system-out>unasserted: ...</system-out>`, and run warnings go in a `<system-out>` of the suite. Works with or without `--json`; existing stdout and exit codes are unchanged. If the file cannot be written, suzi prints a config error to stderr and exits `2` without printing normal output; parse/config errors from the run itself exit `2` and write no report.

## Starting a project

`suzi init [--json]` adds a small working example to the current directory, so a new project reaches a passing request in two commands, offline:

```bash
suzi init
suzi run example.http --replay example-fixtures
```

- It creates `suzi.toml`, `example.http`, and a saved response in `example-fixtures/`, and makes `.gitignore` cover `.suzi/`: it appends that one line when no project `.gitignore` rule covers it yet, and changes nothing else in the file.
- Existing files are never overwritten and symlinks are never followed; both are listed as skipped, with the reason. If you already have a different `example.http`, the saved response is skipped too.
- To send the example over HTTP, run `suzi mock example-fixtures --port 4000`, then `suzi run example.http --env local`.
- `--json` prints `{ok, created: [path], updated: [path], skipped: [{path, reason}], errors: [{path, message}], next}`. `next` is the command to run next: the replay above, or `suzi doctor` when the example cannot run as it is.
- Exit `0`, also when files were skipped; `2` when a file could not be written. The other files are still written.

## Checking the setup

`suzi doctor [--json]` reports every setup problem of the project in the current directory at once. It is read-only: it writes nothing, sends no HTTP, prints secret names but never values, and does not open the OS keyring or run command secret programs. Exit `2` when a finding is an error, `0` otherwise.

`--json` prints one document:

```json
{
  "ok": false,
  "version": "2.4.0",
  "files": 1,
  "requests": 2,
  "environments": ["dev"],
  "findings": [
    {
      "code": "missing_secret",
      "severity": "error",
      "file": "api.http",
      "line": 4,
      "message": "secret `api_token` is not set",
      "fix": "run `suzi secret set api_token`, or set `SUZI_SECRET_API_TOKEN` in the environment or an env file"
    }
  ]
}
```

Every finding has a `fix`; `file` and `line` are `null` when they do not apply. A code always has the same severity:

| Severity | Codes |
| --- | --- |
| `error` | `invalid_config`, `parse_error`, `invalid_request` (`@stream` with `@download`), `unreadable_file`, `unreadable_default_env_file`, `missing_tls_file`, `missing_secret`, `invalid_secret_name`, `unreadable_secret_store`, `secret_store_not_ignored` |
| `warning` | `unasserted_request`, `undefined_variable`, `unbound_secret`, `duplicate_name` (as in `suzi check`), `unreadable_env_file` (of one environment), `environment_missing_variable` (requests use it and another environment defines it), `env_file_not_ignored` (an env file with `SUZI_SECRET_*` values), `gitignore_entry_missing`, `stale_skill`, `unreadable_skill`, `no_requests` |
| `info` | `secrets_not_checked`, `not_a_git_repository`, `skill_not_installed` |

- A secret counts as set when the process environment, any configured env file, or the file store has it. With the keyring or command backend (doctor does not run commands) or a broken `suzi.toml`, the remaining names are listed under `secrets_not_checked` instead of being called missing.
- `.gitignore` files, `.git/info/exclude`, and global excludes count for what git ignores. `doctor` does not notice files that are already committed.
- The skill is checked for every harness that has it installed in the project, not in the home directory.
- With `--error-json`, each error is also written to stderr as an error envelope.

## Updating

`suzi update [--check|--skills] [--json]` replaces the running binary with the latest GitHub Release and refreshes the skills suzi installed.

- **Binary:** the archive is downloaded over HTTPS, must match the release's `SHA256SUMS`, and must run and report its version before it takes the old binary's place. On any error the old binary stays. The checksum comes from the same release, so it does not prove who built the archive; see the install guide to verify the attestation.
- **Other installers:** a binary from Homebrew, Nix, a system package, `cargo install`, or a source build is not replaced. The command exits `2` and says how to update it.
- **Skills:** every skill already installed in the current project or the home directory is brought to the new version; none is added. A skill you edited, or one installed by a later suzi, is left alone and reported. suzi records the version and file hashes in `.suzi-skill.json` next to `SKILL.md`; commit it with the skill.
- `--check` only reports whether a newer release exists: exit `0` when up to date, `1` when there is one.
- `--skills` only refreshes skills, with no network access. Run it after updating with a package manager.
- `--json` prints `{version, previous, updated, skills}`; with `--check`, `{version, latest, update_available}`; with `--skills`, `{version, skills}`. Each skill has `harness`, `scope`, `path`, `status` (`up_to_date`, `updated`, `edited`, `newer`, or `error`), and sometimes `detail`.
- Exit `0` on success, `2` on an error, including a skill that could not be refreshed.
- Restart running agents afterwards: a running `suzi mcp` keeps the old version.

**Update notice.** At most once a day, `suzi run` asks GitHub for the latest version number and prints one line on stderr when there is a newer one. It installs nothing and sends no data about you, your project, or your version. It runs only when stdout and stderr are terminals, and never with `CI` set, `--json`, `--error-json`, `--dry-run`, `--replay`, or `--watch`, or in `suzi mcp`. Set `SUZI_NO_UPDATE_CHECK=1` to turn it off.

## Checking files

`suzi check [PATH|-] [--json] [--no-ignore]` reports every problem in the matching `.http` files at once, where `run` and `list` stop at the first parse error. It sends no requests and never opens the secret store. After an error it recovers at the next directive, header, or `###`. Exit `2` when there are errors, `0` when there are none; warnings do not change the exit code.

`--json` prints one document (MCP `validate` returns the same one):

```json
{
  "ok": false,
  "files": 1,
  "requests": 2,
  "errors": [
    {
      "code": "parse",
      "file": "api.http",
      "line": 3,
      "message": "malformed @timeout directive: `soon`",
      "expected": "# @timeout <secs>",
      "hint": "expected syntax: # @timeout <secs>"
    }
  ],
  "warnings": [
    {
      "code": "undefined_variable",
      "file": "api.http",
      "line": 9,
      "request": "get-user",
      "message": "variable `usr_id` is not defined by ..."
    }
  ]
}
```

- `ok` is `true` when `errors` is empty. `requests` counts requests with errors too.
- Error `code` is `parse`, `config` (a broken `suzi.toml` or `--data` file, or `@stream` combined with `@download`), or `io` (an unreadable `.http` file). `expected` is the syntax for a malformed line, otherwise `null`. `hint` suggests a fix, or is `null`.
- Warning `code` is one of:
  - `unasserted_request`: the request has no `# @assert` or `# @snapshot`.
  - `undefined_variable`: nothing defines a plain variable by the time a request uses it. File variables, captures from earlier requests, every `suzi.toml` environment, configured env files, the process environment, built-ins, and `??` defaults all count. Values you only pass with `--var`, `--env-file`, or `--config` are not known to `check`; columns of a `--data` file are when you pass it to `check` too. Each variable is reported once per file.
  - `unbound_secret`: a `{{secret:NAME}}` reference has no `[secrets.hosts]` entry in `suzi.toml`. Unbound secrets still work in 2.x; 3.0 will require binding. Reported once per file and secret.
  - `duplicate_name`: an earlier request in the same file has the same name.
  - `unreadable_env_file`: a configured env file could not be used, so undefined variables were not checked.
- `line` is `null` when a problem is not tied to a line; `request` is `null` for `unreadable_env_file`.
- Messages for malformed `@auth`, `@oauth`, and `@form-field` lines leave out the rejected text, which may hold credentials. `SUZI_SECRET_*` values from the process environment and configured env files are redacted.

With `--error-json`, each error is also written to stderr as an error envelope.

## Coverage and response checks

`suzi coverage --spec <FILE> [PATH|-] [--fail-under <PERCENT>] [--json] [--no-ignore]` reports which operations of an OpenAPI document (YAML or JSON; 3.x or Swagger 2.0) the matching `.http` files test. It sends nothing, resolves no secrets, and never fetches a remote `$ref`.

- An operation is `tested` when at least one request has its method and path. `untested` lists the others.
- `unmatched` lists requests that belong to no operation, with the reason. `unasserted` lists requests that match an operation but have no `# @assert` or `# @snapshot`; they still count as tested.
- Paths match with or without a base path from `servers` (or `basePath`), so `{{base}}/users`, `http://localhost:3000/users`, and `https://api.example.com/v1/users` can all be `/users`. The host, query, and fragment are ignored.
- File variables are replaced by their values. A segment with any other variable, such as `/users/{{id}}`, matches a path parameter but not a fixed segment.
- The most specific path wins, so `/users/me` is not counted for `/users/{id}`. As in OpenAPI, the path is chosen before the method.
- `--json` prints `{spec, summary: {operations, tested, untested, percent, requests, unmatched, unasserted}, tested: [{method, path, operation_id, requests: [{file, name}]}], untested: [same], unmatched: [{file, name, method, url, reason}], unasserted: [{file, name, method, path}], warnings: [string]}`. URLs omit the query, and secrets show as `***`.
- Exit codes: `0` when the report was made, whatever the coverage; `1` when less than `--fail-under <PERCENT>` (0 to 100) of the operations is tested; `2` for usage errors, unreadable or invalid files, and a document without operations.

`suzi run --spec <FILE>` checks each live or replayed response against an OpenAPI 3.x document. The operation is found as in `suzi coverage`, using the URL that was sent. Results are ordinary assertions named `spec <METHOD> <path> ...`, so they fail the run (exit `1`) and appear in every output like `# @assert`:

- `status`: the status is documented, exactly, as a range such as `2XX`, or by `default`.
- `<status> content type`: the `Content-Type` is documented for that status, exactly or by a wildcard. Skipped when the response documents no content.
- `<status> body`: a JSON body matches the schema. Failures name the path, such as `$.items[0].id: expected integer, got string`, and never the value.

What cannot be checked is never a passed assertion. It is listed in `warnings` (also in JUnit, as suite `<system-out>`) and does not fail the run:

- Requests that match no operation, operations without `responses`, streams, `@download` bodies, and bodies that are not JSON.
- Schemas with keywords suzi does not support, such as `propertyNames` or `unevaluatedProperties`, regular expressions it cannot run (lookaround), and external or unresolved `$ref`s. Mismatches found in the rest of the schema still fail.
- `format` is an annotation: the body can pass, and its `actual` and one warning say that `format` was not checked.

In OpenAPI 3.0, `nullable: true` allows `null` wherever it is written, also next to `$ref`, `allOf`, or `enum`. A missing `required` property is allowed when it is `writeOnly`. `# @poll` waits only for `# @assert` lines, and `--fail-on-status` still applies to requests without them. A result with any `spec` assertion is not marked `unasserted`.

## Data-driven runs

`--data <FILE>` runs the whole selection once per row, with the columns as plain variables. The extension picks the format:

| Extension | Content |
| --- | --- |
| `.csv` | Comma-separated with a header row. Cells may be quoted (RFC 4180), so they can hold commas, `""` quotes, and line breaks. |
| `.json` | An array of objects. |
| `.ndjson`, `.jsonl` | One object per line. |

```bash
suzi run api.http --request get-user --data users.csv
suzi check api.http --data users.csv   # count the columns as defined variables
```

**Files**

- Files are UTF-8; a UTF-8 byte-order mark is ignored and any other encoding is refused. The limits are 10,000 rows and 16 MiB. Blank lines are skipped.
- Column names must be variable names (`[A-Za-z_][A-Za-z0-9_]*`). Spaces around CSV column names are dropped; spaces in cells are kept.
- Every CSV row needs as many cells as the header. An empty cell is an empty string. A missing JSON key or `null` leaves the variable unset for that row, so a file variable or `??` default applies. Other JSON values are used exactly as written: `1.50`, `true`, `{"a": 1}`.
- An unusable file, including one without rows, exits `2` before any request. Errors name the row, line, or column, never a cell value.

**Variables**

- Precedence is captures > `--var` > columns > file variables > the rest. For `--with-deps`, columns count like file variables.
- Cells are literal text: `{{name}}` or `{{secret:NAME}}` in a cell is sent as written. Cells are not redacted, so keep secrets in the secret store and reference them from the `.http` file.

**Expected values**

A column can also hold what to expect, because [assertion values take variables](#assertion-values):

```csv
id,expected
1,200
999,404
abc,4xx
```

```http
# @name get-user
# @assert status == {{expected}}
GET {{base}}/users/{{id}}
```

**Rows**

- Each row is a separate pass: captures, cookies, and OAuth tokens never reach another row, so a browser login is repeated for each row. Open connections are reused.
- Rows run in order. With `--jobs <N>` rows also run in parallel, and output keeps row order. `--fail-fast` stops the whole run at the first failure in any row.
- JSON results have a 1-based `row`, not counting the header. Human output, JUnit test cases, and streamed event lines show `get-user [row 2]`, and `--error-json` has `context.row`. Secrets and captures of every row are redacted in the whole output.
- `# @snapshot` keeps one file per row, `<request>@row-<N>.json`. Files follow the row number, so add new rows at the end.
- `--dry-run` prints every row, and `--watch` also re-runs when the data file changes.
- Sessions (`--session` or `[defaults] session`), `--record`, `--replay`, and requests with `# @download` are refused (exit `2`), because rows would share cookies or files.

## Streaming

- `--stream` auto-detects live SSE (`text/event-stream`) and NDJSON (`application/x-ndjson`) responses and emits redacted events incrementally; other content types run buffered. `# @stream` before a request line requires streaming and fails the request on other content types; it cannot combine with `@download`. `--dry-run` and `--replay` never stream.
- Each complete event is emitted as `STREAM  <request>  event=<1-based index>  +<elapsed_ms>ms` followed by two-space-indented redacted data lines. Incremental events go to stdout in human mode and to stderr with `--json` so stdout stays one JSON document; with `--json --error-json` incremental lines are omitted so stderr stays JSON-only. Events are redacted with known values and response credentials; a tail that could start a supported whole-value spelling is held back with its owning pending event (original index and time). If the next event continues the spelling, the tail is carried into it and both are redacted together; otherwise the tail is released back to its event and the next event is unchanged. A trailing held tail at stream end becomes `***`; no synthetic event is added, and the aggregated `response.body` is rewritten to match the redacted events so split pieces do not leak there either. If any selected request has `@capture`, incremental output is suppressed for the whole run (final output is still redacted). MCP `run_requests` with `stream=true` returns only the aggregated `response.stream` object (`content_type`, `event_count`, `events` with `index`, `elapsed_ms`, `data`); JSON responses include `response.stream` and `response.body` remains the aggregated raw body.

## WebSocket

`WEBSOCKET <url>` runs a scripted exchange. The body is a list of steps: text is one message to send; `===` ends a message; `=== wait-for-server` waits for the next message; `=== expect <name> <condition>` waits for a message that meets a `jsonpath`, `body`, or `schema` condition, skips others, and names it; `=== expect-close [code]` waits for the server to close and must be last. Each step continues after the last message received. HTTP bodies that contain `===` are unchanged.

- **Handshake:** suzi sets `Upgrade`, `Connection`, and the `Sec-WebSocket-*` key and version, rejects files that set them, and checks the reply. `Sec-WebSocket-Protocol` is yours to set. `ws`, `wss`, `http`, and `https` URLs work. It uses HTTP/1.1, does not follow redirects, and offers no compression. `--cacert`, client certificates, cookies, `@auth`, `@oauth`, and proxies apply; a rejected OAuth token is not refreshed. `wss` goes through a proxy with `CONNECT`; `ws` through `HTTP_PROXY` is a plain `GET`, which some proxies refuse.
- **Variables:** all steps are resolved before connecting, so a message cannot use a value received in the same exchange.
- **Checks:** each `expect` and `expect-close` adds a result to `assertions`. `# @assert message <name> (jsonpath|body|schema) ...` and `# @capture <var> = message <name> (jsonpath <expr> | body regex <pattern>)` read a named message. `status`, `header`, and `duration` work as usual. If a step fails, the assertions and captures of the request are not evaluated.
- **Refused upgrade:** any status other than `101` is an ordinary response. Without steps its assertions decide; with steps the request fails.
- **Timeouts and retries:** `# @timeout`, `--timeout`, or the default covers the whole exchange. `# @retry` repeats only the handshake.
- **Ending:** after the last step suzi closes with code `1000` and waits up to one second for the reply.
- **Limits:** received messages may total 4 MiB and 10,000. Only text can be sent. A binary message is reported by size and matches no condition.
- **Not supported:** `@body-file`, `@form-*`, `@download`, `@graphql`, `@stream`, `@redirects`, `@poll`, and `@snapshot` are parse errors. `suzi export` refuses these requests, and `suzi coverage` and `--spec` ignore them.
- **MCP:** every `WEBSOCKET` request needs `allow_mutating=true`.

JSON output has `status: 101`, an empty `body`, and a `websocket` object. `--compact` drops `messages` of passing requests, and `--body-limit` covers the total message text:

```json
"websocket": {
  "sent_count": 1,
  "received_count": 1,
  "close": {"code": 1000, "reason": "", "by": "client"},
  "messages": [
    {"index": 1, "direction": "sent", "elapsed_ms": 4, "data": "{\"type\":\"init\"}"},
    {"index": 2, "direction": "received", "elapsed_ms": 9, "name": "ack", "data": "{\"type\":\"ack\"}"}
  ]
}
```

Binary messages have `binary_bytes` instead of `data`. Human output shows counts, and the last message of a failed request; `--verbose` lists all messages. Messages appear when the request ends, not live. `--dry-run` lists the resolved steps in `request.steps`, and `suzi list --detailed --json` in `steps`.

**Redaction:** each whole message and the close reason are scanned and redacted, after all values of the run are known. If a known value is split over several messages of one direction, all text in that direction is shown as `***`. A value split between JSON wrappers is not detected.

**Fixtures:** `--record` saves the received messages and the server's close, not the sent ones. An exchange with a failed step is not saved. `--replay` runs the steps against them with no network. `suzi mock` skips them.

## gRPC

`GRPC (http|https)://<host>/<package.Service>/<Method>` makes a unary call. The body is the request message in the [JSON form of protobuf](https://protobuf.dev/programming-guides/json/); no body means an empty message. Unknown fields are errors.

- **Schema:** `# @proto <file.proto> [<import-dir>...]` is required. Paths are relative to the `.http` file, cannot leave its directory, even through symlinks, and cannot contain spaces. Imports are looked up in the directory of the `.proto` file, then in each directory above it up to the one of the `.http` file, then in the import directories. The standard `google/protobuf` files are built in. Only files that end in `.proto` are read, up to 4 MiB each. Server reflection is not supported.
- **Status:** `status` is the gRPC code everywhere: in assertions, captures, output, and fixtures. Assertions accept `0` to `16` or a name such as `OK` or `NOT_FOUND`. As with HTTP, an error status fails a request only through an assertion or `--fail-on-status`. An answer that is not gRPC, such as an HTML error page, is an error.
- **Metadata:** request headers are sent as metadata; the values of `-bin` headers must be Base64. suzi sets `content-type`, `te`, `grpc-timeout`, and the encoding headers, and rejects files that set them. Trailers are added to the response headers, and `grpc-message` is decoded.
- **Response:** the body is JSON with lowerCamelCase names, 64-bit integers as strings, `bytes` as Base64, enums by name, and fields that have their default value. It is empty when the status is not `OK`.
- **Transport:** HTTP/2 only, without redirects, cookies, or compression. `--cacert`, client certificates, `@auth`, and `@oauth` apply, and `UNAUTHENTICATED` refreshes an OAuth token as `401` does. `https` goes through a proxy with `CONNECT`. `http` through `HTTP_PROXY` needs a proxy that accepts HTTP/2, which few do; list the host in `NO_PROXY`.
- **Timeouts and retries:** `# @timeout`, `--timeout`, or the default covers each attempt and is sent as `grpc-timeout`. `# @retry` repeats after transport errors and `UNAVAILABLE`. `# @poll` works as usual.
- **Limits:** one response message of up to 4 MiB. Streaming methods are errors.
- **Not supported:** `@body-file`, `@form-*`, `@download`, `@graphql`, `@stream`, and `@redirects` are parse errors. `suzi export` refuses these requests, and `suzi coverage` and `--spec` ignore them.
- **Offline:** `suzi check` compiles the `.proto` file, and checks the method and, without templates, the body. `--dry-run` checks the resolved body. `--replay` needs neither the server nor the `.proto` file. `suzi mock` skips gRPC fixtures.
- **MCP:** every `GRPC` request needs `allow_mutating=true`.

**Redaction** works on the JSON and the metadata, and also finds secrets inside Base64 `bytes` fields and `-bin` metadata.

## Structured errors

CLI commands accept a global `--error-json` flag (alias `--json-errors`) before or after the subcommand. By default errors remain human-readable `error: ...` lines on stderr (some followed by a `hint:` line) and exit codes are unchanged (`0` success, `1` request failure/missing variable, `2` usage/parse/config/no-match). With `--error-json`, errors are emitted as one JSON object per stderr line with the envelope:

```json
{"error":{"code":"parse","message":"bad.http:1: ...","context":{"command":"run","file":"bad.http","line":1}}}
```

An error that suzi can suggest a fix for also has a `hint` string, printed as an indented `hint:` line in human output: the closest request, tag, environment, or directive names (or up to five existing ones), or the expected syntax of a malformed line:

```json
{"error":{"code":"no_match","message":"no requests match selection: --request `aa`","hint":"did you mean request `a`?","context":{"command":"run"}}}
```

Hints never repeat rejected input and leave out names that contain a known secret. Over MCP they name only requests and environments the list tools already show.

Stable codes: `parse` (malformed `.http`/directive, `file` + `line`), `config` (malformed/invalid config, env file, backend, session, TLS, or fixture; `file`/`line`/`column` when known), `usage` (clap/argument/option/glob/secret-name/guard errors; optional `argument`), `no_match` (empty selection or directory), `missing_var` (missing plain variable or secret per request; `request`, `file`, `variable`), and `transport` (send/response-read or request-build failure; `request`, `file`). Additional coherent codes: `assertion`, `capture`, `io`, `cancelled`, `internal`. Context fields are optional: `command`, `tool`, `argument`, `file`, `line`, `column`, `request`, `variable`, `environment`. Envelopes and context use the run's known-value redaction; resolved secrets/captured values never appear. Fatal exit-`2` errors print one envelope line on stderr and no stdout; `run` exit-`1` failures keep normal stdout (human or `--json` document) and emit one envelope line per failed request on stderr. Help/version output and successful `--json` stdout are unchanged.

MCP tool errors (`isError: true`) carry the same envelope object in both `content[0].text` and `structuredContent`, with `context.tool` set (plus safe `argument`, `file`, `line`, `column`, `request`, `row`, `variable`, `environment` when known); invalid argument values are sanitized and no secret values are returned. Unknown argument names are rejected, and the error lists the accepted ones. Successful MCP payloads and `structuredContent` are unchanged. `run_requests` per-request `missing_var`, `transport`, assertion, capture, and fixture/download failures remain in the successful JSON run document with `isError: false`; CLI `--error-json` exposes those failures as coded envelopes.

## Project config

`suzi run` loads `suzi.toml` from the working directory by default; `--config <path>` overrides it, `--discover-config` opts into searching parent directories for the closest `suzi.toml` (stopping after the nearest `.git` directory or filesystem root), and `--env <name>` selects a named environment. Explicit `--config` always wins over discovery. A missing implicit config is fine; an explicit missing/unreadable file, malformed TOML, unknown key, invalid value, or unknown `--env` exits `2` before any request or network call.

```toml
[defaults]
timeout_secs = 30
body_limit = 4096
session = "dev"
env_file = ".env.local"
cacert = "ca.pem"
client_cert = "client.pem"
client_key = "client.key"

[secrets]
backend = "keyring"

[secrets.hosts]
api_token = ["api.example.com", "*.staging.example.com"]

[policy]
allow_hosts = ["*.example.com", "localhost"]

[policy.environments.prod]
read_only = true

[redact]
keys = ["pin", "iban", "*_passcode"]
headers = ["X-Acme-*"]
variables = ["customer_email"]
packs = ["pii"]

[[redact.rules]]
name = "acme-key"
pattern = "acme_[a-z0-9]{32}"

[[redact.rules]]
name = "national-id"
jsonpath = "$.customer.national_id"

[environments.dev]
env_file = ".env.dev"
base_url = "http://localhost:3000"

[environments.prod]
env_file = ".env.prod"
base_url = "https://api.example.com"
```

- Allowed keys are `[defaults]` `timeout_secs`, `body_limit`, `session`, `env_file`, `cacert`, `client_cert`, `client_key`, `[secrets]` `backend`, `[secrets.commands]` `<secret>` arrays of strings, `[secrets.hosts]` `<secret>` arrays of host names, `[policy]` `allow_hosts`, `[policy.environments.<name>]` `read_only`, and `[environments.<name>]` `env_file` plus arbitrary plain string variables (valid identifiers, e.g. `base_url`). `body_limit` is a non-negative integer or `"full"`; invalid values are config errors (exit 2). `[secrets] backend` is `"file"` (default), `"keyring"`, or `"command"`; other values, non-strings, or unknown keys under `[secrets]` are config errors (exit 2) naming the config path. `[secrets.commands]` keys must be valid secret names and values must be non-empty arrays of strings with a non-empty program and no NUL bytes. `[secrets.hosts]` keys must be valid secret names and values are arrays of exact ASCII hosts or leading `*.` wildcard patterns (use punycode `xn--` for internationalized domains; no scheme, path, or port; invalid entries are config errors). `[policy] allow_hosts` accepts the same array of exact hosts or `*.` wildcard patterns, and `[policy.environments.<name>] read_only` must be a boolean; invalid types, patterns, or unknown keys are config errors (exit 2). `client_cert` and `client_key` must be set together; a config with only one is a config error (exit 2). `[defaults] session` must match `[A-Za-z0-9_.-]+`; invalid names are config errors (exit 2).
- `[secrets.hosts]` binds each secret to the ASCII hosts that may receive it, case-insensitively; use punycode (`xn--`) for internationalized domains, and `*.staging.example.com` matches subdomains but not the apex. Bound secrets require HTTPS (or `wss`) except on loopback (`localhost`, `127.0.0.0/8`, `::1`); plain HTTP to loopback is refused when `HTTP_PROXY`/`ALL_PROXY` applies unless `NO_PROXY` excludes that host. Before any send and at every redirect hop, suzi checks the URL, method, and secret names for HTTP, WebSocket, gRPC, and OAuth token URLs; a refusal fails before the offending send and is shown by `--dry-run`. Requests whose only sensitive content is bound secrets may follow a cross-origin redirect to another allowed host; other sensitive requests keep same-origin redirect protection. Unbound secrets still work in 2.x and `suzi check`/`suzi doctor` warn (`unbound_secret`); 3.0 requires binding.
- `[policy] allow_hosts` restricts every request URL, even without secrets, for HTTP, WebSocket, gRPC, OAuth authorize/token URLs, and every redirect hop; project and user config both apply when either sets it, so a host must match both lists. `[policy.environments.<name>] read_only = true` blocks live mutating actions for the selected environment (non-GET requests, GET with `@download`, OAuth token exchange, and `--update-snapshots`); `--dry-run` and GET requests still work, and `read_only` wins over MCP `allow_mutating=true`. Both checks run through `src/policy.rs` for the CLI, MCP, and UI; `read_only` in the user config cannot be loosened by project config, and `read_only` must be under `[policy.environments.<name>]`, not `[environments.<name>]`.
- Effective settings precedence: CLI flags (`--timeout`, `--body-limit`, `--env-file`, `--cacert`, `--client-cert`, `--client-key`, `--session`) > selected environment (`env_file`) > `[defaults]` > built-in defaults.
- `[secrets] backend = "keyring"` selects the OS credential store scoped to the canonicalized working directory (project root); it does not read or create `.suzi/secrets.local.toml` and is isolated per project root. The keyring stores a project-scoped name index so `secret list` works without scanning unrelated credentials. `[secrets] backend = "file"` keeps the existing plaintext local store and never touches the OS keyring.
- `[secrets] backend = "command"` resolves `{{secret:NAME}}` by running `[secrets.commands]` `NAME` directly without a shell, with closed stdin and a 30-second timeout; a relative program path containing `/` or `\` resolves from the config file's directory (bare names use `PATH`), and output over 1 MiB is rejected. The program and arguments are run as written; stdout is trimmed of one trailing newline and cached once per run; exit failures and timeouts report only the secret, program, and exit code/timeout, never stdout or stderr. Empty or non-UTF-8 output fails. `secret set`/`rm` reject this read-only backend; `secret list`, MCP `list_secrets`, `check`, and `doctor` never run command programs. Project `[secrets.commands]` and project `[[redact.allow]]` entries require `suzi trust` approval or `SUZI_TRUST=1` in CI; the hash lives in `trust.toml` in the user config directory outside the repo, changes need re-approval, and MCP/UI cannot approve.
- Environment keys other than `env_file` are plain `{{name}}` variables with precedence captures > `--var` > `--data` columns > file `@name` vars > process environment > selected environment > env file. They are never secrets and never redacted at run time unless listed in `[redact] variables`; `suzi config show` always redacts every `env_vars` value as `***`. Never put secrets in `suzi.toml`; secret precedence is unchanged (process env `SUZI_SECRET_<NAME>` > env file `SUZI_SECRET_<NAME>` > configured secret backend).
- Relative `env_file`, `cacert`, `client_cert`, and `client_key` paths in the config resolve from the config file's directory. CLI paths and the secret store root (`.suzi/secrets.local.toml` under the working directory, or the keyring project scope for that working directory) stay as before.
- `--dry-run`, `--replay`, `--record`, JSON/human/JUnit output, MCP `run_requests`, and UI runs load the config from the working directory (or an explicit `--config`, or upward with `--discover-config`) and honor the resolved settings; config errors abort before any request or network call.

## Transport

- HTTP/2 is negotiated via ALPN over TLS when the server supports it (reqwest `http2` feature); HTTP/1.1 is used otherwise.
- Compressed responses (`Content-Encoding: gzip`, `deflate`, `brotli`) are decoded automatically.
- Standard proxy environment variables are honored: `HTTP_PROXY`, `HTTPS_PROXY` (via HTTP `CONNECT`), and `NO_PROXY` (with `ALL_PROXY` also supported by reqwest's system proxy support).
- Response bodies are decoded to text with the `Content-Type` charset (for example ISO-8859-1, Shift_JIS, or UTF-16), and a byte-order mark overrides it and is removed. A missing, unknown, or clearly wrong charset means lossy UTF-8. SSE and NDJSON are always UTF-8. Assertions, captures, redaction, and output all use the decoded text; the 4 MiB cap counts received bytes.
- Mutual TLS: a configured client certificate/key identity (`--client-cert`/`--client-key` or `[defaults] client_cert`/`client_key`) is presented on every live request, including `@oauth` token acquisition and refresh. Validation happens before any request; `--dry-run` validates the files, while `--replay` does not read them.
- Client identity PEM constraints: the certificate file holds one or more PEM `CERTIFICATE` blocks (leaf first, then any chain certificates); the private key file holds one unencrypted private key block accepted by reqwest/rustls `Identity::from_pem` — PKCS#1 RSA (`RSA PRIVATE KEY`), SEC1 EC (`EC PRIVATE KEY`), or PKCS#8 (`PRIVATE KEY`; algorithm supported by the rustls provider). Other PEM section kinds are rejected, and the key must match the leaf certificate. Key file contents are never printed in errors or output.
- No `--insecure` / certificate-verification-disabling option is provided; TLS verification cannot be disabled. For self-signed or local servers, pass the CA bundle with `--cacert` (and a client identity when the server requires mutual TLS).

## Redirects, retries and per-request timeouts

Per-request directives before the request line:

```http
# @timeout 5
# @redirects 5
# @retry 3 delay=250ms backoff=2
GET {{base}}/flaky
```

- `# @timeout <secs>`: positive integer seconds; overrides `--timeout`/config for that request's execution, its `@oauth` token acquisition, and OAuth refreshes. Duplicate directives are parse errors (`file:line`, exit `2`).
- `# @redact jsonpath <expr>` / `# @redact header <name|glob>` / `# @redact regex <pattern>`: repeatable per-request redaction rules, validated at parse time (JSONPath 1..=256 bytes, header glob 1..=128 bytes, regex 1..=512 bytes, linear time, bounded compiled size, rejected if matching empty text; at most 64 rules combined with config rules). `jsonpath` hides a response JSON value at that path, `header` hides a matching request/response header (case-insensitive), and `regex` hides every match; rules apply only to that request and values found remain redacted in later output. Values found there become known values like other findings. Invalid syntax/patterns/paths exit `2` at parse time.
- `# @redirects <N>`: integer `0..=100` overriding the default redirect limit of `10` for that request. `0` leaves redirect following off and returns the redirect response itself; `N > 0` follows up to `N` hops (a chain exceeding `N` fails the request with a redirect error). Suzi performs redirects itself and checks `[policy] allow_hosts` and the secret-host policy at every hop. `@oauth` token acquisition always keeps the default limit of `10` regardless of the target request's directive. Duplicate directives and malformed values (empty, negative, non-integer, or greater than `100`) are parse errors (`file:line`, exit `2`).
- Requests whose resolved URL, headers, or body contain an unbound secret, captured value, or recognizable literal credential (an authorization/cookie/API-key header, sensitive body field, credential query parameter, or similar), or that send a file body via `@body-file`/`@form-file`, or whose request URL or redirect target matches a stored cookie, or that use a configured client certificate identity, use a same-origin redirect policy: redirects may change paths, but changing scheme, host, or port is stopped before the next request is sent. Requests whose only sensitive content is bound secrets may follow a cross-origin hop when the host-binding and `[policy] allow_hosts` policies allow the next host (and HTTPS, unless loopback); the policy is checked at every hop. Cookies newly set by a response are stored before redirect evaluation and are included in this protection, so a first response cannot set a cookie and leak it to a cross-origin target. The result reports only the target origin (never its path or query) and explains how to handle the redirect; blocked and refused redirects are final failures not retried by `# @retry` or `# @poll`. OAuth token acquisition and refresh use the same host and redirect policy. Automatic `Referer` forwarding is disabled for all HTTP clients. Non-sensitive requests without transport credentials retain the normal redirect policy and limit.
- `# @retry <attempts> [delay=<duration>] [backoff=<factor>]`: `<attempts>` is total attempts including the first (`2..=10`); `<duration>` is a positive integer with an `ms` or `s` suffix (for example `250ms`, `2s`); `<factor>` is an integer `1..=10`. Defaults are `delay=250ms` and `backoff=1`. For a retryable response with a valid `Retry-After` header (delta-seconds or HTTP-date), the delay before the next attempt is the header value capped at 60 seconds (no jitter). Otherwise the delay before attempt N is `delay * backoff^(N-2)` plus bounded jitter up to 20%, capped at 60 seconds. Duplicate directives and malformed values are parse errors (`file:line`, exit `2`).
- Suzi retries only on transport errors and HTTP statuses `429`, `500`, `502`, `503`, and `504`; other statuses are final immediately. Attempts reuse the same resolved request and OAuth token. Intermediate responses are discarded: not evaluated for assertions or captures, not rendered, not scanned for redaction, and not written to fixtures. Only the final attempt produces the result, assertions/captures, redaction scan, and recorded fixture.
- If every attempt ends in a transport error, the request fails with an error naming the attempt count and the last error (redacted in output). A final retryable HTTP status is returned normally for assertion evaluation. `duration_ms` includes all attempts and retry delays, excluding OAuth token acquisition and refresh; a 401 refresh retry counts its target attempts and delays too.
- `--dry-run` and `--replay` make no network calls and perform no retries; `--record` stores only the final target response.

### Polling

`# @poll <attempts> [interval=<duration>]` re-sends the request until every `# @assert` passes, for async jobs, eventually consistent reads, and waiting for a server to start. `<attempts>` is the total (`2..=100`); `<duration>` is a positive integer with `ms` or `s` (default `1s`, at most `60s`).

```http
# @poll 30 interval=2s
# @assert status == 200
# @assert jsonpath $.state == done
GET {{base}}/jobs/{{job_id}}
```

It needs at least one `# @assert` and cannot combine with `# @stream` or `# @download` (parse errors, exit `2`). Transport errors also poll again. Only the last attempt is reported, captured, and recorded, and `duration_ms` and `duration` assertions cover that attempt alone. `# @retry` still applies inside each attempt. Every attempt really sends the request, so be careful polling a mutating one. `--dry-run` and `--replay` never poll.

## Assertion values

The value on the right of an `@assert` can use `{{...}}` templates, with the same precedence, defaults, and built-ins as the request:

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

## Snapshots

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

- **Files:** `<file>.http.snapshots/<request>.json`, next to the `.http` file. A name that is not all lowercase letters, digits, `.`, `_`, and `-` gets a readable form plus a short hash. A [`--data`](#data-driven-runs) run uses `<request>@row-<N>.json`. Two `@snapshot` requests with the same name in one file are a parse error. Give the request a `# @name`: default names change when requests move. Files of removed or renamed requests are not deleted.
- **Updates:** only `--update-snapshots` (MCP `update_snapshots`, which needs `allow_mutating=true`) writes files; add `--request` to limit it. A missing or invalid snapshot fails a normal run. Each written file is listed as a warning. A response that fails another check is not saved. Without other assertions any response is saved, so add `--fail-on-status` to refuse 4xx and 5xx. It cannot combine with `--dry-run`, and works with `--replay`.
- **Compared:** the status and the body, not headers or timing. JSON is compared by structure: key order and formatting do not matter, array order does. Other text is compared exactly and shown by line. Binary bodies and bodies or snapshots over 1 MiB fail the assertion.
- **Ignored paths:** everything after `ignore` is a list of JSONPaths, applied to every match. The value and its type may change, but the field must still exist. They have no effect on a body that is not JSON.
- **Redaction:** known secrets, captured values, and detected credentials are saved as `***`, or as `<redacted number>` and similar when they are not strings. Such a value may differ in the next run, but it must be there, not empty, and of the same type. Capturing a very short value such as `1` hides every number that contains it. If a captured value covers several JSON fields, the snapshot is refused. Diffs are redacted, and limited to 20 lines. [Undetected secrets](#secrets-and-redaction) are saved as they are, so review new files before committing.
- **Output:** a snapshot is one more assertion, `snapshot`, in every output format. `actual` is `match` or the differences; after an update it is `created`, `updated`, or `unchanged`.
- **Other directives:** `# @poll` waits only for `# @assert`; the last response is compared. A `# @stream` body is compared as text. `# @download` cannot be combined (parse error), and inline source (stdin or MCP `source`) fails the assertion because it has no file to keep a snapshot next to. Symlinked snapshot files and folders are refused.

## File format

See `src/skill/references/syntax.md` (or `suzi skill --stdout --reference syntax`) for the directive reference, or run `suzi schema --json` for the machine-readable directive/config schema: file-level `@name = value` variables (top of file, before the first request and any `###`; literal values, duplicates last wins), `###` request separators, `# @name`, `# @tag <name>` (repeatable, `[A-Za-z0-9_.-]+`, duplicates deduplicated, invalid/empty values are parse errors), `# @assert status`/`jsonpath`/`header`/`body`/`duration` (including `matches` regex operators, duration `<`/`<=`/`>`/`>=` ms thresholds, jsonpath `exists` and `type <string|number|boolean|array|object|null>`, and `schema <file-or-inline-json>` JSON Schema validation), `# @capture ... = status`/`body regex`/`jsonpath`/`header`, `# @timeout <secs>`, `# @retry <attempts> [delay=<duration>] [backoff=<factor>]`, `# @auth basic user=<template> password=<template>`, `# @oauth client_credentials|refresh_token|authorization_code|browser ...`, `# @graphql`, `# @graphql-variables <json>`, `# @graphql-operation <name>`, `# @body-file`/`# @form-field`/`# @form-file`, `# @download <path>`, `{{name}}`, `{{secret:NAME}}`, and template transforms `{{base64:...}}`/`{{urlencode:...}}`/`{{json:...}}`. `@assert schema` resolves relative schema files inside the `.http` file directory (regular files up to 1 MiB) and parses/shape-checks inline or file schemas at parse time; validation reports path-only errors capped at eight with known-value redaction, and supports a practical JSON Schema subset (see `docs-src/http-files.md`). Request lines use an uppercase RFC token method (e.g. `M-SEARCH`); header names are RFC tokens and header values are visible ASCII plus tab. Literal body lines that use JetBrains file-body syntax (`< path` or `<@ path` as the first body line) or response-handler syntax (`> {%`, `> file.js`, `>> file`, or `< {%`) are parse errors with hints to use `# @body-file` or `# @assert`/`# @capture`; XML (`<tag>`) and Markdown quotes (`> text`) remain valid. Outside directives and bodies, lines starting with `#` or `//` are comments. Malformed request lines, methods, or headers are parse errors (`file:line`, exit `2`) before any request is sent. Header lookups are case-insensitive and duplicate header values are joined with `, `.

Variables support built-ins, defaults, and nested template transforms wherever `{{name}}` resolves (URLs, header values, bodies, basic-auth/OAuth directive values, GraphQL elements, and [assertion values](#assertion-values)): `{{$uuid}}` (lowercase hyphenated UUID v4), `{{$timestamp}}` (Unix epoch seconds as decimal text), `{{$isoTimestamp}}` (UTC RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`), `{{$randomInt <min> <max>}}` (inclusive range; bounds are non-negative decimal integers with `min <= max`), and plain defaults `{{name ?? <fallback>}}` (spaces around `??` optional; used only when `name` is unavailable from captures/file/process/config/env-file; trimmed literal fallback may be empty and cannot contain nested templates). Repeated identical built-in expressions in one request share one value; the next request gets fresh values and different expressions resolve independently. Unknown `$name`, malformed built-ins, invalid bounds, or `{{secret:NAME ?? ...}}` fail the request before any HTTP call with an error naming the expression (exit `1`). Built-in values and defaults are not known secrets and are not redacted unless captured; `--dry-run` shows generated/resolved values as with normal variables.

Template transforms nest any resolvable template: `{{base64:<template>}}` emits standard Base64 with `=` padding of the UTF-8 value; `{{urlencode:<template>}}` emits RFC 3986 percent encoding of UTF-8 bytes (unreserved `A-Za-z0-9-_.~` literal, others uppercase `%XX`); `{{json:<template>}}` emits the JSON string contents without surrounding quotes (quotes, backslashes, and control characters escaped, Unicode preserved). Empty operands produce empty output. Unknown transforms or malformed transform syntax fail before any HTTP call without echoing resolved values (exit `1`). Outputs derived from a secret or captured value are known values and redacted everywhere, including when echoed in response bodies.

## Basic auth

Declare basic auth before the request line:

```http
# @auth basic user={{secret:api_user}} password={{secret:api_password}}
GET {{base}}/api/profile
```

- `# @auth basic user=<template> password=<template>` requires both fields once with non-empty templates supporting variables, secrets, captures, built-ins, defaults, and template transforms. Duplicate `@auth` directives, unsupported schemes, missing/duplicate/unknown/empty fields, and malformed syntax are parse errors (`file:line`, exit `2`).
- On a live request, unless an explicit `Authorization` header already exists in any case spelling (which skips resolving the directive's values entirely), suzi resolves user and password and adds `Authorization: Basic <base64(user:password)>` using standard padded Base64 over UTF-8 `user:password`. Missing variables/secrets fail before any HTTP call, naming only the variable/secret and its environment hint (never a resolved value).
- Resolved user/password values and the generated Basic token are known values and redacted (`***`) from URLs, request headers/body, response headers/bodies, human/JSON/JUnit output, dry-run output, recorded auth fixtures, and errors.
- `--dry-run` and `--replay` do not add the automatic `Authorization` header like `@oauth`; explicit headers are kept as written, missing auth secrets do not fail those modes, and `--dry-run` still resolves available `@auth` values for redaction. `--record` replaces resolved auth values in saved fixtures, also with `--record-raw`. Live requests execute normally.

## GraphQL

Mark a request body as a raw GraphQL query document with `# @graphql` before the request line; optional `# @graphql-variables <json>` and `# @graphql-operation <name>` directives attach variables and an operation name:

```http
# @graphql
# @graphql-variables {"id": "{{user_id}}", "token": "{{secret:api_token}}"}
# @graphql-operation GetUser
POST {{base}}/graphql

query GetUser($id: ID!, $token: String!) { user(id: $id) { name } }
```

- `# @graphql` takes no arguments and marks the request body as raw GraphQL. `# @graphql-variables` takes a JSON object (after variable substitution; internal spacing is preserved in the directive) and `# @graphql-operation` takes an operation name; both accept `{{name}}` and `{{secret:NAME}}` placeholders and may appear before or after `# @graphql` in the preamble.
- At execution, suzi resolves the body as usual, trims it, and sends compact JSON with top-level keys in order: `{"query": <trimmed body>, "variables": <object>, "operationName": <string>}`. `variables` and `operationName` are omitted when their directives are absent.
- If the request has no explicit `Content-Type` header (case-insensitive), suzi adds `Content-Type: application/json`; an explicit header is preserved as written.
- Parse errors (`file:line`, exit `2`): duplicate `@graphql`/`@graphql-variables`/`@graphql-operation` directives, arguments after `# @graphql`, missing arguments to the other two, `@graphql-variables`/`@graphql-operation` without `# @graphql`, and an empty raw query body. Request errors (exit `1`, before any HTTP call): empty query after substitution, invalid resolved `@graphql-variables` JSON, or variables that are not a JSON object. Error messages never include the resolved variables or secret values.
- Existing assertions and captures operate on the response normally. Resolved secrets used in the query, variables, or operation name stay known values and are redacted (`***`) from output, including JSON-escaped forms in response bodies; explicit `Content-Type` does not affect the JSON body transformation.
- `--dry-run` shows the transformed JSON body and headers, with secrets redacted, and sends no HTTP.

## Body files and multipart forms

Send raw file bytes with `# @body-file <path>` before the request line:

```http
# @body-file payload.bin
POST {{base}}/upload
```

- `<path>` is relative to the `.http` file's directory, independent of the process working directory. Empty paths, absolute paths, and paths escaping above the request directory are parse errors (`file:line`, exit `2`). `@body-file` cannot be combined with a literal request body or form directives, and duplicate `@body-file` directives are parse errors.
- The file is sent as exact raw bytes (binary and NUL-safe). If the request has no explicit `Content-Type` header (case-insensitive), suzi adds `Content-Type: application/octet-stream`.
- A missing, unreadable, non-file, or escaping path is a per-request failure before any HTTP call (exit `1`), and the error names the path. File contents are never printed in output or errors.

Build a standards-compliant `multipart/form-data` body with repeatable directives before the request line:

```http
# @form-field title=report
# @form-field token={{secret:api_token}}
# @form-file upload=assets/chart.png
POST {{base}}/upload
```

- `# @form-field <name>=<value>` sends a UTF-8 text field. The first `=` splits name and value; values support `{{name}}`, `{{secret:NAME}}`, defaults, and built-ins. `# @form-file <name>=<path>` follows the same relative/confined path rules as `@body-file` and sends the file's raw bytes with `filename` set to its basename sanitized to `[A-Za-z0-9._-]` (fallback `file`).
- Field names must be valid header-token tokens; duplicate field names are allowed, and directive order is preserved across fields and files. `@body-file` is mutually exclusive with form directives, form directives cannot be combined with a literal body, and at least one form directive is required.
- Multipart output uses CRLF line endings, per-part `Content-Disposition: form-data; name="..."` (plus `filename="..."` for files), raw bytes, and a closing `--BOUNDARY--\r\n`. Suzi generates a random boundary with `getrandom` and regenerates it if it collides with any part content or header value. Suzi sets or overrides `Content-Type` (case-insensitively) to `multipart/form-data; boundary=<boundary>`.
- Missing, unreadable, non-file, or escaping form files are per-request failures before HTTP (exit `1`), naming the path; file contents never appear in output or errors.
- `--dry-run` validates confined file metadata (regular file, path confinement, byte size) without reading contents and prints placeholders: `@body-file <path> (<N> bytes)`, resolved/redacted `@form-field <name>=<value>` values, and `@form-file <name>=<path> (<N> bytes)`, along with the resolved headers. `--dry-run --json` has the same lines in `request.body`; other JSON output does not include request bodies.
- Live requests send the raw bytes; secrets resolved in form field values are known values and are redacted everywhere as usual. `--replay` never reads body or form files (saved fixtures still replay after files are deleted), but still resolves URLs, headers, and form field values so resolved secrets remain known and redacted.

## Downloads

Save the exact raw response bytes to a file with `# @download <path>` before the request line:

```http
# @download artifacts/report.pdf
GET {{base}}/reports/latest
```

- `<path>` is a literal path (no `{{...}}` templates). Relative paths resolve from the working directory (the `run` root); absolute paths are allowed. The display path in output strips a leading `./`. Empty paths and duplicate `@download` directives are parse errors (`file:line`, exit `2`).
- After a completed HTTP response, suzi creates missing parent directories and streams the exact raw bytes to a random `create_new(true)` temp file in the destination directory (mode `0600` on Unix, preserving a restrictive existing destination mode), syncs, and renames over the destination (overwriting an existing file). Downloads may exceed the 4 MiB in-memory response cap. Write, rename, or parent-directory errors are per-request failures (exit `1`) naming the path; the HTTP request has already been sent.
- Assertions and captures still run against status, headers, and up to the first 4 MiB of the decoded response body. The file always holds the raw bytes. Normal human and JSON output do not embed the raw response body: JSON response has `status`, `headers`, `body: ""`, `truncated: false`, and `download: {path, bytes}`, and human output shows `  download: <path> (<N> bytes)` under the result line. A download failure also shows an indented `  error:` detail line. JUnit remains pass/fail based.
- Download paths and metadata are rendered through normal known-value redaction, but **the downloaded file itself contains exact raw response bytes and is not redacted or scrubbed**; it may contain sensitive data even when output is redacted. Raw bytes are never printed or embedded in normal output.
- `--dry-run` sends no HTTP and writes no download file. `--replay` never writes downloaded files; when the request has `@download`, replay still reports `download: {path, bytes}` from the saved raw bytes (body empty, `truncated: false`) and evaluates assertions/captures from the decoded response text.

## OAuth

Requests that need a bearer token can declare an OAuth grant before the request line:

```http
# @oauth refresh_token {{base}}/oauth/token client_id={{oauth_client}} client_secret={{secret:oauth_secret}} refresh_token={{secret:oauth_refresh_token}} scope=offline_access
GET {{base}}/oauth/protected
```

- Supported grants (options may appear in any order after flow and token URL; values support `{{name}}` and `{{secret:NAME}}` placeholders and resolve like other request values):
  - `# @oauth client_credentials <token-url> client_id=<value> client_secret=<value> [scope=<scope>]` — required `client_id`, `client_secret`; optional `scope`. Posts `grant_type=client_credentials&client_id=...&client_secret=...[&scope=...]`.
  - `# @oauth refresh_token <token-url> client_id=<value> [client_secret=<value>] refresh_token=<value> [scope=<scope>]` — required `client_id`, `refresh_token`; optional `client_secret`, `scope`. Posts `grant_type=refresh_token&client_id=...&refresh_token=...[&client_secret=...][&scope=...]`.
  - `# @oauth authorization_code <token-url> client_id=<value> [client_secret=<value>] code=<value> redirect_uri=<value> [code_verifier=<value>] [scope=<scope>]` — required `client_id`, `code`, `redirect_uri`; optional `client_secret`, PKCE `code_verifier`, `scope`. Posts `grant_type=authorization_code&client_id=...&code=...&redirect_uri=...[&client_secret=...][&code_verifier=...][&scope=...]`.
  - `# @oauth browser <token-url> authorize_url=<url> client_id=<value> [client_secret=<value>] [scope=<scope>]` — required `authorize_url`, `client_id`; optional `client_secret`, `scope`. Runs a local authorization-code login with PKCE: `authorize_url` and `client_id` are required, other keys are rejected, duplicate directives are parse errors, and malformed literal URLs (only absolute `http`/`https` URLs are accepted; templated URLs such as `{{base}}/token` or `https://{{host}}/path` parse) are parse errors (`file:line`, exit `2`).
- Token requests (initial acquisition and refresh) are `application/x-www-form-urlencoded` POSTs to `<token-url>` using the request's effective timeout (`# @timeout` when set, otherwise the run's `--timeout`/config setting), `--cacert` settings, and any configured client certificate/key identity; redirects for token acquisition and refresh always use the default limit of `10`. On a non-2xx response, transport error, invalid JSON, or a missing/empty `access_token`, the request fails with a clear error (a failed initial acquisition sends no target request; a failed refresh is a per-request failure), exit `1`; token response bodies are never included in errors or output.
- Unsupported flows, unknown or duplicate keys for the chosen flow, missing required keys, empty values, bad syntax, a missing flow/token URL, or a duplicate `@oauth` directive on one request are parse errors (`file:line`, exit `2`).
- Unless the request already has an explicit `Authorization` header (case-insensitive), suzi adds `Authorization: Bearer <token>`. An explicit `Authorization` header skips token acquisition, the browser login flow/listener, and placeholder resolution for the `@oauth` directive.
- Browser login flow: suzi generates a 43-character URL-safe `code_verifier` from 32 cryptographic random bytes, its S256 `code_challenge` (SHA-256, base64url without padding), and a random URL-safe `state` (24 random bytes). It binds a loopback listener on `127.0.0.1` at an ephemeral port and uses `http://127.0.0.1:<port>/callback` as `redirect_uri`. The authorize URL preserves existing query parameters and adds `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `state`, and optional `scope`, with URL encoding. The authorization URL is printed alone on a stderr line (existing known secrets in it are redacted; `client_secret` never appears; the generated `state`/`code_challenge` stay usable for manual copy). Unless `--no-browser` is set, suzi tries to open the default browser (`xdg-open`, `open`, or `cmd /C start`) with spawn errors ignored and child stdio discarded.
- The callback listener accepts only `GET /callback`; other methods/paths get plain-text `405`/`404` responses and the listener keeps waiting. A callback must have exactly one non-empty `state` matching the generated value, no duplicate query parameters, no OAuth `error`/`error_description`, and a non-empty `code`. Success and failure return plain-text `Content-Type: text/plain; charset=utf-8` pages with no external resources or secrets (`200`/`400`); the listener stops after a callback, a callback failure, or the `--oauth-login-timeout` deadline (default `300` seconds). Any OAuth error, wrong/missing state, missing code, or timeout fails the request (exit `1`) without sending the target request.
- After a successful callback, suzi exchanges the code at `<token-url>` using the authorization-code form with `code_verifier` and `redirect_uri` (and optional `client_secret`/`scope`), using the same client, timeout, TLS, redirect, and token-cache rules as other flows. The generated `code_verifier`, `state`, callback `code`, acquired/refreshed `access_token`, and any returned or rotated `refresh_token` are known values redacted (`***`) from all output, headers, response bodies, and errors; token response bodies never appear in output or errors. `--dry-run` and `--replay` skip the browser flow and listener entirely; `--record` saves only the final target response.
- Tokens are cached for the run by resolved `(token-url, form body)`, covering flow, client id, scope, and every resolved grant input (`client_secret`, `refresh_token`, `code`, `redirect_uri`, `code_verifier`, and so on), so repeated matching requests make one token call while differing grant inputs make separate calls. With `--session`, entries persist across live runs keyed opaquely by a hash of resolved token URL + grant form (raw secrets are not used in the key), including access token, absolute expiry metadata, refresh token where present, token URL, and grant inputs needed to refresh; loaded values are known values for redaction, and loaded expired entries refresh the same way as in-run entries.
- A token response with numeric `expires_in` (seconds) sets an absolute expiry 30 seconds early (safety skew); missing or non-numeric `expires_in` leaves expiry unknown. Before sending a request, an expired cached token is renewed in place in the same cache entry: `client_credentials` reacquires the same grant; `refresh_token`, `authorization_code`, and `browser` POST a `refresh_token` grant using the latest returned refresh token or originally configured one plus the original client id/client secret/scope as applicable. A new returned `refresh_token` updates the cache (rotation); otherwise the old one is kept. If renewal is impossible or fails, the request fails before the target send (exit `1`, redacted error, no token response body). Later matching requests reuse the refreshed token until its next expiry.
- On a target `401` with OAuth active (no explicit `Authorization`), suzi refreshes once when a refresh path exists and retries the target request once with the new Bearer token (`client_credentials` may reacquire; flows with no refresh token do not retry and return the `401` response). At most one refresh/retry happens per request; a retried `401` is returned normally for assertion evaluation. A refresh failure marks the request failed. The retry resends the same resolved request bytes; the intermediate `401` response is not evaluated, captured, downloaded, scanned, or recorded, and token acquisition/refresh responses are never output or recorded.
- The resolved `client_secret`, `refresh_token`, authorization `code`, PKCE `code_verifier`, acquired and refreshed `access_token` values, and returned or rotated `refresh_token` values are known values and are redacted (`***`) from all output, headers, response bodies, and errors, including token-request failures.
- `--dry-run` skips token acquisition and does not add an automatic `Authorization` header (explicit headers are kept as written).
- `--record <dir>` saves only completed target responses (never OAuth token responses); `--replay <dir>` skips token acquisition and evaluates saved target responses offline.
- For headless use, the manual `refresh_token` and `authorization_code` grants still accept values supplied through `{{name}}`/`{{secret:NAME}}` placeholders; the `browser` grant handles the local browser login, loopback listener, PKCE, and code exchange itself. The callback listener is loopback-only (`127.0.0.1`), the authorization URL may contain the generated `state`/`code_challenge` (treat stderr as sensitive in shared logs), and `client_secret`, the callback code, the verifier, and tokens are never printed. Existing known secrets resolved into `authorize_url` are redacted from the printed URL.

## Record and replay fixtures

`--record <dir>` saves each completed HTTP response after a live run as a deterministic JSON fixture under `<dir>`; `--replay <dir>` loads those fixtures by request file display path + request name and evaluates them without network calls. Fixture files use deterministic, safe filenames derived from the request key (no path separators or `..`), and are written via a random `create_new(true)` temp file (mode `0600` on Unix, preserving a restrictive existing destination mode), sync, and rename. A fixture contains:

```json
{
  "file": "api.http",
  "name": "login",
  "method": "POST",
  "url": "http://localhost:3000/auth/login",
  "status": 200,
  "headers": {"content-type": "application/json"},
  "body": "{\"token\":\"REDACTED1xxxxxxxxxxxx\"}",
  "body_base64": "<optional: base64 of the body when it is not plain UTF-8 text>",
  "redacted": ["REDACTED1xxxxxxxxxxxx"]
}
```

- The fixture key is `(file, name)` where `file` is the request file display path passed to `run` and `name` is the request name (`# @name` or default `<file-stem>#<n>`). Duplicate keys in the selected requests are a config error (exit `2`) for both record and replay before any request runs.
- Record writes fixtures only after the live run finishes. Responses over the 4 MiB in-memory cap fail that request and produce no fixture. Requests that fail before a completed HTTP response (missing variables/secrets, OAuth failures, transport or body-read errors) produce no fixture; responses with failed assertions or captures are still saved. Record directory creation, write, and rename errors are config errors (exit `2`).
- For `@download` responses and any response that is not plain UTF-8 text, record stores the bytes base64-encoded in the optional `body_base64` field (with `body` empty); responses over the 4 MiB in-memory cap fail that request. Text responses recorded without `@download` keep the legacy `body` string; legacy fixtures without `body_base64` remain valid, and replay decodes `body_base64` when present and reads the bytes with the saved `Content-Type` charset, as a live run does. A `body` string is used as is.
- Replay resolves variables/secrets and runs assertions, captures, cookie handling, and response credential scanning against the saved status, headers, and body. It sends no HTTP and skips OAuth token acquisition and `@auth` resolution/injection (explicit headers are kept and missing auth secrets do not fail replay). For requests with `@download`, replay reports `download: {path, bytes}` from the saved raw bytes but never writes a file. Missing or malformed fixture files (including invalid `body_base64`) are per-request failures naming the fixture path (exit `1`); other requests still run unless `--fail-fast`. Conflicting flags (`--record` + `--replay`, or `--replay` + `--dry-run`) are usage/config errors (exit `2`).
- **Fixtures hold placeholders instead of secrets.** Before anything is written, every value that suzi hides in its output is replaced in the saved URL, headers, and body: resolved secrets, `@auth` and OAuth credentials, cookies, captured values, and credentials found by scanning. Replacement waits until the run has ended, so a value captured by the last request is also removed from the first fixture, with `--jobs` and `--fail-fast` too. It finds the same [encodings](#secrets-and-redaction) as output redaction.
- **Placeholders** look like `REDACTED1xxxxxxxx`. Within a run, the same value gets the same placeholder in every fixture, so captures and later requests still fit together. A placeholder keeps the length of longer values, and numbers, UUIDs, URLs, and JWTs keep their kind. It is numbered by first appearance and not computed from the value. The optional `redacted` field lists the placeholders of a fixture.
- **Short values:** secrets and `@auth` values are replaced at any length, as are response-scanned contextual findings (short, common, or numeric values under sensitive JSON keys or non-cookie response headers), with placeholders that keep their JSON kind. Captured and cookie values and other scanned values shorter than 6 characters stay, because replacing every `1` or `true` would break the response. A captured JSON object or array keeps its structure; the values in it are replaced.
- **Binary bodies are not saved.** Suzi cannot see a secret inside a compressed or binary format, so the fixture gets `body_omitted` with the size instead, and the run prints a warning. Replay then sees an empty body but reports the original download size, and `suzi mock` sends an empty body. Text in any supported charset is saved, also for `@download`. The downloaded file itself is never changed.
- **Warnings:** if an assertion or capture gives another result on the placeholders than on the live response, such as `jsonpath $.token == <real value>`, the run prints a warning that names it.
- **`--record-raw`** (with `--record`) saves the exact response instead, as versions before 2.3 did; only `@auth` values are replaced, with `***`. Treat such fixtures, and those recorded by older versions, as secret material. They replay as before. MCP has no such option.
- **Still not covered:** names, email addresses, and other personal data that suzi does not know about, unknown credentials that match no [scanning rule](#secrets-and-redaction), hashes, and compressed or doubly encoded values inside text. Request names, file paths, and header names are saved as they are. Review fixtures before you commit them, and record against test accounts.

## Secrets and redaction

- Store backends: `[secrets] backend = "file"` (default) stores secrets in `.suzi/secrets.local.toml` relative to the current directory, written atomically with mode 0600; `.suzi/.gitignore` is created to ignore it, and `sessions/` plus `session-locks/` are appended when sessions are used. `suzi secret rm NAME` rewrites the store atomically without that entry (or does nothing if it is absent). The store root remains the working directory even when `--config` points elsewhere. The file backend is plaintext on disk; restrict its permissions, never commit it, and prefer `keyring` where an OS credential store is available.
- Keyring backend: set `[secrets] backend = "keyring"` in `suzi.toml` (see Project config), then run `suzi secret set NAME` as usual; `secret set/list/rm` and run-time secret resolution use the OS credential store scoped to the canonicalized project root and never read or create `.suzi/secrets.local.toml` (the file store is left untouched, and keyring-mode `secret` commands do not create `.suzi/`). Each project stores its own name index in the keyring, so `secret list` returns only that project's names sorted and removing the last name clears the index entry. MCP `list_secrets` returns only names from the configured backend, never values, and never creates `.suzi/` or `.gitignore`. Setup/caveats: macOS uses Keychain, Windows uses Credential Manager, Linux uses the kernel keyutils session/persistent keyring (via the `keyring` crate; no DBus/libsecret service is required). Headless Linux hosts, containers, or environments without an available kernel keyring may report the backend unavailable (Docker and Podman block it by default); use `SUZI_SECRET_<NAME>`/`--env-file` or switch to `backend = "file"` there. suzi never falls back to the plaintext file store by itself. The static (musl) builds use the same kernel keyring. Keyring operations and resolution failures are config errors (exit 2) with redacted messages and never print secret values (including on `secret set` failure).
- Command backend: set `[secrets] backend = "command"` and map each secret to a program and arguments under `[secrets.commands]`. Commands run directly without a shell, with closed stdin, a 30-second timeout, and cached once per run; output over 1 MiB is rejected, and errors name the program and exit code or timeout but never stdout/stderr. Empty or non-UTF-8 output fails the request. Process env and env-file values win without running the command. `secret set`/`rm`, `check`, and `doctor` never run command programs. Project commands and project `[[redact.allow]]` entries require `suzi trust` approval (or `SUZI_TRUST=1` in CI); changes require approval again, the hash lives in the user config directory outside the repo, and MCP has no approval tool.
- Precedence: process env `SUZI_SECRET_<NAME>` (uppercase) > effective env file `SUZI_SECRET_<NAME>` (CLI `--env-file`, selected environment `env_file`, or `[defaults] env_file`) > configured backend value (file store, keyring, or command) > missing. Keyring availability is lazy: runs with no secret references, and references satisfied by process env/env-file, never access the keyring. Secret values from the env file are known secrets and are redacted like store/keyring/command/env secrets; plain env-file values and `suzi.toml` environment variables are not treated as secrets and are not redacted at run time unless listed in `[redact] variables` (but `suzi config show` always prints every `env_vars` value as `***`).
- Resolved secret values and captured values are redacted (`***`) from every rendered string: URLs, request headers/body, response headers/body, dry-run output, JSON output, and error messages. Known values are matched raw (also line by line for multi-line values), in ASCII upper- or lower-case when the value is at least 4 characters (shorter values match exactly), percent-encoded once or twice, with `+` for spaces, JSON-escaped once or twice, as `\xNN`, as HTML character references, as hex (values of at least 4 bytes, in either case), as SHA-256 and MD5 hex digests (in either case), and as case-sensitive standard/URL-safe Base64, padded or not, line-wrapped, inside a larger Base64 text (values of at least 5 bytes), or Base64-encoded twice. A contiguous piece of at least 12 bytes from a random, non-word-like, token-like known value up to 512 bytes with enough entropy (such as a truncated token in an error message) is also hidden when it is not preceded by an ASCII alphanumeric character. For streamed responses, a suffix of an event that could start a supported whole-value spelling (raw, hex, Base64, Base64-of-Base64, digest, JSON-escaped including per-character `\uXXXX` escapes in either hex case, or percent-encoded once or twice in either hex case; held prefixes and the continuation check use at most the first 4096 bytes of each spelling) is held back. The event stays pending with its original index and time; if the next event continues that spelling, the tail is carried into the next event and both are redacted together; if not, the tail is released back to its owning event and the next event is left unchanged. At stream end a trailing held tail becomes `***`, and no synthetic event is added. The aggregated `response.body` is rewritten to match the redacted stream events so split pieces are hidden there too. Resolved, captured, and cookie values have no minimum length. Credentials written literally in request headers, under sensitive keys in the body, sensitive-named URL query parameters in live requests, or with a recognizable token format are known values too when they are at least 6 characters (shorter literal credentials are protected from cross-origin redirects but not globally redacted); dry runs hide literal header and body credentials but keep named URL parameters readable unless they match a token pattern. Parse errors never quote `@auth`, `@oauth`, or `@form-field` text. `@auth` resolved user/password values and the generated Basic token, plus template transform outputs derived from secret or captured values, are known values too. Cookie values received via `Set-Cookie` (including cookies loaded from a session) and explicit request `Cookie` headers are also known values and are redacted everywhere, including response headers/bodies and dry-run request headers. Session-loaded OAuth access/refresh tokens and client secrets are known values too. Custom protection adds known values too: plain variables named in `[redact] variables`, values under configured `keys`/`headers` globs, named regex and JSONPath rules (configured or via `# @redact`), and `packs = ["pii"]` (emails, Luhn-valid card numbers, mod-97-valid IBANs; order numbers and invalid check digits stay readable). At most 64 regex/JSONPath rules (including per-request directives), regex 1..=512 bytes in linear time with a bounded compiled size and no empty-text match, JSONPath 1..=256 bytes, globs 1..=128 bytes and at most 128 key/header/variable entries; invalid rules are config/parse errors (exit 2). `[[redact.allow]] jsonpath = "..."` is accepted in the user config (`$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml`) or in project `suzi.toml` after `suzi trust` approval (or `SUZI_TRUST=1` in CI), never `.http` files or MCP arguments; it skips automatic findings at that JSON path but never resolved secrets, captures, or cookies, which stay hidden everywhere.
- **Response scanning:** after every HTTP response, the response body and sensitive response headers are scanned for credential-like values before human, JSON, error, and JUnit rendering. Each finding records its value, rule, and strength: **Certain** values (issuer tokens, recognizable token formats, resolved secrets, captures, cookies, and user rules) are hidden everywhere in every supported spelling; **Likely** values (long random values and values of 12 or more characters under a sensitive JSON key or non-cookie sensitive response header) are hidden everywhere too; **Contextual** values (short, common, or numeric values under a sensitive JSON key or non-cookie sensitive response header) are hidden only in that field, so the same word elsewhere in the response stays readable. Quoted pairs, form/URL pairs, and `Set-Cookie` values keep global redaction and are not contextual. When an assertion reads a contextual field, its `actual` value is hidden as well. Assertions and captures still evaluate the raw response; captured values are sent raw on later requests and remain redacted in output.
  - Sensitive headers (case-insensitive): `authorization` and `proxy-authorization` (the credential after the scheme), `set-cookie` (cookie values, also unquoted and percent-decoded), and headers whose names score sensitive by the key-name rules below, such as `x-api-key`, `api-key`, `x-auth-token`, `x-access-token`, `x-refresh-token`, `x-session-token`, `x-csrf-token`, `x-xsrf-token`, `x-amz-security-token`, `x-vault-token`, and `x-acme-secret`. Short or common values under these headers are contextual, not global; `set-cookie` values remain global Certain findings.
  - Patterns in the body and in response headers other than authentication challenges: `Bearer <token>` values of at least 8 characters; `Basic` tokens that decode to `user:password`; tokens from the issuer table (GitHub classic and fine-grained, GitLab, AWS access key IDs, Slack bot/app tokens and webhook URLs, Discord webhook URLs, Stripe keys and webhook secrets, OpenAI, OpenRouter, Anthropic, Google, npm, PyPI, SendGrid, Shopify, DigitalOcean, Hugging Face, Perplexity, HashiCorp Vault, Pulumi, Databricks, Postman, Notion, Linear, Sourcegraph, and JWTs; classic GitHub and npm tokens also verify their base62 CRC32 checksum, so a bad checksum is left alone); private key blocks; passwords in URLs; URL signatures (`X-Amz-Signature`, `X-Goog-Signature`, `sig`, `signature`) of 16 or more characters; JSON strings and arrays of strings under sensitive keys, also in JSON nested in strings and in quoted pairs of non-JSON text; and form or URL `key=value` pairs, headers, and XML elements scored by the same key-name rules (with percent-decoded form/URL values also added). Bodies are read by `Content-Type` first, then by looking at the content: JSON, NDJSON lines, forms, XML elements and attributes, HTML `<input>` fields and `<meta>` tags, YAML (nested containers, lists, block scalars, and `name`/`value` pairs), `.env` and INI lines, connection strings, and plain `name: value` lines become `(path, name, value)` fields scored by the same key-name rules; parent sensitive names (YAML containers, INI sections) carry to children. If a parser fails, line patterns still scan the text, so malformed input is never skipped. Key names are split into words (`db_password`, `dbPassword`, and `DB-PASSWORD` are all `db` + `password`): secret words include `password`, `pwd`, `secret`, `token`, `credential`, `apikey`, `otp`, `pin`, `signature`, `authorization`, `auth`, `jwt`, and `bearer`, and cancel words `type`, `count`, `max`, `min`, `limit`, `expires`, `public`, `policy`, `next`, `page`, `total`, `num`, `status`, `enabled`, `endpoint`, `url`, and `uri` keep `token_type`, `token_count`, `public_key`, `password_policy`, `next_page_token`, `authorization_endpoint`, and `token_url` ordinary; concatenated names ending in a secret word such as `newpassword` and `csrfmiddlewaretoken` are sensitive. `key` alone is ordinary, but qualified keys (`api_key`, `private_key`, `access_key`, `signing_key`) and `key` inside a sensitive parent such as `credentials` are sensitive; in `{"name": "DB_PASSWORD", "value": ...}` the name describes the value. Transport errors are scanned for the same patterns.
  - JSON high-entropy values under any key (including nested objects and arrays): string values of 24–512 bytes consisting only of `[A-Za-z0-9+/=_-]`, with at least one ASCII letter and one ASCII digit and Shannon entropy of at least 4.0 bits/char, are likely findings hidden everywhere. Ordinary values are skipped by this entropy and Base64 path: pure ASCII hex and commit hashes, canonical UUIDs (8-4-4-4-12 hex with hyphens), ULIDs, integrity values (`sha256-`, `sha384-`, `sha512-`), dates/times, and readable ids made of words recognized by a letter-pair score; they stay visible under ordinary keys and are still hidden under sensitive keys. `***`, empty strings, prose/non-token strings, and values shorter than 24 or longer than 512 bytes are also skipped.
  - Base64/Base64url decoded credentials: JSON string values of 24–512 bytes in the token charset above (including low-entropy values) are tried as standard or URL-safe Base64, padded or unpadded. If the decoded bytes are text-only UTF-8 (no control characters other than newline, tab, or CR), the decoded text is checked with only the existing heuristics above (token patterns from the issuer table, sensitive form pairs + percent-decoded values, and JSON string values under sensitive keys; no recursive entropy or Base64 scanning). If any of those match, the original Base64 string and every decoded matched value are added as known values. Invalid/non-UTF-8 Base64 and Base64 of non-sensitive payloads add nothing through this path (the original string may still be added independently by the high-entropy rule).
  - Empty values, values with no ASCII alphanumeric, and `***` are ignored. Outside a sensitive field name, generic JSON/form/header values shorter than 6 characters are ignored.
  - **Reporting:** `suzi run --json` always exposes top-level `redactions` entries with `where`, `rule`, and `count` only, never the hidden value, so users and agents can see why output became `***` and test changes with `suzi redact --explain`. Contextual entries use their JSON path or header location; global values are located in stored result fields before display truncation or compact omission. Path keys and rule names are redacted with a reporting redactor that includes contextual values, so no hidden value, resolved secret, or captured value can appear there.
- **Downloaded files:** `# @download` writes the exact raw response bytes to disk without redaction or scrubbing, using a random temp file with mode `0600` on Unix (preserving a restrictive existing mode). Download paths and metadata are redacted in human/JSON/error output like other rendered strings, but the saved file itself may contain sensitive data; handle it accordingly.
- **Limits:** entropy and Base64 scanning runs only on valid JSON response bodies and valid NDJSON lines. Not detected: a reversed known value; a case variant of a known value shorter than 4 characters; other hashes (not SHA-256/MD5), encryption, compression, or three or more levels of escaping of a known value; a short piece of a value (under 12 bytes), a piece preceded by an ASCII alphanumeric character, or a piece of a word-like or over-512-byte value (except where a failed stream cut it off from 4 characters); a stream split after the first 4096 bytes of a spelling (or a continuation longer than 4096 bytes); a value split across two JSON fields; and unknown credentials that match no rule, such as low-entropy tokens outside sensitive fields, long random tokens in plain text outside a sensitive key, hex strings, and UUIDs under ordinary keys. Custom rules obey the limits above; `pii` detects emails, card numbers passing Luhn, and IBANs passing mod-97 checks, not arbitrary personal data; approved/user `[[redact.allow]]` exceptions skip automatic findings at those JSON paths only and never hide a resolved secret, capture, or cookie. The configuration guide has the full [threat model](https://lapayrus.github.io/suzi-http/secrets.html#threat-model).

## MCP server

`suzi mcp` runs a stdio MCP server with eight tools:

- `list_requests(pattern?, tags?, request?)` — returns `[{file,name,method,url,tags}]` for matching `.http` files (default pattern `**/*.http`, which skips the same folders as `suzi run .`; any other pattern matches as written, so `node_modules/pkg/*.http` or `./**/*.http` includes them). Matched files are confined to the server's working-directory root: `../`, absolute paths outside it, and symlinks to outside files are excluded. `tags` matches requests having any listed tag (OR; empty or omitted means no tag filter); `request` matches exact request names (OR; empty or omitted means no name filter). When both are present, a request must match both filters. Requests without tags report `tags: []`. Secret placeholders become `***`; other placeholders stay literal. Annotated read-only, non-destructive, idempotent, and closed-world.
- `describe_requests(pattern?, tags?, request?)` — returns the same masked structured metadata objects as `suzi list --detailed --json` for matching `.http` files, including 1-based `index`, redacted `url`, headers, body type/template, tags, assertions, captures, required/provided variables, additive `requires`/`provides` dependency lists, auth/OAuth/GraphQL/form/download directives, and `mutating`. Uses the same pattern/filter semantics, root confinement, and cancellation as `list_requests`; never resolves or exposes secrets. Annotated read-only, non-destructive, idempotent, and closed-world.
- `list_environments()` — returns `{"environments":[...]}` with sorted environment names from the server root's `suzi.toml` (never values). Malformed or unapproved config is a tool error. Annotated read-only, non-destructive, idempotent, and closed-world.
- `list_secrets()` — returns `{"secrets":[...]}` with sorted secret names from the configured backend for the server root's config (default file backend; command backend configured names without running programs), never values, without creating `.suzi/` or `.gitignore`; malformed or unapproved config is a tool error. Annotated read-only, non-destructive, idempotent, and closed-world.
- `list_sessions()` — returns `{"sessions":[...]}` with sorted persisted session names under the server root, never session contents; missing directories return an empty list. Annotated read-only, non-destructive, idempotent, and closed-world.
- `get_schema(directives?)` — returns the same document as `suzi schema --json`, so an agent can check directive syntax before authoring. `directives` limits it to those directives, without `config`. Annotated read-only, non-destructive, idempotent, and closed-world.
- `validate(pattern?, source?, data?)` — checks matching files, or inline `source` (not combinable with `pattern`; reported as `stdin.http`), and returns the same document as `suzi check --json`, with every parse error and warning at once. Problems in the files are reported in the document (`ok: false`), not as a tool error. Sends no requests, never resolves secrets, and does not read `.http`, config, env, or data files outside the server root. Annotated read-only, non-destructive, idempotent, and closed-world.
- `run_requests(pattern?, source?, vars?, data?, dry_run?, tags?, request?, with_deps?, env?, config?, discover_config?, fail_fast?, fail_on_status?, env_file?, session?, timeout?, body_limit?, compact?, cacert?, client_cert?, client_key?, record?, replay?, update_snapshots?, spec?, no_browser?, oauth_login_timeout?, redact?, allow_mutating?)` — returns the same JSON document as `suzi run --json`. `redact` is an optional object of extra `keys`, `headers`, `variables`, `packs`, and `rules` (`[{name, pattern | jsonpath}]`) for that call only (same limits as config; exceptions/`allow` are rejected as a tool error; it cannot remove protection). `source` runs inline `.http` text instead of files (not combinable with `pattern`; reported as `stdin.http`, same guards and confinement), `vars` is an object of plain variable overrides like `--var`, and `data` is the path of a [data file](#data-driven-runs) to run once per row. `tags`/`request` use the same selection semantics as `list_requests` and `suzi run --tag/--request`; `env` selects `[environments.<name>]` from `suzi.toml`; `with_deps=true` (default `false`) transitively prepends earlier same-file capture producers for selected requests with dependency-aware semantics, fails closed with a tool error on unresolved cycles, later-only producers, or cross-file producers, and returns redacted top-level `warnings` when expansion adds potentially mutating requests; `config` supplies an explicit config path (relative paths resolve from the server's working directory); `discover_config` (default `false`) searches parent directories for the closest `suzi.toml`, confined to the server root so a parent outside the workspace is never read; the remaining fields mirror the corresponding `suzi run` flags (`env_file`, `session`, `timeout`, `body_limit`, `compact` (only when you need no value from a passing response), `cacert`, `client_cert`/`client_key`, `record`, `replay`, `spec`, `no_browser`, `oauth_login_timeout`). All caller-supplied and config-derived paths (`config`, `env_file`, `cacert`, `client_cert`, `client_key`, `record`, `replay`, `spec`, `data`) and `@download` destinations are confined to the server working-directory root; paths outside it (including through symlinks) return an error or fail the request, and an `@download` destination must name a file location (the root directory itself is rejected). Live non-GET requests, GET requests with `@download`, and requests that acquire an OAuth token are rejected by default unless `allow_mutating=true`; this live mutation guard also applies to dependency-expanded requests, while `dry_run=true` proceeds with warnings. `[policy.environments.<env>] read_only` wins over `allow_mutating=true`, and `[policy] allow_hosts` restricts hosts for every request (project and user config both apply; stricter wins). Browser OAuth is non-interactive by default (`no_browser=true`) and returns a tool error instead of blocking, unless `no_browser=false` and `allow_mutating=true` are set. `update_snapshots=true` (default `false`) saves [snapshots](#snapshots) instead of comparing them and is rejected unless `allow_mutating=true`; snapshots are read and written only inside the server root. `fail_fast` stops after the first failed request (default `false`). Missing, malformed, or unapproved config, an unknown `env`, invalid argument types, a selection matching no requests, or unresolved dependency selection errors return a tool error without running requests. Cancellation is checked between requests (in-flight HTTP is not aborted) and concurrent tool calls are supported; server shutdown is bounded to 5 seconds. Project `[secrets.commands]` programs and project `[[redact.allow]]` entries require prior `suzi trust` approval (or `SUZI_TRUST=1` in CI); MCP has no approval tool. Annotated mutating/destructive and open-world; `dry_run=true` is the safe mode: it resolves variables and prints requests without sending HTTP or mutating anything.

Example tool arguments:

```json
{"name": "list_requests", "arguments": {"tags": ["smoke"], "request": ["login"]}}
```

```json
{"name": "describe_requests", "arguments": {"pattern": "api/**/*.http", "tags": ["smoke"]}}
```

```json
{"name": "run_requests", "arguments": {"pattern": "api/**/*.http", "tags": ["smoke"], "env": "dev", "dry_run": true}}
```

```json
{"name": "run_requests", "arguments": {"source": "# @assert status == 200\nGET {{base}}/health\n", "vars": {"base": "http://localhost:3000"}}}
```

```json
{"name": "list_environments", "arguments": {}}
{"name": "list_secrets", "arguments": {}}
{"name": "list_sessions", "arguments": {}}
```

All eight tools return the JSON payload as text content (so existing clients keep working) and carry the same value in `structuredContent`. Protocol note: peers negotiating a version before `2026-07-28` do not receive `structuredContent` for `list_requests` or `describe_requests`, because rmcp strips non-object structured output for legacy peers and their payloads are arrays; the text content still carries the arrays. Peers using the `2026-07-28` inline lifecycle receive the arrays in `structuredContent` too. `run_requests` and the three names-only list tools return objects, so their `structuredContent` is available to both.

Tool descriptions are short because agents keep them in context for the whole session. A call that breaks a rule, such as combining `record` with `replay`, returns a tool error whose `hint` says how to fix it. `run_requests`, `validate`, and the names-only list tools declare an `outputSchema` with their main fields. It lists no field as required, because tool errors return `{"error":{...}}` instead; other fields can appear too.

## Local browser UI

`suzi ui [PATH] [--port <PORT>]` serves a fast, minimalist local browser UI for the configured `PATH` (default `.`) on `127.0.0.1` only. The page supports light and dark color schemes, responsive controls, method/tag badges, accessible labels and table headers, and a redacted JSON result panel. The port defaults to `0`, which picks an ephemeral port. On success suzi prints `http://127.0.0.1:<port>/?token=<token>` to stdout and serves until terminated. Each startup generates a fresh access token and includes it in the URL; `/` and every API route require that token as an `X-Suzi-Token` header or `token` query parameter (missing or incorrect token returns `401` JSON). The page stores the startup token for the tab session and sends it on API requests; keep the startup URL available to reload, since `/` also requires the token. Invalid port arguments and bind/listen errors exit `2` with no URL on stdout.

The page at `/` is embedded and self-contained: inline HTML, CSS, and JavaScript with no external resources or scripts, and server data is rendered as text rather than HTML. It lists each request with its file, tags, and 1-based index, supports text and tag filtering, and provides Run and Dry-run buttons that target an individual request (or the filtered selection) by exact `file` + `index` identity, an opt-in With deps checkbox (default off) that sends `with_deps: true`, plus an environment selector populated from `/api/environments`. It also has a "Fail on 4xx/5xx" checkbox, plain variable overrides (not for secrets; kept only in page memory, never in the URL or browser storage), and a fixtures mode that records to or replays from a project folder. Recording overwrites earlier recordings of the same requests. The result panel shows each request's outcome, timing, failed assertions, `unasserted` state, and dry-run request above the JSON. The local JSON API is:

- `GET /api/requests` — the requests for the configured `PATH` as a `[{file,index,name,method,url,tags}]` array (`index` is the 1-based position within the file; `tags: []` when untagged; requests with `# @poll` add `poll: {attempts, interval_ms}`), with `{{secret:NAME}}` placeholders shown as `***` and other placeholders left literal. The path is fixed by the `suzi ui` invocation; query parameters cannot change it.
- `GET /api/environments` — returns `{"environments": ["dev", "prod"]}` with the sorted `[environments.<name>]` names from the project config (`suzi.toml` in the working directory). A missing config returns an empty array; config errors return `400` JSON.
- `POST /api/run` — runs the configured `PATH` through the normal run pipeline and returns the same JSON document as `suzi run --json`, including known-value redaction. It requires `Content-Type: application/json` (media type case-insensitive, parameters ignored); a missing or other media type returns `415` JSON. The optional JSON body accepts `dry_run` (boolean, default `false`), `tags` (array of strings; OR within the list, empty means no tag filter), `request` (array of exact request names; OR within the list, empty means no name filter), `targets` (array of `{"file": string, "index": positive integer}` objects selecting exact 1-based requests; OR within the list, empty means no target filter), `env` (named environment from `suzi.toml`), and `with_deps` (boolean, default `false`; transitively prepend earlier same-file capture producers per `suzi run --with-deps`, failing closed on unresolved cycles, later-only producers, or cross-file producers), `fail_on_status` (boolean, default `false`; as `--fail-on-status`), `vars` (object of string values; plain overrides as `--var`, literal and not redacted, so never secrets), and `record` or `replay` (fixture folder, as `--record`/`--replay`; relative to the working directory, and absolute paths, `..`, symlinks, and a replay folder containing symlinks are refused); when multiple selection groups are present, a request must match all present groups. An empty body or omitted/empty fields preserve the default behavior, and unknown JSON fields are ignored. Malformed JSON, non-object bodies, wrong field types, invalid targets, an unknown environment, a selection matching no requests, or unresolved dependency selection errors return `400` JSON without running. A completed run returns `200` even when requests or assertions fail (the summary reports failures, and optional top-level `warnings` lists redacted dependency-expansion warnings when expansion added a potentially mutating request). The UI's individual row buttons send `targets` for that row; filtered selections send `targets` for the visible rows when a text filter is active; every UI run includes `with_deps` from the checkbox state.

Every request must send a `Host` header matching the listener: `127.0.0.1:<port>` or `localhost:<port>` (host comparison case-insensitive, no trailing dot). A missing or mismatched `Host` returns `403` JSON before routing. If an `Origin` header is present, its scheme and host must match `http://127.0.0.1:<port>` or `http://localhost:<port>` (case-insensitive, no path); any other origin (including `null`, another port, `https`, or a path) returns `403` JSON, while an absent `Origin` is allowed for same-origin navigation. Host/Origin checks run before token validation; rejected requests never start a run.

Top-level errors are JSON objects `{"error":"..."}` with an appropriate 4xx/5xx status, plus a `hint` string when suzi can suggest a fix. Request bodies over 1 MiB return `413`. Unknown routes return `404`; wrong methods return `405` with an `Allow` header. There are no CORS headers. Every response includes `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Content-Security-Policy: frame-ancestors 'none'`. The listener accepts at most 32 concurrent connections (extra connections get `503` JSON) and times out request headers after 5 seconds (`408` JSON); request bodies and response I/O use a 30-second timeout. The per-start token and loopback Host/Origin checks are local guards, not a reason to expose the listener; keep it loopback-only, do not proxy or forward it, and avoid sharing the startup URL/token.

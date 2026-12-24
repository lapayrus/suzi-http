# Configuration

`suzi` discovers project settings in `suzi.toml` in the working directory by default, or upward when you opt in with `--discover-config`. Environment variables, dotenv files, secret backends, sessions, and TLS material are deliberately kept out of `.http` files so they can differ per machine and never enter git.

## suzi.toml

`suzi schema --json` prints the deterministic schema for `suzi.toml` tables/settings and `.http` directives; this page and the [reference](reference.html#project-config) describe the same rules in prose. `suzi run` loads `suzi.toml` from the working directory by default. `--config <path>` always overrides it, `--discover-config` opts into searching parent directories for the closest `suzi.toml` (useful for monorepo service runs; discovery checks the current directory first, then each parent, and stops after the nearest ancestor containing `.git` or the filesystem root), and `--env <name>` selects a `[environments.<name>]` table. `suzi env list [--json]` and `suzi config show [--json]` use the same config selection rules; `config show` always redacts every `env_vars` value as `***`. In MCP `run_requests`, `discover_config`/`--discover-config` is confined to the server root, so it never reads a parent outside the workspace. The config also applies to `--dry-run`, `--replay`, `--record`, JSON/human/JUnit output, MCP `run_requests`, and UI runs.

A missing implicit config is fine. An explicit missing/unreadable file, malformed TOML, unknown key, invalid value, or unknown `--env` is a config error (exit `2`) before any request or network call.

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

[environments.dev]
env_file = ".env.dev"
base_url = "http://localhost:3000"

[environments.prod]
env_file = ".env.prod"
base_url = "https://api.example.com"
```

### Allowed keys

| Table | Keys | Rules |
| --- | --- | --- |
| `[defaults]` | `timeout_secs`, `body_limit`, `session`, `env_file`, `cacert`, `client_cert`, `client_key` | `body_limit` is a non-negative integer or `"full"`. `session` must match `[A-Za-z0-9_.-]+`. `client_cert` and `client_key` must be set together; setting only one is a config error. |
| `[secrets]` | `backend` | `"file"` (default) or `"keyring"`. Non-strings, other values, and unknown keys are config errors naming the config path. |
| `[environments.<name>]` | `env_file` plus arbitrary plain string variables | Variables must be valid identifiers such as `base_url`. They are plain `{{name}}` values, never secrets and never redacted. Never put secret values in `suzi.toml`. |

### Precedence and paths

Effective settings precedence:

1. CLI flags (`--timeout`, `--body-limit`, `--env-file`, `--cacert`, `--client-cert`, `--client-key`, `--session`)
2. Selected environment (`env_file`)
3. `[defaults]`
4. Built-in defaults (`timeout_secs = 30`, `body_limit = 4096`, file secret backend, `cacert`/client identity none, no session)

Relative `env_file`, `cacert`, `client_cert`, and `client_key` paths in the config resolve from the config file's directory. CLI paths and the secret store root (`.suzi/` under the working directory, or the keyring project scope) stay relative to the working directory — even when `--config` points elsewhere.

Example:

```bash
suzi run api.http --env dev --config config/dev-suzi.toml
suzi run service.http --discover-config  # closest parent suzi.toml, e.g. repo root
suzi env list --json
suzi config show --json --env dev        # env_vars values are always ***
```

## Env files

`--env-file <path>` or `env_file` in `suzi.toml` loads a dotenv-style file into a per-run map without modifying the process environment. The CLI `--env-file` overrides the selected environment's `env_file` and `[defaults] env_file`.

Syntax rules:

- Blank lines and full-line `#` comments are ignored.
- An optional leading `export ` is allowed.
- Keys must match `[A-Za-z_][A-Za-z0-9_]*`; `=` is required.
- Single-quoted values are literal.
- Double-quoted values support `\n`, `\r`, `\t`, `\"`, and `\\`.
- Unquoted values are trimmed; `KEY=` is allowed.
- Duplicate keys: last wins.
- Only trailing whitespace is allowed after a closing quote.

Malformed lines report `path:line: message`; missing/unreadable files report `failed to read env file`. Both are config errors (exit `2`) before any request.

```dotenv
# .env.local
export base_url=http://localhost:3000
SUZI_SECRET_API_TOKEN=demo-token-value
PLAIN_NOTE="hello\nworld"
EMPTY=
```

`SUZI_SECRET_*` entries are treated as secrets and redacted. Plain values are ordinary variables and are not redacted.

## Variable precedence

### Plain `{{name}}` variables

1. Captures from earlier requests in the current run
2. `--var NAME=VALUE` (or MCP `vars`)
3. Columns of the current [`--data`](cli.html#data-driven-runs) row
4. File-level `@name = value` variables
5. Process environment
6. Selected `[environments.<name>]` variables in `suzi.toml`
7. Effective env-file values (`--env-file` > environment `env_file` > `[defaults] env_file`)

Missing plain variables fail the request before any HTTP call.

### Secrets `{{secret:NAME}}`

1. Process environment `SUZI_SECRET_<NAME>` (uppercase)
2. Effective env-file `SUZI_SECRET_<NAME>`
3. Configured backend — file store (default) or project-scoped OS keyring
4. Missing

`suzi.toml` is never a secret source. With keyring mode, access is lazy: runs with no secret references, or references satisfied by env/env-file, never touch the keyring.

## Secrets and redaction

### File backend

`[secrets] backend = "file"` (the default) stores secrets in `.suzi/secrets.local.toml` relative to the working directory. Writes are atomic with mode `0600`, and `.suzi/.gitignore` is created to ignore the store. The root `.suzi/` remains the working directory even with `--config` elsewhere.

```bash
suzi secret set api_token       # hidden prompt on a TTY; one line on piped stdin
suzi secret list                # sorted names only; MCP list_secrets returns names only too
suzi secret rm api_token        # idempotent; prints only the name
```

`secret rm` rewrites the store atomically without that entry (or does nothing if absent). The file backend is plaintext on disk: restrict permissions, never commit it, and prefer `keyring` where an OS credential store is available.

### Keyring backend

Set `[secrets] backend = "keyring"` in `suzi.toml`. `secret set`, `secret list`, `secret rm`, and run-time resolution then use the OS credential store scoped to the canonicalized project root. Keyring mode never reads or creates `.suzi/secrets.local.toml` and leaves the existing file store untouched.

- Each project stores its own name index in the keyring; `secret list` returns only that project's names sorted, and removing the last name clears the index entry.
- Platforms: macOS Keychain, Windows Credential Manager, and Linux kernel keyutils session/persistent keyring via the `keyring` crate (no DBus/libsecret service required).
- Headless Linux hosts, containers, or environments without a kernel keyring may report the backend unavailable (Docker and Podman block it by default). Use `SUZI_SECRET_<NAME>`, `--env-file`, or switch to `backend = "file"` there; suzi never falls back to the plaintext file store by itself.
- Keyring failures are config errors (exit `2`) with redacted messages; secret values never print, including on `secret set` failure.

### What gets redacted

Known values are replaced with `***` in every string suzi renders: URLs, request headers/body, response headers/body, `--dry-run` output, JSON output, JUnit XML, error messages, MCP results, and UI results. `suzi list --detailed --json` and MCP `describe_requests` never resolve variables or secrets; secret placeholders and OAuth sensitive fields are masked as `***` in their metadata. Known values include:

- Resolved secret values (including env-file `SUZI_SECRET_<NAME>` values) and captured values.
- `@auth` resolved user/password values and the generated Basic authorization token, plus outputs of template transforms (`base64`, `urlencode`, `json`) derived from secret or captured values.
- Cookie values received via `Set-Cookie`, loaded from a session, or sent in explicit `Cookie` request headers.
- OAuth sensitive inputs (`client_secret`, `refresh_token`, authorization `code`, PKCE `code_verifier`, generated verifier/state), acquired and refreshed access tokens, and returned or rotated refresh tokens.
- Credentials discovered by response scanning.

- Credentials written literally in a request: `Authorization`, `Proxy-Authorization`, `X-Api-Key` and similar headers, sensitive keys in the body, and recognizable tokens. Dry runs and echoed responses hide them.

A known value is replaced in these forms:

- raw, including each line of 8 or more bytes of a multi-line value, and the value without surrounding whitespace
- percent-encoded once or twice, with `+` for a space, in any hex case
- JSON-escaped once or twice (`\"`, `\/`, `\u0041`), and as `\x41`
- HTML character references (`&amp;`, `&#38;`, `&#x26;`)
- hex in any case, for values of at least 4 bytes
- standard and URL-safe Base64, padded or not, also wrapped over lines, and inside a larger Base64 text at any alignment (such as `user:<secret>` in a Basic token) for values of at least 5 bytes

The search for a value with hundreds of backslashes in a row is limited: past a fixed amount of work, suzi replaces the rest of the text with one `***`.

There is **no minimum length for a value suzi resolved, captured, or received as a cookie**: a one-character secret is replaced everywhere it occurs, which can hide unrelated text. Use real-length secrets.

```text
$ suzi run api.http --dry-run --request login
POST http://localhost:3000/auth/login
content-type: application/json
body: {"user":"me","api_key":"***"}
```

### Response credential scanning

After every HTTP response, suzi scans the response body and sensitive response headers for credential-like values and adds them to the run's known values **before** rendering human, JSON, error, JUnit, MCP, or UI output. Assertions and captures still evaluate the raw response; captured values are sent raw on later requests and redacted in output. For `@download` responses, the body streams to disk and only the first 4 MiB is buffered, so body scanning (and assertions/captures) sees at most that prefix; sensitive response headers are always scanned.

Sensitive headers (case-insensitive):

- `authorization` and `proxy-authorization`: the credential after the scheme
- `set-cookie`: cookie values, also unquoted and percent-decoded
- `x-api-key`, `api-key`, `x-auth-token`, `x-access-token`, `x-refresh-token`, `x-session-token`, `x-csrf-token`, `x-xsrf-token`, `x-amz-security-token`

Patterns, in the body and in every response header except authentication challenges:

- `Bearer <token>` values of at least 8 characters, and `Basic <token>` that decodes to `user:password`
- Tokens with the prefix of a known issuer: GitHub, GitLab, AWS access key ID, Slack, Stripe, OpenAI, Anthropic, Google, npm, PyPI, SendGrid, Shopify, DigitalOcean, and Hugging Face
- JWTs: `eyJ...` with three dot-separated segments
- Private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
- Passwords in URLs (`scheme://user:password@host`) and URL signatures of 16 or more characters (`X-Amz-Signature`, `X-Goog-Signature`, `sig`, `signature`)
- JSON strings, and arrays of strings, under sensitive keys, ignoring case, `_`, and `-`: `password`, `passwd`, `passphrase`, `secret`, `client_secret`, `secret_key`, `secret_access_key`, `access_token`, `refresh_token`, `id_token`, `session_token`, `auth_token`, `bearer_token`, `api_key`, `authorization`, `private_key`, `token`. JSON inside a JSON string is read up to three levels deep. In text that is not one JSON document, such as NDJSON or a script, quoted `"key": "value"` pairs are used.
- Form and URL `key=value` pairs, including in redirect targets and URL fragments, for `password`, `passwd`, `secret`, `client_secret`, `access_token`, `refresh_token`, `id_token`, `api_key`, `apikey`, `authorization`, `private_key`, `token`, with their percent-decoded values

JSON high-entropy values under any key (including nested objects and arrays): string values of 24–512 bytes consisting only of `[A-Za-z0-9+/=_-]`, with at least one ASCII letter and one digit and Shannon entropy of at least 4.0 bits/char. Skipped by this rule: pure ASCII hex, canonical UUIDs, ULIDs, `***`, empty strings, prose/non-token strings, and values shorter than 24 or longer than 512 bytes.

Base64/Base64url-decoded credentials: JSON string values of 24–512 bytes in that token charset (including low-entropy ones) are tried as standard or URL-safe Base64, padded or unpadded. If the decoded bytes are text-only UTF-8 (no control characters other than newline, tab, or CR), the decoded text is checked with the existing heuristics above only (token patterns, sensitive form pairs + percent-decoded values, JSON string values under sensitive keys; **no** recursive entropy or Base64 scanning). If anything matches, the original Base64 string and every decoded matched value are added as known values. Invalid/non-UTF-8 Base64 and Base64 of non-sensitive payloads add nothing through this path.

Small or ordinary values are not added: empty values, values shorter than 6 characters for generic JSON/form/header findings, values with no ASCII alphanumeric, and `***` are ignored so short words are not redacted.

### Limits and raw artifacts

The [threat model](#threat-model) lists what redaction does not cover.

**Sensitive raw artifacts:**

- `# @download` writes exact raw response bytes with no redaction or scrubbing; files are written to a random temp file with mode `0600` on Unix (preserving a restrictive existing mode), but the saved file may contain sensitive data.
- `--record` fixtures have placeholders for known values, but can hold personal data and other values suzi does not know. With `--record-raw`, or when recorded before v2.3.0, they hold raw secrets. See [Record and replay](#record-and-replay). Fixtures use a random temp file with mode `0600` on Unix (preserving a restrictive existing mode).
- `--session` directories contain raw tokens and cookies. Never commit, copy, or print them.

### Threat model

**Goal:** someone who reads suzi's output (a coding agent, a CI log, a pasted report) should not learn a credential from it. The server may echo, re-encode, or transform what it receives.

**Trusted:** the machine, the user running suzi, the `.http` files, and the configuration. A process that runs as you can read the secret store or send a secret to a server of its choice. Redaction does not prevent that.

**Tested:** `tests/redaction.rs` runs the real binary against loopback servers and checks each form above in human, verbose, JSON, `--error-json`, JUnit, stream, MCP, and UI output. Dry runs, transport errors, redirects, OAuth responses, cookies, curl import, and parse errors have their own cases, and ordinary JSON with ids, hashes, UUIDs, and dates must come through unchanged.

**Not covered:**

- A known value whose letter case the server changed, such as an uppercased token, or that it reversed.
- Other transformations of a known value: hashes, encryption, compression, Base64 of Base64, hex with separators, three or more levels of escaping.
- Part of a value, such as a server that prints the first few characters. Only a value cut off by a failed stream is recognized, from 4 characters on.
- A value split across two stream events, or across two JSON fields. Splits between network chunks are joined first.
- Unknown credentials that match no rule above: short or low-entropy tokens, hex strings and UUIDs under an ordinary key, one-time codes, and personal data.
- Plain variables, `--var` values, `--data` cells, and named URL parameters such as `?token=...` that you write yourself, unless the value matches a token pattern. Use `{{secret:NAME}}`.
- Side channels: the length of a body, whether an assertion passed, and timing.
- The raw artifacts listed above.

### How other tools document this

Checked in December 2026 against each project's own documentation. "Not documented" means we did not find a statement, not that the tool lacks the behavior.

| Tool | Documented behavior |
| --- | --- |
| Hurl | Redacts `--secret` values and captures marked `redact` from standard error logs and reports, by exact match; a transformed value must be added as another secret. Responses on standard output, `--json` output, and response files of the JSON report are not redacted. [Templates](https://hurl.dev/docs/templates.html), [captures](https://hurl.dev/docs/capturing-response.html) |
| hen | Masks authorization, cookie, and API-key headers and values from `secret.env` and `secret.file`; `redact_header` and `redact_capture` add rules. Encoded forms are not documented. [Syntax reference](https://docs.rs/crate/hen/0.23.0/source/syntax-reference.md) |
| httpYac | No secret-masking option is documented on the configuration page; its example shows a custom logging hook that removes the authorization header. [Configuration](https://httpyac.github.io/config/) |
| Bruno | Masks secret variables as `****` in reports; CLI options omit headers or bodies from reports. Encoded forms are not documented. [Secret variables](https://docs.usebruno.com/secrets-management/secret-variables), [CLI options](https://docs.usebruno.com/bru-cli/commandOptions) |
| Postman | Masks local vault secrets in the Postman Console by default; this can be turned off. Masking inside responses is not documented there. [Vault secrets](https://learning.postman.com/docs/use/postman-vault/use-vault-secrets) |
| suzi | Redacts known values in the forms listed above, and credentials found by scanning, in all rendered output including response bodies, and in recorded fixtures. Raw artifacts are not redacted. |

## Sessions

Live runs persist cookies and OAuth tokens only when you opt in with `--session <NAME>` or `[defaults] session` in `suzi.toml`. CLI `--session` overrides config. Names must match `[A-Za-z0-9_.-]+`; invalid names are config errors (exit `2`).

- State lives under `.suzi/sessions/<NAME>/`; directories are mode `0700` and files mode `0600` on Unix. `.suzi/.gitignore` is updated to ignore `sessions/` and `session-locks/`.
- Concurrent live runs for the same session serialize from lock acquisition through load, run, and save using a lock file under `.suzi/session-locks/<NAME>.lock` (directories mode `0700`, files mode `0600` on Unix). Runs on different session names do not block each other, and lock files are never listed as sessions or read as session state.
- A live run loads state before any request. A missing session is empty; malformed or corrupt state is a config error (exit `2`) before any request.
- Runs reuse valid cached OAuth tokens and matching cookies, and can refresh expired tokens with persisted refresh tokens.
- Updated state is saved after the run even when requests or assertions fail or `--fail-fast` stops early. Save failures are config errors (exit `2`).
- `--dry-run` and `--replay` do not mutate network-side state; replay skips OAuth token acquisition. With no session, cookies are in-memory only for that run.
- OAuth cache entries persist access token, expiry metadata, refresh token where present, token URL, and grant inputs needed to refresh, keyed opaquely by resolved token URL plus grant form (raw secrets are not used in the key).

```bash
suzi run api.http --session dev
suzi session list
suzi session rm dev
```

`session list` prints names sorted, one per line, without reading contents. `session rm` removes the directory and prints only the name; removing a missing session is idempotent (exit `0`); invalid names exit `2`. Never print, copy, or commit session contents.

## Record and replay

`--record <dir>` saves each completed HTTP response after a live run as a deterministic JSON fixture under `<dir>`. `--replay <dir>` loads those fixtures by request file display path + request name and evaluates them with no network calls.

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

- **Key:** `(file, name)`, where `file` is the request file display path passed to `run` and `name` is `# @name` or the default `<file-stem>#<n>`. Duplicate keys in selected requests are a config error (exit `2`) for both record and replay before any request runs.
- **Filenames:** deterministic and safe, derived from the request key with no path separators or `..`.
- **Recording:** fixtures are written after the live run via a random `create_new(true)` temp file (mode `0600` on Unix, preserving a restrictive existing mode), sync, and rename. Responses over the 4 MiB in-memory cap fail that request and produce no fixture. Requests failing before a completed HTTP response (missing variables/secrets, OAuth failures, transport or body-read errors) produce no fixture; responses with failed assertions or captures are still saved. Directory creation, write, and rename errors exit `2`.
- **Download and non-UTF-8 responses:** `@download` responses and any response that is not plain UTF-8 text store the bytes base64-encoded in `body_base64` with `body: ""` (responses over the 4 MiB in-memory cap fail that request). Text responses recorded without `@download` keep the legacy `body` string; legacy fixtures without `body_base64` remain valid. Replay decodes `body_base64` when present and reads it with the saved `Content-Type` charset, as a live run does; a `body` string is used as is.
- **Replay behavior:** resolves variables/secrets, evaluates assertions, captures, cookie handling, response credential scanning, and known-value redaction against saved status/headers/body. It sends no HTTP, skips OAuth token acquisition and `@auth` resolution/injection (explicit headers are kept, and missing auth secrets do not fail replay), and never reads body or form files (saved fixtures still replay after files are deleted; resolved form field secrets remain known and redacted). For `@download`, replay reports `download: {path, bytes}` from the saved raw bytes but never writes a file.
- **Errors:** missing or malformed fixtures (including invalid `body_base64`) are per-request failures naming the fixture path (exit `1`); other requests still run unless `--fail-fast`. Conflicting flags (`--record` + `--replay`, or `--replay` + `--dry-run`) are config errors (exit `2`).

```bash
suzi run api.http --record fixtures
suzi run api.http --replay fixtures
suzi run api.http --tag smoke --record fixtures/smoke
suzi run api.http --tag smoke --replay fixtures/smoke --json
```

To serve the same fixtures to an app or another tool, use [`suzi mock`](cli.html#suzi-mock).

### What fixtures hide

- **Fixtures hold placeholders instead of secrets.** Before anything is written, every value that suzi hides in its output is replaced in the saved URL, headers, and body: resolved secrets, `@auth` and OAuth credentials, cookies, captured values, and credentials found by scanning. Replacement waits until the run has ended, so a value captured by the last request is also removed from the first fixture, with `--jobs` and `--fail-fast` too. It finds the same [encodings](#secrets-and-redaction) as output redaction.
- **Placeholders** look like `REDACTED1xxxxxxxx`. Within a run, the same value gets the same placeholder in every fixture, so captures and later requests still fit together. A placeholder keeps the length of longer values, and numbers, UUIDs, URLs, and JWTs keep their kind. It is numbered by first appearance and not computed from the value. The optional `redacted` field lists the placeholders of a fixture.
- **Short values:** captured, cookie, and scanned values under 6 characters stay, because replacing every `1` or `true` would break the response. Secrets and `@auth` values are replaced at any length. A captured JSON object or array keeps its structure; the values in it are replaced.
- **Binary bodies are not saved.** Suzi cannot see a secret inside a compressed or binary format, so the fixture gets `body_omitted` with the size instead, and the run prints a warning. Replay then sees an empty body but reports the original download size, and `suzi mock` sends an empty body. Text in any supported charset is saved, also for `@download`. The downloaded file itself is never changed.
- **Warnings:** if an assertion or capture gives another result on the placeholders than on the live response, such as `jsonpath $.token == <real value>`, the run prints a warning that names it.
- **`--record-raw`** (with `--record`) saves the exact response instead, as versions before 2.3 did; only `@auth` values are replaced, with `***`. Treat such fixtures, and those recorded by older versions, as secret material. They replay as before. MCP has no such option.
- **Still not covered:** names, email addresses, and other personal data that suzi does not know about, unknown credentials that match no [scanning rule](#secrets-and-redaction), hashes, and compressed or doubly encoded values inside text. Request names, file paths, and header names are saved as they are. Review fixtures before you commit them, and record against test accounts.

## Transport and TLS

- **HTTP/2:** negotiated via ALPN over TLS when the server supports it; otherwise HTTP/1.1.
- **Compression:** `Content-Encoding: gzip`, `deflate`, and `brotli` responses are decoded automatically.
- **Proxies:** standard `HTTP_PROXY`, `HTTPS_PROXY` (via HTTP `CONNECT`), and `NO_PROXY` environment variables are honored; `ALL_PROXY` is also supported by reqwest's system proxy support.
- **Bodies:** decoded to text with the `Content-Type` charset (for example ISO-8859-1, Shift_JIS, or UTF-16), and a byte-order mark overrides it and is removed. A missing, unknown, or clearly wrong charset means lossy UTF-8. SSE and NDJSON are always UTF-8. Assertions, captures, redaction, and output all use the decoded text; the 4 MiB cap counts received bytes.
- **Redirects:** default limit `10`; override per request with `# @redirects <N>` (`0..=100`). OAuth token acquisition/refresh always uses the default limit of `10`.
- **Timeouts:** default `30` seconds, configurable via `--timeout <secs>` or `[defaults] timeout_secs`; a per-request `# @timeout <secs>` overrides both for that request (and its OAuth acquisition/refresh).
- **Retries:** per-request `# @retry`; semantics and retryable statuses are in [`.http` files](http-files.html#retries).

### Custom CA bundle

`--cacert <path>` or `[defaults] cacert = "ca.pem"` trusts a custom PEM CA bundle for HTTPS requests. A missing, unreadable, or invalid bundle is a config error (exit `2`) before any request, including `--dry-run`. There is **no `--insecure` flag** and TLS verification cannot be disabled; for local or self-signed servers, pass the CA bundle with `--cacert`. `--replay` skips reading the bundle.

### Mutual TLS

`--client-cert <PEM>` and `--client-key <PEM>` (or `[defaults] client_cert`/`client_key`) present a client certificate identity on every live request, including `@oauth` token acquisition and refresh.

- Both must be provided together; supplying only one is a config error (exit `2`) even when the other comes from config. The CLI pair overrides the config pair.
- CLI paths resolve from the working directory; config paths resolve from the config file's directory.
- Validation happens before any request: both files must be readable, non-empty, valid PEM, and form a matching certificate chain + private key identity. Failures name the affected path(s), exit `2`, and never print key contents.
- Certificate file holds one or more PEM `CERTIFICATE` blocks (leaf first, then chain). Private key file holds one unencrypted private key block accepted by reqwest/rustls `Identity::from_pem`: PKCS#1 RSA (`RSA PRIVATE KEY`), SEC1 EC (`EC PRIVATE KEY`), or PKCS#8 (`PRIVATE KEY`, algorithm supported by rustls provider). Other PEM section kinds are rejected; key must match the leaf certificate.
- `--dry-run` validates the certificate/key files; `--replay` skips reading them like `--cacert` (structural pairing errors still exit `2`).

```bash
suzi run api.http --cacert ca.pem
suzi run api.http --cacert ca.pem --client-cert client.pem --client-key client.key
```

Next: [Coding agents](agents.html) to connect suzi to your harness, or [Reference](reference.html) for complete error and config rules.

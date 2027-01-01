# Configuration

`suzi` discovers project settings in `suzi.toml` in the working directory by default, or upward when you opt in with `--discover-config`. Environment variables, dotenv files, secret backends, sessions, and TLS material are deliberately kept out of `.http` files so they can differ per machine and never enter git.

## suzi.toml

`suzi schema --json` prints the deterministic schema for `suzi.toml` tables/settings and `.http` directives; this page and the [reference](reference.html#project-config) describe the same rules in prose. `suzi run` loads `suzi.toml` from the working directory by default. `--config <path>` always overrides it, `--discover-config` opts into searching parent directories for the closest `suzi.toml` (useful for monorepo service runs; discovery checks the current directory first, then each parent, and stops after the nearest ancestor containing `.git` or the filesystem root), and `--env <name>` selects a `[environments.<name>]` table. `suzi env list [--json]` and `suzi config show [--json]` use the same config selection rules; `config show` always redacts every `env_vars` value as `***`. In MCP `run_requests`, `discover_config`/`--discover-config` is confined to the server root, so it never reads a parent outside the workspace. The config also applies to `--dry-run`, `--replay`, `--record`, JSON/human/JUnit output, MCP `run_requests`, and UI runs.

A missing implicit config is fine. An explicit missing/unreadable file, malformed TOML, unknown key, invalid value, or unknown `--env` is a config error (exit `2`) before any request or network call. Suzi also reads the user config at `$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml` for `[policy]` and redaction exceptions; malformed user config is also an error, and user policy can only make rules stricter.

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

### Allowed keys

| Table | Keys | Rules |
| --- | --- | --- |
| `[defaults]` | `timeout_secs`, `body_limit`, `session`, `env_file`, `cacert`, `client_cert`, `client_key` | `body_limit` is a non-negative integer or `"full"`. `session` must match `[A-Za-z0-9_.-]+`. `client_cert` and `client_key` must be set together; setting only one is a config error. |
| `[secrets]` | `backend` | `"file"` (default), `"keyring"`, or `"command"`. Non-strings, other values, and unknown keys are config errors naming the config path. |
| `[secrets.commands]` | `<secret>` | Array of strings: the program followed by its arguments, run directly without a shell with a 30-second timeout; a relative program path containing `/` or `\` resolves from the config file's directory while bare names use `PATH`; output over 1 MiB is rejected. Keys must be valid secret names. Invalid arrays, non-strings, empty programs, or NUL bytes are config errors. Project commands require `suzi trust` approval (or `SUZI_TRUST=1` in CI); see [Command backend](secrets.html#command-backend). |
| `[secrets.hosts]` | `<secret>` | Array of exact ASCII host names or leading `*.` wildcard patterns; use punycode (`xn--`) for internationalized domains. Keys must be valid secret names. Bound secrets require HTTPS except on loopback (and plain loopback HTTP is refused when a proxy applies without a `NO_PROXY` exclusion); invalid values are config errors naming the config path. |
| `[policy]` | `allow_hosts` | Array of exact ASCII host names or leading `*.` wildcard patterns (no scheme, path, or port). Every request URL, OAuth endpoint, and redirect hop must match. Project and user config both apply when either sets it, so a host must match both lists; invalid values are config errors naming the config path. |
| `[policy.environments.<name>]` | `read_only` | Boolean (default `false`). Blocks live mutating actions when that environment is selected: non-GET requests, GET with `@download`, OAuth token exchange, and `--update-snapshots`; `true` in either project or user config wins. `--dry-run` still works. `read_only` belongs here, not under `[environments.<name>]`. |
| `[redact]` | `keys`, `headers`, `variables`, `packs`, `rules` | Strings and glob patterns (max 128 patterns of at most 128 bytes each); `packs` supports `"pii"`; `[[redact.rules]]` needs `name` and exactly one of `pattern` (linear-time regex, 1..=512 bytes, must not match empty text) or `jsonpath` (1..=256 bytes), max 64 rules total with directives. `[[redact.allow]] jsonpath = "..."` is accepted in the user config outside the repo, or in project `suzi.toml` after `suzi trust` approval (or `SUZI_TRUST=1` in CI). |
| `[environments.<name>]` | `env_file` plus arbitrary plain string variables | Variables must be valid identifiers such as `base_url`. They are plain `{{name}}` values, never secrets and never redacted unless listed in `[redact] variables`. Never put secret values in `suzi.toml`. |

Policy checks run in the shared run path for the CLI, MCP, and UI. `allow_hosts` applies to HTTP, WebSocket, gRPC, OAuth authorize/token URLs, and every redirect hop, even for requests with no secrets; `--dry-run` shows refusals. An empty `allow_hosts` list allows no hosts. `read_only` blocks live mutations before sending and cannot be overridden by MCP `allow_mutating: true`; GET requests and `--dry-run` still work. Project `suzi.toml` can never loosen a user policy: a host must satisfy both allow lists, and `read_only = true` in the user config wins over project `false`.

Project configs that define `[secrets.commands]` or `[[redact.allow]]` entries are not trusted by default: run `suzi trust` to approve the exact backend and entries, or set `SUZI_TRUST=1` in CI. The approval hash is stored outside the repo in the user config directory and changes to those entries require new approval. MCP and the UI cannot approve. See [Project approval](secrets.html#project-approval).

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

## Redaction rules

`[redact]` in `suzi.toml` lets a team describe its own secrets and sensitive fields without changing suzi's built-in rules:

- `keys` adds JSON/form key names or `*` globs treated as sensitive (for example `pin`, `iban`, `*_passcode`); `headers` adds request/response header names or globs (case-insensitive).
- `variables` names plain variables whose resolved values are treated as secrets everywhere.
- `packs = ["pii"]` enables email, Luhn-valid card number, and mod-97-valid IBAN detection; order numbers and invalid check digits stay readable.
- `[[redact.rules]]` adds named custom rules: `pattern` is a linear-time regular expression, and `jsonpath` hides the value at a JSONPath (for example `$.customer.national_id`).
- `.http` files can add rules for one request with `# @redact jsonpath <expr>`, `# @redact header <name>`, and `# @redact regex <pattern>`.

Adding protection works from project config, `.http` directives, and MCP `run_requests` (`redact` object). Removing protection works in the user's own config outside the repo (`$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml`), or in project `suzi.toml` after `suzi trust` approval (or `SUZI_TRUST=1` in CI), with `[[redact.allow]] jsonpath = "$.page.cursor"`. An unapproved project `[[redact.allow]]` is a config error. An allow exception skips automatic findings at that path, never resolved secrets, captures, or cookies, which stay hidden everywhere. MCP can add rules for a call but has no allow or trust argument.

Limits: at most 64 regex/JSONPath rules combined (including per-request directives), regex patterns are 1..=512 bytes with a bounded compiled size and rejected if they match empty text, JSONPaths are 1..=256 bytes, and `suzi config show --json` includes a `redaction` summary. Test a rule on sample text with `suzi redact --explain <file>`; it lists where/rule/count and never the hidden value.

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

`SUZI_SECRET_*` entries are treated as secrets and redacted. Plain values are ordinary variables and are not redacted unless listed in `[redact] variables`.

## Variable precedence

The same name can be defined in several places. The order is listed once, for [plain `{{name}}` variables](http-files.html#plain-variable-precedence) and for [secrets `{{secret:NAME}}`](http-files.html#secret-precedence).

## Secrets and redaction

Choose where secrets are stored with `[secrets] backend` and bind them to hosts with `[secrets.hosts]`. See [Secrets and redaction](secrets.html):

- [Host-bound secrets](secrets.html#host-bound-secrets)
- [Policy](secrets.html#policy)
- [File backend](secrets.html#file-backend), [keyring backend](secrets.html#keyring-backend), and [command backend](secrets.html#command-backend)
- [Project approval](secrets.html#project-approval)
- [What gets redacted](secrets.html#what-gets-redacted)
- [Response credential scanning](secrets.html#response-credential-scanning)
- [Limits and raw artifacts](secrets.html#limits-and-raw-artifacts)
- [Threat model](secrets.html#threat-model)
- [How other tools document this](secrets.html#how-other-tools-document-this)

## Sessions

`--session <NAME>` or `[defaults] session` keeps cookies and OAuth tokens between runs. See [Sessions](auth.html#sessions).

## Record and replay

`--record` and `--replay` save responses and use them offline. See [Record and replay](fixtures.html#record-and-replay) and [what fixtures hide](fixtures.html#what-fixtures-hide).

## Transport and TLS

- **HTTP/2:** negotiated via ALPN over TLS when the server supports it; otherwise HTTP/1.1.
- **Compression:** `Content-Encoding: gzip`, `deflate`, and `brotli` responses are decoded automatically.
- **Proxies:** standard `HTTP_PROXY`, `HTTPS_PROXY` (via HTTP `CONNECT`), and `NO_PROXY` environment variables are honored; `ALL_PROXY` is also supported by reqwest's system proxy support.
- **Bodies:** decoded to text with the `Content-Type` charset (for example ISO-8859-1, Shift_JIS, or UTF-16), and a byte-order mark overrides it and is removed. A missing, unknown, or clearly wrong charset means lossy UTF-8. SSE and NDJSON are always UTF-8. Assertions, captures, redaction, and output all use the decoded text; the 4 MiB cap counts received bytes.
- **Redirects:** default limit `10`; override per request with `# @redirects <N>` (`0..=100`). Requests carrying unbound secrets, captures, literal credentials, file bodies (`@body-file`/`@form-file`), cookies matching the request or redirect target, or a client-certificate identity stop at cross-origin redirects and follow only same-origin redirects. `[policy] allow_hosts` and bound-secret hosts are checked at every hop; bound secrets follow a cross-origin hop only to an allowed host. See the `# @redirects` row in [`.http` files](http-files.html). OAuth token acquisition/refresh always uses the default limit of `10` and applies the same host and protected redirect policy.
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

# Configuration, secrets, sessions, TLS

## suzi.toml

```toml
[defaults]
timeout_secs = 30
body_limit = 4096          # or "full"
env_file = ".env"
session = "dev"
cacert = "ca.pem"
client_cert = "client.pem" # must be set together with client_key
client_key = "client.key"

[secrets]
backend = "file"           # or "keyring" | "command"

[secrets.commands]
api_token = ["op", "read", "op://team/api/token"]

[secrets.hosts]
api_token = ["api.example.com", "*.staging.example.com"]

[policy]
allow_hosts = ["*.example.com", "localhost"]

[policy.environments.prod]
read_only = true

[redact]
keys = ["pin", "*_passcode"]
headers = ["X-Acme-*"]
variables = ["customer_email"]
packs = ["pii"]            # optional: emails, Luhn cards, mod-97 IBANs

[[redact.rules]]
name = "acme-key"
pattern = "acme_[a-z0-9]{32}"

[[redact.rules]]
name = "national-id"
jsonpath = "$.customer.national_id"

[environments.dev]
env_file = ".env.dev"
base_url = "http://localhost:3000"
```

- suzi loads `./suzi.toml` from the working directory. `--config <path>` overrides it.
- `--discover-config` searches parent directories for the closest one, stopping after the nearest `.git` directory or the filesystem root.
- `--env <name>` selects `[environments.<name>]`: an optional `env_file` plus any plain string variables with valid identifier names.
- No config file is fine. An explicit missing file, malformed TOML, unknown key, invalid value, or unknown `--env` exits `2` before any request.
- Settings precedence: CLI flags > selected environment > `[defaults]` > built-in defaults.
- Paths in the config resolve from its directory. CLI paths and the secret store resolve from the working directory.
- Environment variables here are plain and never redacted unless listed in `[redact] variables`. **Never put secret values in `suzi.toml`.**
- `[secrets.hosts]` maps each secret name to an array of exact ASCII host names or leading `*.`
  wildcard patterns (use punycode `xn--` for internationalized domains). Bound secrets require HTTPS
  (or `wss`) except on loopback (plain loopback HTTP is refused if a proxy applies without a
  `NO_PROXY` exclusion) and are refused before sending to any other host, across
  HTTP/WebSocket/gRPC/OAuth token URLs and every redirect hop; `--dry-run` shows refusals. Unbound
  secrets warn in `check`/`doctor` in 2.x; 3.0 will require binding.
- `[policy]` `allow_hosts` limits request hosts (exact ASCII hosts or leading `*.`; no scheme or port). Both project `suzi.toml` and the user config at `$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml` apply; stricter wins and project config cannot loosen user policy.
- `[policy.environments.<name>] read_only = true` blocks live mutations (non-GET, `@download`, OAuth token exchange, `--update-snapshots`) for the selected environment; `--dry-run` still works. `read_only` belongs here, not `[environments.<name>]`.
- `[redact]` adds key/header globs, secret variables, `pii` pack, and named `pattern`/`jsonpath` rules. Limits: 128 glob/variable entries, globs <=128 bytes, 64 rules total, regex <=512 bytes (linear, bounded size, no empty match), JSONPath <=256 bytes.
- Exceptions removing protection work in the user config `$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml`, or in project `suzi.toml` after approval: `[[redact.allow]] jsonpath = "$.page.cursor"`. An allow path never reveals a resolved secret, capture, or cookie.
- Approval: project `[secrets.commands]` and project `[[redact.allow]]` require `suzi trust` (or `SUZI_TRUST=1` in CI). Any change needs approval again; MCP and the UI cannot approve. The hash is stored in `$XDG_CONFIG_HOME/suzi/trust.toml` (or `~/.config/suzi/trust.toml`), outside the repo.
- `suzi env list` prints environment names. `suzi config show` prints effective settings with values masked.

## Env files

`--env-file <path>` loads a dotenv-style file for one run without changing the process environment. It overrides the configured `env_file`.

- Blank lines and full-line `#` comments are ignored. `export ` is optional. Keys match `[A-Za-z_][A-Za-z0-9_]*`. The last duplicate wins.
- Single quotes are literal. Double quotes support `\n`, `\r`, `\t`, `\"`, `\\`. Unquoted values are trimmed. Only whitespace may follow a closing quote.
- Malformed files report `path:line: message`; unreadable ones report `failed to read env file`. Both exit `2` before any request.
- `SUZI_SECRET_<NAME>` entries are secrets and are redacted. Other entries are plain and are not.

## Precedence

- Plain variables: captures > `--var` > `--data` columns > file `@name` variables > process environment > selected `suzi.toml` environment > env file.
- Secrets: process `SUZI_SECRET_<NAME>` > env-file `SUZI_SECRET_<NAME>` > configured backend. `suzi.toml` is never a secret source.

## Secrets

- `backend = "file"` (default) uses plaintext `.suzi/secrets.local.toml`. `backend = "keyring"` uses the OS credential store, isolated per project directory, and never touches `.suzi/`. **Never read either.**
- `backend = "command"` runs each `[secrets.commands]` program directly (no shell, stdin closed, 30-second timeout; relative paths containing `/` or `\` resolve from the config directory, bare names use PATH; output over 1 MiB rejected), keeps stdout/stderr out of errors, and caches each value once per run.
- Bind secrets to hosts with `[secrets.hosts]`. Unbound secrets still work in 2.x and get an `unbound_secret` warning from `suzi check` and `suzi doctor`; 3.0 requires binding.
- `suzi secret set NAME` stores a value from a hidden prompt, or one line of piped stdin. `suzi secret list [--json]` prints sorted names; JSON is `{"secrets":[...]}`. `suzi secret rm NAME` removes one; a missing name succeeds.
- These commands use `./suzi.toml` and have no `--config` flag. They print only names, never values. Failures and invalid names exit `2`. With `backend = "command"`, `set`/`rm` are rejected and `list` returns configured names without running commands; `doctor` and `check` never run commands either.
- In keyring mode `list` reads only this project's index and never scans other credentials.
- The keyring is used only when the environment and env file lack the value. If it is unavailable then, the run exits `2` with a redacted message.
- Headless Linux and containers may have no keyring. Use `SUZI_SECRET_<NAME>`, `--env-file`, or the file backend there.

## Sessions

`--session <NAME>` (or `[defaults] session`; the CLI wins) keeps cookies and OAuth tokens between live runs.

- Names match `[A-Za-z0-9_.-]+`; others exit `2`.
- State lives in `.suzi/sessions/<NAME>/` (directory `0700`, files `0600` on Unix) and is git-ignored through `.suzi/.gitignore`.
- **Session files hold raw tokens and cookies. Never read, print, commit, or share `.suzi/sessions/**`.** Loaded values are still redacted from output.
- A missing session starts empty. Corrupt state exits `2` before any request.
- Valid tokens are reused and expired ones refreshed when possible.
- State is saved after the run even if requests failed or `--fail-fast` stopped it. A save failure exits `2`.
- Runs of the same session wait for each other through `.suzi/session-locks/<NAME>.lock`; different sessions run concurrently.
- `--dry-run` and `--replay` neither read nor write session state.
- `suzi session list` prints sorted names only. `suzi session rm NAME` deletes one; a missing name succeeds and an invalid one exits `2`.

## TLS

- There is no `--insecure` flag and no way to disable verification. For local or self-signed servers pass the CA bundle with `--cacert <path>` (PEM).
- For mutual TLS pass `--client-cert <PEM>` and `--client-key <PEM>`. They apply to every live request, including `@oauth` token calls.
  - Both flags, or both config keys, must be set together. One flag plus one config key is an error. The CLI pair overrides the config pair.
  - The certificate file holds PEM `CERTIFICATE` blocks, leaf first. The key must be unencrypted, match the leaf, and be `RSA PRIVATE KEY`, `EC PRIVATE KEY`, or `PRIVATE KEY`. Other PEM sections are rejected.
- Missing, unreadable, invalid, or mismatched files exit `2` before any request, including with `--dry-run`. The error names the path and never prints key contents.
- `--replay` does not read these files, but a missing half of the pair still exits `2`.
- **Never read, echo, or log client key files.**

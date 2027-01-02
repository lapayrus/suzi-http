# Secrets and redaction

A request names a secret as `{{secret:NAME}}`. Suzi looks up the value when it runs the request, in this order:

1. Process environment `SUZI_SECRET_<NAME>` (uppercase)
2. The same name in the [env file](configuration.html#env-files)
3. The configured backend: the [file store](#file-backend) (default), the [OS keyring](#keyring-backend), or [commands](#command-backend)

A missing secret fails the request before any HTTP call. `suzi.toml` is never a secret source. Everything suzi prints then has the value replaced with `***`; the [threat model](#threat-model) says what that does not cover.

## Host-bound secrets

Bind a secret to the hosts that may receive it under `[secrets.hosts]` in `suzi.toml`:

```toml
[secrets.hosts]
api_token = ["api.example.com", "*.staging.example.com"]
```

- Entries are exact ASCII host names or a leading `*.` wildcard (`*.staging.example.com` matches subdomains, not the apex); use punycode (`xn--`) for internationalized domains. Ports are not part of the pattern; matching is case-insensitive.
- Bound secrets require HTTPS (or `wss`) except on loopback (`localhost`, `127.0.0.0/8`, `::1`). Plain HTTP to loopback is refused when `HTTP_PROXY`/`ALL_PROXY` applies unless `NO_PROXY` excludes that host, so secrets cannot be forwarded in cleartext to a proxy.
- Before anything is sent, and at every redirect hop, suzi checks the request URL, method, and secret names against these bindings for HTTP, WebSocket, and gRPC requests, and separately for OAuth token URLs. A refusal fails the request before the offending send; `--dry-run` shows the refusal too.
- Requests whose only sensitive content is bound secrets may follow a cross-origin redirect to another allowed host; other sensitive requests keep the same-origin redirect protection.
- Unbound secrets keep working in 2.x, and `suzi check` and `suzi doctor` warn about them. 3.0 will require binding.
- Invalid entries (a non-array value, invalid secret name, non-ASCII host name, URL, port, or misplaced wildcard) are config errors (exit `2`).

## Policy

`[policy]` limits where requests may go and can make an environment read-only:

```toml
[policy]
allow_hosts = ["*.example.com", "localhost"]

[policy.environments.prod]
read_only = true
```

- `allow_hosts` uses the same exact ASCII host names and leading `*.` wildcard rules as `[secrets.hosts]`. Every request URL must match, even with no secrets, across HTTP, WebSocket, gRPC, OAuth authorize/token URLs, and every redirect hop; `--dry-run` shows refusals. An empty list allows no hosts.
- `[policy.environments.<name>] read_only = true` blocks live mutating actions for the selected environment: non-GET requests, GET with `@download`, OAuth token exchange, and `--update-snapshots`. GET requests and `--dry-run` still work. Put `read_only` here, not under `[environments.<name>]`, whose keys are plain variables.
- Suzi also reads `[policy]` from `$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml`. The stricter rule wins: when both configs set `allow_hosts`, a host must match both lists, and `read_only = true` in either config applies. Nothing in the project `suzi.toml` can loosen the user policy.
- The CLI, MCP, and UI all use this check. `read_only` wins over MCP `allow_mutating: true`.
- Invalid types or host patterns are config errors (exit `2`) naming the config path.

## File backend

`[secrets] backend = "file"` (the default) stores secrets in `.suzi/secrets.local.toml` relative to the working directory. Writes are atomic with mode `0600`, and `.suzi/.gitignore` is created to ignore the store. The root `.suzi/` remains the working directory even with `--config` elsewhere.

```bash
suzi secret set api_token       # hidden prompt on a TTY; one line on piped stdin
suzi secret list                # sorted names only; MCP list_secrets returns names only too
suzi secret rm api_token        # idempotent; prints only the name
```

`secret rm` rewrites the store atomically without that entry (or does nothing if absent). The file backend is plaintext on disk: restrict permissions, never commit it, and prefer `keyring` where an OS credential store is available.

## Keyring backend

Set `[secrets] backend = "keyring"` in `suzi.toml`. `secret set`, `secret list`, `secret rm`, and run-time resolution then use the OS credential store scoped to the canonicalized project root. Keyring mode never reads or creates `.suzi/secrets.local.toml` and leaves the existing file store untouched.

- Each project stores its own name index in the keyring; `secret list` returns only that project's names sorted, and removing the last name clears the index entry.
- Platforms: macOS Keychain, Windows Credential Manager, and Linux kernel keyutils session/persistent keyring via the `keyring` crate (no DBus/libsecret service required).
- Headless Linux hosts, containers, or environments without a kernel keyring may report the backend unavailable (Docker and Podman block it by default). Use `SUZI_SECRET_<NAME>`, `--env-file`, or switch to `backend = "file"` there; suzi never falls back to the plaintext file store by itself.
- Keyring failures are config errors (exit `2`) with redacted messages; secret values never print, including on `secret set` failure.

## Command backend

Set `[secrets] backend = "command"` and map each secret to a program and its arguments:

```toml
[secrets]
backend = "command"

[secrets.commands]
api_token = ["op", "read", "op://team/api/token"]
```

- Suzi runs the program directly, never through a shell: the first item is the program and the rest are arguments. Standard input is closed. A program path containing `/` or `\` resolves from the config file's directory; bare names use `PATH`. A single trailing newline is trimmed; non-UTF-8 or empty output fails the request.
- Each command has a 30-second timeout and output over 1 MiB is rejected. Failures report only the secret name, program, and exit code or timeout; stdout and stderr never appear in errors or output. Resolved values are redacted like other secrets and cached once per run, even with `--jobs` or multiple requests.
- Process `SUZI_SECRET_<NAME>` and env-file values still win and do not run the command. A missing command secret fails the request; there is no fallback to the file store or keyring.
- `secret set` and `secret rm` reject the command backend as read-only. `secret list` and MCP `list_secrets` return the configured secret names sorted, without running commands. `check` and `doctor` never run command programs.
- Invalid entries (a non-array value, invalid secret name, empty program, non-string argument, or NUL byte) are config errors (exit `2`).

## Project approval

A cloned repository must not be able to run programs or remove redaction protection just by being opened. A project `suzi.toml` that defines `[secrets.commands]` or `[[redact.allow]]` entries is refused until the user approves it:

```bash
suzi trust                 # approve ./suzi.toml for this user
suzi trust --discover-config
```

`suzi trust` stores a SHA-256 hash of the selected `[secrets] backend`, command definitions, and project `[[redact.allow]]` JSONPaths in the user config directory outside the repository (`$XDG_CONFIG_HOME/suzi/trust.toml` or `~/.config/suzi/trust.toml`), keyed by the configured absolute config path (without resolving symlinks). Any change to the backend or those entries changes the hash and requires `suzi trust` again. Set `SUZI_TRUST=1` to opt in for CI without stored approvals. The CLI, MCP, UI, `check`, `doctor`, `redact`, and `config show` all enforce the same check; MCP has no approval tool and cannot approve. A malformed or unreadable trust file is a config error.

## What gets redacted

Known values are replaced with `***` in every string suzi renders: URLs, request headers/body, response headers/body, `--dry-run` output, JSON output, JUnit XML, error messages, MCP results, and UI results. `suzi list --detailed --json` and MCP `describe_requests` never resolve variables or secrets; secret placeholders and OAuth sensitive fields are masked as `***` in their metadata. Known values include:

- Resolved secret values (including env-file `SUZI_SECRET_<NAME>` values) and captured values.
- `@auth` resolved user/password values and the generated Basic authorization token, plus outputs of template transforms (`base64`, `urlencode`, `json`) derived from secret or captured values.
- Cookie values received via `Set-Cookie`, loaded from a session, or sent in explicit `Cookie` request headers.
- OAuth sensitive inputs (`client_secret`, `refresh_token`, authorization `code`, PKCE `code_verifier`, generated verifier/state), acquired and refreshed access tokens, and returned or rotated refresh tokens.
- Credentials discovered by response scanning.
- Plain variables named in `[redact] variables`, and values found by configured `keys`/`headers` patterns, named `pattern`/`jsonpath` rules, `packs`, and `# @redact` directives.

- Credentials written literally in a request: `Authorization`, `Proxy-Authorization`, `X-Api-Key` and similar headers, sensitive keys in the body, recognizable tokens, and sensitive-named URL query parameters in live requests. Literal credentials shorter than 6 characters are used for redirect protection but not added to global output redaction (resolved secrets, captures, and cookies have no minimum). Dry runs and echoed responses hide literal header and body credentials; dry runs keep named URL query parameters readable unless they match a token pattern.

A known value is replaced in these forms:

- raw, including each line of 8 or more bytes of a multi-line value, and the value without surrounding whitespace; ASCII upper/lower case variants are matched only for values of at least 4 characters (shorter values match exactly)
- percent-encoded once or twice, with `+` for a space, in any hex case
- JSON-escaped once or twice (`\"`, `\/`, `\u0041`), and as `\x41`
- HTML character references (`&amp;`, `&#38;`, `&#x26;`)
- hex in any case, for values of at least 4 bytes, and SHA-256 and MD5 hex digests of the value in any case
- case-sensitive standard and URL-safe Base64, padded or not, also wrapped over lines, inside a larger Base64 text at any alignment (such as `user:<secret>` in a Basic token) for values of at least 5 bytes, or Base64-encoded twice
- a contiguous piece of at least 12 bytes from a random, non-word-like, token-like known value up to 512 bytes with enough entropy, unless preceded by an ASCII alphanumeric character (such as a truncated token in an error message)
- for streamed responses, a suffix of an event that could start a supported whole-value spelling (raw, hex, Base64, Base64-of-Base64, digest, JSON-escaped including per-character `\uXXXX` escapes in either hex case, or percent-encoded once or twice in either hex case) is held back, using at most the first 4096 bytes of each spelling for the held tail and the next 4096 bytes to confirm continuation. The event stays pending with its original index and time: if the next event continues the spelling, the tail is carried into it and both are redacted together; otherwise the tail is released back to its owning event and the next event is unchanged. A trailing held tail at stream end becomes `***`, no synthetic event is added, and the aggregated `response.body` is rewritten to match the redacted events

The search for a value with hundreds of backslashes in a row is limited: past a fixed amount of work, suzi replaces the rest of the text with one `***`.

There is **no minimum length for a value suzi resolved, captured, or received as a cookie**: a one-character secret is replaced everywhere it occurs, which can hide unrelated text. Use real-length secrets.

```text
$ suzi run api.http --dry-run --request login
DRY-RUN  login
  POST http://localhost:3000/auth/login
  Content-Type: application/json

  {"user": "me", "api_key": "***"}
Summary: 1 passed, 0 failed, 1 total
```

## Custom redaction rules

Add protection for your own secrets without waiting for a built-in rule:

```toml
# suzi.toml (team-shared)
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
```

```http
# One request only:
# @redact jsonpath $.data.recovery_code
# @redact header X-Acme-Session
# @redact regex ticket-[0-9]{8}
GET {{base}}/account
```

- `keys` and `headers` match names or `*` globs (`?` matches one character), case-insensitively; a configured key follows the same location rules as built-in sensitive keys (short or numeric JSON values hidden in that field, longer values hidden everywhere).
- `variables` marks named plain `{{name}}` values as secrets wherever they appear.
- `packs = ["pii"]` hides emails, card numbers that pass the Luhn check, and IBANs whose mod-97 check digits pass; ordinary order numbers, invalid cards, and invalid IBANs stay readable.
- `[[redact.rules]]` requires `name` and exactly one of `pattern` (Rust `regex`, linear time) or `jsonpath`. Regex matches and JSONPath values are hidden with that rule name.
- `# @redact` accepts `jsonpath <expr>`, `header <name|glob>`, or `regex <pattern>` and applies only to that request (values it finds are redacted in the rest of the run's output). These directives are validated at parse time.
- Limits: at most 64 regex/JSONPath rules combined, pattern length 1..=512 bytes with a bounded compiled size, JSONPath 1..=256 bytes, glob length 1..=128 bytes, at most 128 key/header/variable entries; a regex that matches empty text is rejected. Invalid patterns, unknown packs, and invalid JSONPaths are config/parse errors (exit `2`).

**Exceptions need approval.** To stop hiding a value that was hidden by mistake, add it to the user config outside the repository (`$XDG_CONFIG_HOME/suzi/config.toml` or `~/.config/suzi/config.toml`), or to the project `suzi.toml` after `suzi trust` approval (or `SUZI_TRUST=1` in CI):

```toml
[[redact.allow]]
jsonpath = "$.page.cursor"
```

An unapproved project `[[redact.allow]]` is a config error, and a `.http` file or MCP `run_requests` cannot add exceptions. An exception only skips automatic findings at that JSON path: a resolved secret, capture, or cookie is still hidden everywhere, including at an allowed path. MCP `run_requests` can add rules with its `redact` object for that call but never accepts exceptions.

## Redact text and explain rules

`suzi redact [PATH|-] [--explain] [--config <path>] [--discover-config] [--env <name>]` runs the same scanning and redaction engine on arbitrary text or a file without sending HTTP:

```bash
kubectl logs api | suzi redact             # hide detected secrets in any text
suzi redact --explain response.json        # list where/rule/count; never values
```

Without `--explain`, it prints the input with matches and contextual JSON fields replaced by `***`, preserving other bytes and newlines; sensitive header-like `Name: value` lines use configured `headers` globs and built-in sensitive header names. `--explain` is the quick way to test a new `[redact]` rule: it prints a JSON array of `{where, rule, count}` grouped by location and rule and never includes a hidden value. JSON input uses paths such as `$.data.pin`, non-JSON text uses `$`, and header lines use `header:<lowercase-name>`.

Project and user `[redact]` rules, `SUZI_SECRET_*` process environment values, and configured `[redact] variables` from the selected environment or process environment apply. The command reads the config from `./suzi.toml` by default (`--config`, `--discover-config`, `--env` work as for `run`), never opens `.suzi/` or the keyring, and exits `2` for malformed config or unreadable input (`context.command = "redact"`).

## Response credential scanning

After every HTTP response, suzi scans the response body and sensitive response headers for credential-like values **before** rendering human, JSON, error, JUnit, MCP, or UI output. Each finding records its value, rule, and strength:

- **Certain** findings (issuer tokens, recognizable token formats, resolved secrets, captures, cookies, and user rules) are hidden everywhere, in every supported spelling.
- **Likely** findings (long random values, and values of 12 or more characters under a sensitive JSON key or non-cookie sensitive response header) are hidden everywhere too.
- **Contextual** findings (short, common, or numeric values under a sensitive JSON key or non-cookie sensitive response header, such as `"password": "required"` or `"password": 4930`) are hidden only in that field. The same word under an ordinary key or in prose remains readable. When an assertion reads a contextual field, its `actual` value is hidden as well. Quoted pairs, form/URL pairs, and `Set-Cookie` values keep global redaction and are not contextual.

Assertions and captures still evaluate the raw response; captured values are sent raw on later requests and are redacted in output. For `@download` responses, the body streams to disk and only the first 4 MiB is buffered, so body scanning (and assertions/captures) sees at most that prefix; sensitive response headers are always scanned.

JSON output always includes top-level `redactions`: an array of `{where, rule, count}` entries grouped by location and rule, with no hidden values. Contextual findings use their JSON path or header location; global matches are located in stored result fields before body-limit truncation or compact omission, and a cut-off body tail may have no separate entry. Header names, dry-run step names/conditions, and WebSocket names/direction groups are included; streamed matches come from raw event data before events/body redaction. Path keys and rule names are redacted without leaking contextual values. `suzi redact --explain` prints the same shape for arbitrary text, which makes it easy to test a new rule.

Sensitive headers (case-insensitive):

- `authorization` and `proxy-authorization`: the credential after the scheme
- `set-cookie`: cookie values, also unquoted and percent-decoded
- `x-api-key`, `api-key`, `x-auth-token`, `x-access-token`, `x-refresh-token`, `x-session-token`, `x-csrf-token`, `x-xsrf-token`, `x-amz-security-token`

Patterns, in the body and in every response header except authentication challenges:

- `Bearer <token>` values of at least 8 characters, and `Basic <token>` that decodes to `user:password`
- Tokens from the issuer table: GitHub classic and fine-grained, GitLab, AWS access key IDs, Slack bot/app tokens and webhook URLs, Discord webhook URLs, Stripe keys and webhook secrets, OpenAI, OpenRouter, Anthropic, Google, npm, PyPI, SendGrid, Shopify, DigitalOcean, Hugging Face, Perplexity, HashiCorp Vault, Pulumi, Databricks, Postman, Notion, Linear, Sourcegraph, and JWTs. Classic GitHub and npm tokens verify their base62 CRC32 checksum, so a bad checksum is left alone.
- JWTs: `eyJ...` with three dot-separated segments
- Private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
- Passwords in URLs (`scheme://user:password@host`) and URL signatures of 16 or more characters (`X-Amz-Signature`, `X-Goog-Signature`, `sig`, `signature`)
- JSON strings, and arrays of strings, under sensitive keys. Key names are split into words (`db_password`, `dbPassword`, and `DB-PASSWORD` all become `db` + `password`) and scored: secret words such as `password`, `pwd`, `secret`, `token`, `credential`, `apikey`, `otp`, `pin`, `signature`, `authorization`, `auth`, `jwt`, and `bearer` mark a field sensitive; words such as `type`, `count`, `max`, `min`, `limit`, `expires`, `public`, `policy`, `next`, `page`, `total`, `num`, `status`, `enabled`, `endpoint`, `url`, and `uri` cancel a match, so `token_type`, `token_count`, `expires`, `public_key`, `password_policy`, `next_page_token`, `authorization_endpoint`, and `token_url` stay ordinary; concatenated names ending in a secret word such as `newpassword` and `csrfmiddlewaretoken` are sensitive. `key` alone is ordinary, but qualified keys (`api_key`, `private_key`, `access_key`, `signing_key`) and `key` inside a sensitive parent such as `credentials` are sensitive. In a `{"name": "DB_PASSWORD", "value": ...}` object the name describes the value. JSON inside a JSON string is read up to three levels deep. In text that is not one JSON document, such as NDJSON or a script, quoted `"key": "value"` pairs are used.
- Bodies use `Content-Type` first, then content sniffing. JSON, NDJSON lines, forms, XML elements and attributes, HTML `<input>` fields and `<meta>` tags, YAML (nested containers, lists, block scalars, and `name`/`value` pairs), `.env` and INI lines, connection strings, and plain `name: value` lines become `(path, name, value)` fields scored by the same key-name rules; parent sensitive names such as YAML containers and INI sections carry to children. A failed parser falls back to line patterns, so malformed input is never skipped.
- Form and URL `key=value` pairs, headers, XML elements, and fields from the formats above use the same key-name scoring, including in redirect targets and URL fragments; form and URL values also have their percent-decoded forms checked

JSON high-entropy values under any key (including nested objects and arrays): string values of 24–512 bytes consisting only of `[A-Za-z0-9+/=_-]`, with at least one ASCII letter and one digit and Shannon entropy of at least 4.0 bits/char. Skipped as ordinary values: pure ASCII hex and commit hashes, canonical UUIDs, ULIDs, integrity values (`sha256-`, `sha384-`, `sha512-`), dates/times, and readable ids made of words recognized by a letter-pair score. Ordinary values stay visible under ordinary keys and are still hidden under sensitive keys; this entropy and Base64 path skips them. Also skipped: `***`, empty strings, prose/non-token strings, and values shorter than 24 or longer than 512 bytes.

Base64/Base64url-decoded credentials: JSON string values of 24–512 bytes in that token charset (including low-entropy ones) are tried as standard or URL-safe Base64, padded or unpadded. If the decoded bytes are text-only UTF-8 (no control characters other than newline, tab, or CR), the decoded text is checked with the existing heuristics above only (token patterns, sensitive form pairs + percent-decoded values, JSON string values under sensitive keys; **no** recursive entropy or Base64 scanning). If anything matches, the original Base64 string and every decoded matched value are added as known values. Invalid/non-UTF-8 Base64 and Base64 of non-sensitive payloads add nothing through this path.

Empty values, values with no ASCII alphanumeric, and `***` are ignored. Outside a sensitive field name, generic JSON/form/header values shorter than 6 characters are ignored. Short or numeric values under sensitive JSON keys and non-cookie response headers are kept as contextual findings and hidden only in their field.

## Limits and raw artifacts

The [threat model](#threat-model) lists what redaction does not cover.

**Sensitive raw artifacts:**

- `# @download` writes exact raw response bytes with no redaction or scrubbing; files are written to a random temp file with mode `0600` on Unix (preserving a restrictive existing mode), but the saved file may contain sensitive data.
- `--record` fixtures have placeholders for known values, but can hold personal data and other values suzi does not know. With `--record-raw`, or when recorded before v2.3.0, they hold raw secrets. See [Record and replay](fixtures.html). Fixtures use a random temp file with mode `0600` on Unix (preserving a restrictive existing mode).
- `--session` directories contain raw tokens and cookies. Never commit, copy, or print them.

## Threat model

**Goal:** someone who reads suzi's output (a coding agent, a CI log, a pasted report) should not learn a credential from it. The server may echo, re-encode, or transform what it receives.

**Trusted:** the machine, the user running suzi, the `.http` files, and the configuration. A process that runs as you can read the secret store or send a secret to a server of its choice. Redaction does not prevent that.

**Approved commands:** `suzi trust` makes the user approve the exact `[secrets.commands]` programs and project `[[redact.allow]]` entries, and any change needs approval again. This stops a cloned repository from running programs by itself. It does not sandbox an approved program: commands run with your user's privileges, and a full shell can run them or edit the user trust file directly.

**Tested:** `tests/redaction.rs` runs the real binary against loopback servers and checks each form above in human, verbose, JSON, `--error-json`, JUnit, stream, MCP, and UI output. Dry runs, transport errors, redirects, OAuth responses, cookies, curl import, and parse errors have their own cases, and ordinary JSON with ids, hashes, UUIDs, and dates must come through unchanged.

**Not covered:**

- A known value that the server reversed, or a case variant of a known value shorter than 4 characters.
- Other transformations of a known value: other hashes (not SHA-256 or MD5), encryption, compression, hex with separators, three or more levels of escaping.
- A short piece of a value (under 12 bytes), a piece preceded by an ASCII alphanumeric character, or a piece of a word-like or over-512-byte value, such as a server that prints only the first few characters. Only a value cut off by a failed stream is recognized, from 4 characters on.
- A stream split after the first 4096 bytes of a known spelling (or a continuation longer than 4096 bytes), or a value split across two JSON fields. Stream events handle supported whole-value spellings as described above, and splits between network chunks are joined first.
- Unknown credentials that match no rule above: short or low-entropy tokens under an ordinary key, long random tokens in plain text outside a sensitive key, hex strings and UUIDs under an ordinary key, one-time codes, and personal data (unless `packs = ["pii"]` is enabled or a configured key/rule covers it).
- Plain variables (unless listed in `[redact] variables`), `--var` values, `--data` cells, and named URL parameters such as `?token=...` that you write yourself, unless the value matches a token pattern. Live requests still register sensitive-named URL query parameters (such as `session_id`, `key`, `token`, or `credentials`) for redirect protection and output redaction when they are at least 6 characters; shorter literal credentials are protected from cross-origin redirects but not globally redacted. Dry runs keep named URL parameters readable. Use `{{secret:NAME}}`.
- In 2.x, a secret with no `[secrets.hosts]` binding can still be sent to any host a request names (with HTTPS not required); `suzi check` and `suzi doctor` warn about it, and 3.0 will require binding. Host binding does not stop a process that can edit `suzi.toml` or the `.http` file from choosing an allowed host. `[policy]` is stricter: a repo cannot loosen user policy, but a full shell can still edit the user config and run requests directly.
- Side channels: the length of a body, whether an assertion passed, and timing.
- The raw artifacts listed above.

## How other tools document this

Checked in December 2026 against each project's own documentation. "Not documented" means we did not find a statement, not that the tool lacks the behavior.

| Tool | Documented behavior |
| --- | --- |
| Hurl | Redacts `--secret` values and captures marked `redact` from standard error logs and reports, by exact match; a transformed value must be added as another secret. Responses on standard output, `--json` output, and response files of the JSON report are not redacted. [Templates](https://hurl.dev/docs/templates.html), [captures](https://hurl.dev/docs/capturing-response.html) |
| hen | Masks authorization, cookie, and API-key headers and values from `secret.env` and `secret.file`; `redact_header` and `redact_capture` add rules. Encoded forms are not documented. [Syntax reference](https://docs.rs/crate/hen/0.23.0/source/syntax-reference.md) |
| httpYac | No secret-masking option is documented on the configuration page; its example shows a custom logging hook that removes the authorization header. [Configuration](https://httpyac.github.io/config/) |
| Bruno | Masks secret variables as `****` in reports; CLI options omit headers or bodies from reports. Encoded forms are not documented. [Secret variables](https://docs.usebruno.com/secrets-management/secret-variables), [CLI options](https://docs.usebruno.com/bru-cli/commandOptions) |
| Postman | Masks local vault secrets in the Postman Console by default; this can be turned off. Masking inside responses is not documented there. [Vault secrets](https://learning.postman.com/docs/use/postman-vault/use-vault-secrets) |
| suzi | Redacts known values in the forms listed above, and credentials found by scanning, in all rendered output including response bodies, and in recorded fixtures. Raw artifacts are not redacted. |

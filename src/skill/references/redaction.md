# Redaction and its limits

Known values are replaced with `***` in everything suzi renders: URLs, headers, bodies, dry runs, JSON, JUnit, and errors. Assertions and captures still see the raw response, and captured values are sent raw to later requests.

## Known values

- Resolved secrets, including env-file `SUZI_SECRET_<NAME>` values.
- Captured values, including header captures.
- Cookies from `Set-Cookie`, explicit `Cookie` headers, and loaded sessions.
- `@auth` users, passwords, and Basic tokens.
- OAuth client secrets, codes, verifiers, `state`, and all access and refresh tokens. The printed browser authorization URL is the one exception: see [auth](auth.md#browser).
- Transform output derived from a secret or capture.
- Credentials written literally in request headers, under sensitive body keys, in a token format below, or in sensitive-named URL query parameters in live requests. Literal credentials shorter than 6 characters are used for redirect protection but not globally redacted (resolved secrets, captures, and cookies have no minimum). Dry runs keep named URL parameters readable unless they match a token pattern.

Each is matched raw (ASCII upper/lower case for 4+ chars), percent-encoded or JSON-escaped (once or twice), as HTML character references, as hex or SHA-256/MD5 hex in any case, and as case-sensitive Base64 (also inside larger Base64 text or Base64-encoded twice).
- Custom rules: `[redact]` keys/headers globs, variables, `packs=["pii"]` (emails, Luhn cards, mod-97 IBANs), named regex/JSONPath rules, and per-request `@redact jsonpath|header|regex`.
  Limits: 64 rules, regex <=512 bytes linear and never matching empty text, JSONPath <=256 bytes, globs <=128 bytes. Allow exceptions (`[[redact.allow]]`) work in the user config or approved project config (requires `suzi trust` or `SUZI_TRUST=1` in CI), never `.http` directives or MCP; they never reveal resolved secrets, captures, or cookies.
- 12+ random non-word-like token bytes up to 512 are hidden (not after ASCII alphanumeric). Stream events hold a tail starting a whole-value spelling (with `\uXXXX`/percent escapes in either case; 4096-byte prefix plus 4096 continuation) with its owning event: both are redacted if continued, else the tail is released. A trailing tail becomes `***`; no synthetic event; `response.body` matches redacted events.

**Not redacted:** plain variables (unless listed in `[redact] variables`), `--var` values, `suzi.toml` environment variables (unless listed), other env-file entries, defaults, and built-ins.

## Response scanning

After each response, suzi looks for credentials it was not told about and redacts findings by strength:

- **Certain** (issuer tokens, recognizable token formats, resolved secrets, captures, cookies, user rules) and **Likely** (long random values, and values of 12+ characters under a sensitive JSON key or non-cookie response header) are hidden everywhere.
- **Contextual** (short, common, or numeric values under a sensitive JSON key or non-cookie response header, such as `"password": "required"` or `"password": 4930`) are hidden only in that field. Assertions reading a contextual field show `***` for `actual`. Quoted pairs, form/URL pairs, and `Set-Cookie` stay global.

- Sensitive headers: `authorization`, `proxy-authorization`, `set-cookie`, `x-api-key`, `x-amz-security-token`, and `x-auth-`, `x-access-`, `x-refresh-`, `x-session-`, `x-csrf-`, and `x-xsrf-token`.
- Token patterns from the issuer table: `Bearer <token>` of 8 or more characters, `Basic` tokens, JWTs, private key blocks, URL passwords and signatures, GitHub, GitLab, AWS, Slack, Discord webhook URLs, Stripe, OpenAI, Google, npm, and other issuer tokens. Classic GitHub and npm tokens verify a base62 CRC32 checksum; tokens with a bad checksum are left alone.
- JSON strings, headers, form fields, URL parameters, and XML elements under sensitive names. Names split into words (`db_password`, `dbPassword`, `DB-PASSWORD`): secret words include `password`, `pwd`, `secret`, `token`, `credential`, `apikey`, `otp`, `pin`, and `signature`.
- Formats: JSON, NDJSON lines, forms, XML, HTML inputs/meta tags, YAML, `.env`/INI, connection strings, and `name: value` lines become fields scored the same way. Content-Type comes first, then content; malformed input falls back to line patterns.
- Cancel words such as `type`, `count`, `expires`, `public`, `policy`, `next`, `page`, `endpoint`, and `url` keep `token_type`, `next_page_token`, `public_key`, and `token_endpoint` ordinary. Concatenated forms such as `newpassword` and `csrfmiddlewaretoken` are sensitive.
- `key` alone is ordinary unless qualified (`api_key`) or inside a sensitive parent (`credentials.key`); in `{"name": "DB_PASSWORD", "value": ...}` the name marks the value sensitive.
- Any JSON string of 24 to 512 characters from `[A-Za-z0-9+/=_-]` with a letter, a digit, and entropy of at least 4.0 bits per character. Ordinary UUIDs, hashes, integrity values, dates, and word-like ids (letter-pair score) are skipped; under a sensitive key they are still hidden.
- Such strings are also Base64-decoded; if the text matches a rule above, both forms are redacted.
- For `@stream`, each event and the whole body are scanned. A tail that could start a supported whole-value spelling is held with its event: continued tails merge into the next event; otherwise the tail is released. A trailing held tail becomes `***`; `response.body` is rewritten to match redacted events. For `@download`, only the first 4 MiB.

## Text and explanations

- `suzi redact [PATH|-] [--explain]` runs the engine on stdin or a file using `[redact]` rules (no HTTP, no `.suzi/` or keyring read). Plain mode preserves input except `***` replacements and treats sensitive header-like `Name: value` lines as headers; `--explain` prints JSON `[{where, rule, count}]` with JSON paths, `$` for other text, or `header:<name>`, and never values. Use it to test a new rule.
- `suzi run --json` always includes top-level `redactions` in the same shape, covering contextual fields and global detections in stored result fields before truncation/compact. Path keys and rule names are redacted with contextual values included.

## Limits

These are **not scanned** or not detected:

- Unknown low-entropy tokens, pure hex hashes, UUIDs, ULIDs, prose, readable ids, and Base64 of non-sensitive data.
- Generic values outside sensitive names that are shorter than 6 characters or have no ASCII letters or digits. Short or numeric values under sensitive JSON keys and non-cookie response headers are still hidden in that field. Resolved secrets and captures have no minimum.
- Entropy and Base64 in bodies that are not valid JSON or NDJSON lines, and long random tokens in plain text outside a sensitive key or token pattern.
- A reversed known value, or case variants of values under 4 chars.
- Other hashes, compression, short pieces (<12 bytes), pieces preceded by alphanumeric, or pieces of word-like/over-512-byte values (except cut tails from 4 chars); stream splits after 4096-byte spelling prefixes or continuations; arbitrary personal data unless `pii` pack or configured rule/key covers it.
- A secret split across two JSON fields.
- Raw files: downloads, sessions, and `--record-raw` fixtures. Do not print or share them. Other [fixtures](fixtures.md) have placeholders for known values.

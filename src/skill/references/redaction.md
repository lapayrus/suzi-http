# Redaction and its limits

Known values are replaced with `***` in everything suzi renders: URLs, headers, bodies, dry runs, JSON, JUnit, and errors. Assertions and captures still see the raw response, and captured values are sent raw to later requests.

## Known values

- Resolved secrets, including env-file `SUZI_SECRET_<NAME>` values.
- Captured values, including header captures.
- Cookies from `Set-Cookie`, explicit `Cookie` headers, and loaded sessions.
- `@auth` users, passwords, and Basic tokens.
- OAuth client secrets, codes, verifiers, `state`, and all access and refresh tokens. The printed browser authorization URL is the one exception: see [auth](auth.md#browser).
- Transform output derived from a secret or capture.

Each is matched raw, URL-percent-encoded, JSON-string-escaped, and as standard or URL-safe Base64, padded or not.

**Not redacted:** plain variables, `--var` values, `suzi.toml` environment variables, other env-file entries, defaults, and built-ins.

## Response scanning

After each response, suzi looks for credentials it was not told about and redacts them too.

- Sensitive headers: `authorization`, `proxy-authorization`, `set-cookie`, `x-api-key`, `x-auth-token`.
- Token patterns:
  - `Bearer <token>` of 8 or more characters, and JWTs (`eyJ...`).
  - GitHub: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`.
  - AWS: `AKIA` or `ASIA` plus 16 characters. Slack: `xox[baprs]-...`.
- JSON string values and form pairs under these keys, any case: `password`, `passwd`, `secret`, `client_secret`, `access_token`, `refresh_token`, `id_token`, `api_key`, `apikey`, `authorization`, `private_key`, `token`.
- Any JSON string of 24 to 512 characters from `[A-Za-z0-9+/=_-]` with a letter, a digit, and entropy of at least 4.0 bits per character.
- Such strings are also Base64-decoded; if the text matches a rule above, both forms are redacted.
- For `@stream`, each event and the whole body are scanned. For `@download`, only the first 4 MiB.

## Limits

These are **not scanned** or not detected:

- Unknown low-entropy tokens, pure hex hashes, UUIDs, prose, and Base64 of non-sensitive data.
- Values that are empty, shorter than 6 characters, or have no ASCII letters or digits.
- Key names, entropy, and Base64 in bodies that are not valid JSON. Those get only token patterns and form pairs.
- Base64 of a larger payload that contains a known value, hashes of it, or double encoding.
- A secret split across two stream events.
- Raw files: fixtures, downloads, and sessions. Do not print or share them.

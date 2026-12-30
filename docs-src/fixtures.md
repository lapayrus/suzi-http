# Record and replay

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

To serve the same fixtures to an app or another tool, use [`suzi mock`](#suzi-mock).

- **Fixtures can still hold personal data and unknown credentials**, so review them before you commit them. Never commit fixtures recorded with `--record-raw` or before v2.3.0. See [What fixtures hide](#what-fixtures-hide) for the rules.
- **Replay still resolves `{{secret:NAME}}`** in URLs, headers, and bodies. Where the real secret is not available, such as in CI, a dummy value works: `SUZI_SECRET_NAME=dummy`.

## What fixtures hide

- **Fixtures hold placeholders instead of secrets.** Before anything is written, every value that suzi hides in its output is replaced in the saved URL, headers, and body: resolved secrets, `@auth` and OAuth credentials, cookies, captured values, and credentials found by scanning. Replacement waits until the run has ended, so a value captured by the last request is also removed from the first fixture, with `--jobs` and `--fail-fast` too. It finds the same [encodings](secrets.html#what-gets-redacted) as output redaction.
- **Placeholders** look like `REDACTED1xxxxxxxx`. Within a run, the same value gets the same placeholder in every fixture, so captures and later requests still fit together. A placeholder keeps the length of longer values, and numbers, UUIDs, URLs, and JWTs keep their kind. It is numbered by first appearance and not computed from the value. The optional `redacted` field lists the placeholders of a fixture.
- **Short values:** captured and cookie values are replaced at any length, as are secrets and `@auth` values. Response-scanned contextual findings (short, common, or numeric values under sensitive JSON keys or non-cookie response headers) are also replaced with placeholders that keep their JSON kind; other scanned values shorter than 6 characters stay, because replacing every `1` or `true` would break the response. A captured JSON object or array keeps its structure; the values in it are replaced.
- **Binary bodies are not saved.** Suzi cannot see a secret inside a compressed or binary format, so the fixture gets `body_omitted` with the size instead, and the run prints a warning. Replay then sees an empty body but reports the original download size, and `suzi mock` sends an empty body. Text in any supported charset is saved, also for `@download`. The downloaded file itself is never changed.
- **Warnings:** if an assertion or capture gives another result on the placeholders than on the live response, such as `jsonpath $.token == <real value>`, the run prints a warning that names it.
- **`--record-raw`** (with `--record`) saves the exact response instead, as versions before 2.3 did; only `@auth` values are replaced, with `***`. Treat such fixtures, and those recorded by older versions, as secret material. They replay as before. MCP has no such option.
- **Still not covered:** names, email addresses, and other personal data that suzi does not know about, unknown credentials that match no [scanning rule](secrets.html#response-credential-scanning), hashes, and compressed or doubly encoded values inside text. Request names, file paths, and header names are saved as they are. Review fixtures before you commit them, and record against test accounts.

## suzi mock

`suzi mock <DIR> [--port <PORT>]` serves fixtures written by `suzi run --record` on `127.0.0.1` and prints the base URL (default: an ephemeral port). It matches method, path, and query (in any order), then falls back to the first fixture for that method and path. Unknown paths return `404`, and recorded paths with another method return `405`. Where a fixture has a [placeholder](#what-fixtures-hide) in its path or query, any value matches, after exact matches. Fixtures load once at startup, `Host` must be loopback, and anything on this machine can read the responses. A missing, empty, or malformed fixture directory exits `2`.

```bash
suzi run api.http --record fixtures
suzi mock fixtures --port 4000
suzi run api.http --var base=http://127.0.0.1:4000
```

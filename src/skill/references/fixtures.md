# Fixtures: record, replay, mock

**Fixtures have placeholders for known secrets, but may hold personal data or unknown credentials. Do not commit, share, or print them unless the human has reviewed them. Fixtures from `--record-raw`, or from suzi before 2.3, hold raw secrets.**

## Record

`suzi run --record <dir>` runs live and then saves each completed response as JSON, including responses with failed assertions or captures.

- A fixture is identified by `(file path, request name)`. File names are deterministic and safe. Duplicate identities exit `2`, so give requests unique names.
- Files are written atomically, mode `0600` on Unix; a restrictive existing mode is kept. Directory and write errors exit `2`.
- Requests that fail before a complete response are not saved. A response over 4 MiB fails that request, including downloads.
- Token responses are never saved. `--dry-run --record` sends and writes nothing.
- `@download` and non-UTF-8 text bodies are stored in base64 in `body_base64` with `body` empty; other text stays in `body`.
- Secrets, `@auth` and OAuth values, and scanned credentials—including short or numeric contextual values under sensitive JSON keys or non-cookie headers—are saved as placeholders such as `REDACTED1xxxx`: the same one for the same value in all fixtures of a run, listed in `redacted`. Numbers, UUIDs, URLs, and JWTs keep their kind. Captured and cookie values and other scanned values stay when shorter than 6 characters.
- Binary bodies are left out with a warning, because they cannot be checked; `body_omitted` has the size.
- A warning names each assertion or capture that will differ on replay because it depends on a real value. Prefer `exists`, `type`, or `matches` there.
- `--record-raw` saves exact responses instead. Use it only when the human asks. MCP does not have it.

## Replay

`suzi run --replay <dir>` evaluates assertions, captures, cookies, and redaction against saved responses with no network calls.

- It skips `@auth`, `@oauth`, sessions, certificates, retries, polling, and body or form files.
- A missing or malformed fixture fails that request (exit `1`) and names the path. Other requests still run unless `--fail-fast`.
- `--replay` conflicts with `--record` and `--dry-run` (exit `2`).
- Downloads report `"download":{"path","bytes"}` but write no file.

## Mock server

`suzi mock <DIR> [--port <PORT>]` serves recorded fixtures on `127.0.0.1` and prints the base URL. The default port is ephemeral.

- It runs until interrupted, so start it in the background.
- It matches method, path, and query in any order, then falls back to the first fixture for that method and path. A placeholder in a recorded path or query matches any value.
- Unknown paths return `404`. A recorded path with another method returns `405`.
- Fixtures load once at startup. A missing, empty, or malformed directory exits `2`.
- `Host` must be loopback, but anything on this machine can read the responses.

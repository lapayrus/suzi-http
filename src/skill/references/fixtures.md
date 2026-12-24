# Fixtures: record, replay, mock

**Fixtures hold raw responses and request metadata, and may contain secrets, tokens, or cookies. Do not commit, share, or print them.**

For `@auth` requests the resolved auth values are redacted in the saved URL, headers, and body, but everything else stays raw. Normal suzi output still redacts known values during replay.

## Record

`suzi run --record <dir>` runs live and then saves each completed response as JSON, including responses with failed assertions or captures.

- A fixture is identified by `(file path, request name)`. File names are deterministic and safe. Duplicate identities exit `2`, so give requests unique names.
- Files are written atomically, mode `0600` on Unix; a restrictive existing mode is kept. Directory and write errors exit `2`.
- Requests that fail before a complete response are not saved. A response over 4 MiB fails that request, including downloads.
- Token responses are never saved. `--dry-run --record` sends and writes nothing.
- `@download`, binary, and non-UTF-8 bodies are stored as raw bytes in base64 in `body_base64` with `body` empty; other text stays in `body`. Older fixtures without `body_base64` still work.

## Replay

`suzi run --replay <dir>` evaluates assertions, captures, cookies, and redaction against saved responses with no network calls.

- It skips `@auth`, `@oauth`, sessions, certificates, retries, polling, and body or form files.
- A missing or malformed fixture fails that request (exit `1`) and names the path. Other requests still run unless `--fail-fast`.
- `--replay` conflicts with `--record` and `--dry-run` (exit `2`).
- Downloads report `"download":{"path","bytes"}` but write no file.

## Mock server

`suzi mock <DIR> [--port <PORT>]` serves recorded fixtures on `127.0.0.1` and prints the base URL. The default port is ephemeral.

- It runs until interrupted, so start it in the background.
- It matches method, path, and query in any order, then falls back to the first fixture for that method and path.
- Unknown paths return `404`. A recorded path with another method returns `405`.
- Fixtures load once at startup. A missing, empty, or malformed directory exits `2`.
- `Host` must be loopback, but anything on this machine can read the responses.

# Local UI

`suzi ui [PATH] [--port <PORT>]` serves a local browser UI for the `.http` files under `PATH` (default `.`). It binds only to `127.0.0.1`; there is no daemon and nothing listens beyond the loopback interface. Folders skipped by `suzi run` (hidden, `node_modules`, `target`, `.gitignore` matches) are skipped here too unless `PATH` names one. The port defaults to `0`, which selects an ephemeral port.

```bash
suzi ui
suzi ui api/ --port 8080
```

On success suzi prints `http://127.0.0.1:<port>/?token=<token>` to stdout and serves until terminated. Each startup generates a fresh 64-character hex access token and includes it in that startup URL. Invalid port arguments and bind/listen errors exit `2` with no URL on stdout.

## What the page supports

The page at `/` is embedded and self-contained: inline HTML, CSS, and JavaScript with no external resources, fonts, or scripts. Server-provided data is rendered as text rather than HTML. Opening the printed startup URL gives the page its per-start access token; the page keeps the token for the tab session and sends it on API requests. Keep the startup URL (or token) available to reload the page, since `/` itself also requires the token.

- Lists each request with its file, name, method, URL, and tags.
- Targets individual rows and filtered selections by exact request identity (`file` + 1-based `index`), so duplicate request names across files stay distinct.
- Filters by text and by tag, and provides Dry-run and Run actions for an individual request or for the current filtered selection.
- Opt-in **With deps** checkbox (default off) sends `with_deps: true` so selected requests prepend their earlier same-file capture dependencies transitively; unresolved dependency errors and warnings appear in the result panel.
- **Fail on 4xx/5xx** checkbox (default off) sends `fail_on_status: true`, like `suzi run --fail-on-status`.
- **Variables** overrides plain variables for each run, like `--var`. They are not for secrets: values are plain text and can appear in results. The page keeps them only in memory, never in the URL or browser storage, so a reload clears them.
- **Fixtures** records responses to a folder in the project, or replays them without sending anything. Recording overwrites earlier recordings of the same requests, and the files have [placeholders for known secrets](fixtures.html#what-fixtures-hide) but can hold personal data, so review them before you share them. While it is on, the Run buttons read **Record** or **Replay**. Dry-run is off while replaying.
- Requests with `# @poll` show their attempts and interval.
- Environment selector populated from the working directory's `suzi.toml` via `/api/environments`.
- A result card per request: outcome, status, timing, failed assertions, whether nothing was asserted, and for a dry run the resolved request. Errors come with their fix hint. The redacted JSON below is the same document as `suzi run --json`, including top-level `redactions` entries (`{where, rule, count}`, never values).
- Light and dark color schemes, method and tag badges, responsive controls, mobile cards, accessible labels, and table headers.
- Runs use the normal parser, runner, config, secrets, policy, assertions, captures, and redaction pipeline. `--dry-run` behavior in the UI resolves variables and prints requests without sending HTTP; Run sends live HTTP requests and can mutate the target server, subject to `[policy]` host allowlists and read-only environments from project and user config. Project `[secrets.commands]` and project `[[redact.allow]]` entries require `suzi trust` approval (or `SUZI_TRUST=1` in CI); the UI cannot approve them.

## Local JSON API

All API routes — and `GET /` — require the per-start token from the startup URL. Send the token in an `X-Suzi-Token` header or as a `token` query parameter. A missing token returns `401` JSON with `{"error":"missing token"}`; an incorrect token returns `401` JSON with `{"error":"invalid token"}`. The path served by `suzi ui` is fixed at startup; query parameters cannot change it.

### `GET /api/requests`

Returns the requests under the configured path as a JSON array:

```json
[
  {
    "file": "api.http",
    "index": 1,
    "name": "login",
    "method": "POST",
    "url": "http://localhost:3000/auth/login",
    "tags": ["smoke"]
  }
]
```

`index` is the request's 1-based position within its file, even when names repeat across files. Use `file` and `index` together to target an exact request. `tags` is `[]` for untagged requests. Requests with `# @poll` also have `"poll": {"attempts": 5, "interval_ms": 2000}`. `{{secret:NAME}}` placeholders are shown as `***`; other placeholders stay literal. The file paths returned are the display paths for the configured `PATH`.

### `GET /api/environments`

Returns the sorted `[environments.<name>]` names from the working directory's `suzi.toml`:

```json
{"environments": ["dev", "prod"]}
```

A missing config returns an empty array. Config errors return `400` JSON.

### `POST /api/run`

Runs selected requests through the normal run pipeline and returns the same JSON document as `suzi run --json`, including known-value redaction and top-level `redactions` entries with no values.

The request **must** have an `X-Suzi-Token` header or `token` query parameter and `Content-Type: application/json` (media type matched case-insensitively; parameters are ignored). A missing or different media type returns `415` JSON.

The optional JSON body accepts:

| Field | Type | Meaning |
| --- | --- | --- |
| `dry_run` | boolean, default `false` | Resolve variables and print requests without sending HTTP. |
| `tags` | array of strings | OR within the list; empty or omitted means no tag filter. |
| `request` | array of exact request names | OR within the list; empty or omitted means no name filter. |
| `targets` | array of `{"file": string, "index": positive integer}` objects | OR within the list; each pair selects the exact request at that 1-based index within its file; empty or omitted means no target filter. |
| `env` | string | Environment from `suzi.toml`. |
| `with_deps` | boolean, default `false` | Prepend earlier same-file capture producers needed by selected requests, transitively, preserving order and deduplicating. Fails closed with `400` for self/later-order cycles or cross-file producers; added potentially mutating requests produce redacted top-level `warnings` in the result document. |
| `fail_on_status` | boolean, default `false` | Fail 4xx/5xx responses of requests without assertions. |
| `vars` | object of string values | Plain variable overrides, like `--var`. Names must match `[A-Za-z_][A-Za-z0-9_]*`. Values are literal and not redacted, so never send secrets. |
| `record` | string | Folder to save fixtures in, like `--record`. Created if missing; overwrites earlier recordings of the same requests. |
| `replay` | string | Folder to replay fixtures from, like `--replay`. Cannot be combined with `record` or `dry_run`. |

`record` and `replay` take a path relative to the working directory. Absolute paths, `..`, symlinks, and a replay folder containing symlinks are refused with `400`.

When multiple selection fields (`tags`, `request`, `targets`) are present, a request must match every present group. An empty body or omitted/empty fields keep the default behavior. Unknown JSON fields are ignored.

Malformed JSON, non-object bodies, wrong field types, an invalid target (`file` missing/empty or `index` missing/non-positive), an unknown environment, a selection matching no requests, or unresolved dependencies with `with_deps: true` return `400` JSON without starting a run. A completed run returns `200` even when requests or assertions fail; the `summary` reports `passed` and `failed`, and optional top-level `warnings` lists redacted dependency-expansion warnings when expansion added a potentially mutating request.

The UI's individual row buttons send `targets` for that row; filtered selections send `targets` for the visible rows when a text filter is active. Every UI run includes `with_deps` from the checkbox state (default `false`); the UI has no mutation guard other than `[policy.environments.<env>] read_only`, and surfaces warnings from the result document.

```bash
TOKEN=<token-from-startup-url>
curl -sS \
  -H "X-Suzi-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"dry_run": true, "targets": [{"file": "api.http", "index": 1}]}' \
  http://127.0.0.1:8080/api/run | jq .
```

## Host and origin checks

Every request must send a `Host` header matching the listener: `127.0.0.1:<port>` or `localhost:<port>` (host comparison is case-insensitive; trailing dot is not accepted). A missing or mismatched `Host` returns `403` JSON before routing.

If an `Origin` header is present, its scheme and host must match `http://127.0.0.1:<port>` or `http://localhost:<port>` (case-insensitive, with no path). Any other origin — including `null`, another port, `https`, or a path — returns `403` JSON. An absent `Origin` is allowed for same-origin navigation, but the token check still applies. Host/origin checks run before token validation, and rejected requests never start a run.

## Errors and limits

- Top-level errors are JSON objects `{"error": "..."}` with an appropriate 4xx/5xx status, plus a `hint` string when suzi can suggest a fix.
- Request bodies over 1 MiB return `413` JSON.
- Unknown routes return `404`. Wrong methods return `405` with an `Allow` header.
- There are no CORS headers.
- Every response includes `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Content-Security-Policy: frame-ancestors 'none'` to block framing.
- The listener handles at most 32 concurrent connections. Additional connections receive `503` JSON `{"error":"too many concurrent connections"}` without spawning request work.
- Request headers must complete within 5 seconds; a slow or stalled header read returns `408` JSON. Request body and response I/O use a 30-second timeout.
- **Loopback access control, not network exposure.** The per-start token is a local access guard and is not a substitute for isolating the loopback listener; do not bind it to another interface, proxy it, port-forward it, or paste the startup URL/token into shared logs. The token appears in the startup URL (and in a query parameter if you choose that form), so any process that can read stdout or observe the browser URL can use it. Run the UI only on a trusted machine and terminate it when done.
- Results are redacted with the same known-value rules as CLI output. Request listing hides `{{secret:NAME}}` placeholders as `***`; actual secret values are resolved only during runs and never rendered.

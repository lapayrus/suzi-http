# Local UI

`suzi ui [PATH] [--port <PORT>]` serves a local browser UI for the `.http` files under `PATH` (default `.`). It binds only to `127.0.0.1`; there is no daemon and nothing listens beyond the loopback interface. The port defaults to `0`, which selects an ephemeral port.

```bash
suzi ui
suzi ui api/ --port 8080
```

On success suzi prints `http://127.0.0.1:<port>` to stdout and serves until terminated. Invalid port arguments and bind/listen errors exit `2` with no URL on stdout.

## What the page supports

The page at `/` is embedded and self-contained: inline HTML, CSS, and JavaScript with no external resources, fonts, or scripts. Server-provided data is rendered as text rather than HTML.

- Lists each request with its file, name, method, URL, and tags.
- Filters by text and by tag, and provides Dry-run and Run actions for an individual request or for the current filtered selection.
- Environment selector populated from the working directory's `suzi.toml` via `/api/environments`.
- Redacted JSON result panel using the same output document as `suzi run --json`.
- Light and dark color schemes, method and tag badges, responsive controls, mobile cards, accessible labels, and table headers.
- Runs use the normal parser, runner, config, secrets, assertions, captures, and redaction pipeline. `--dry-run` behavior in the UI resolves variables and prints requests without sending HTTP; Run sends live HTTP requests and can mutate the target server.

## Local JSON API

All API routes share the loopback origin printed by `suzi ui`. The path served by `suzi ui` is fixed at startup; query parameters cannot change it.

### `GET /api/requests`

Returns the requests under the configured path as a JSON array:

```json
[
  {
    "file": "api.http",
    "name": "login",
    "method": "POST",
    "url": "http://localhost:3000/auth/login",
    "tags": ["smoke"]
  }
]
```

`tags` is `[]` for untagged requests. `{{secret:NAME}}` placeholders are shown as `***`; other placeholders stay literal. The file paths returned are the display paths for the configured `PATH`.

### `GET /api/environments`

Returns the sorted `[environments.<name>]` names from the working directory's `suzi.toml`:

```json
{"environments": ["dev", "prod"]}
```

A missing config returns an empty array. Config errors return `400` JSON.

### `POST /api/run`

Runs selected requests through the normal run pipeline and returns the same JSON document as `suzi run --json`, including known-value redaction.

The request **must** have `Content-Type: application/json` (media type matched case-insensitively; parameters are ignored). A missing or different media type returns `415` JSON.

The optional JSON body accepts:

| Field | Type | Meaning |
| --- | --- | --- |
| `dry_run` | boolean, default `false` | Resolve variables and print requests without sending HTTP. |
| `tags` | array of strings | OR within the list; empty or omitted means no tag filter. |
| `request` | array of exact request names | OR within the list; empty or omitted means no name filter. |
| `env` | string | Environment from `suzi.toml`. |

When both `tags` and `request` are present, a request must match both groups. An empty body or omitted/empty fields keep the default behavior. Unknown JSON fields are ignored.

Malformed JSON, non-object bodies, wrong field types, an unknown environment, or a selection matching no requests return `400` JSON without starting a run. A completed run returns `200` even when requests or assertions fail; the `summary` reports `passed` and `failed`.

```bash
curl -sS \
  -H 'Content-Type: application/json' \
  -d '{"dry_run": true, "request": ["login"]}' \
  http://127.0.0.1:8080/api/run | jq .
```

## Host and origin checks

Every request must send a `Host` header matching the listener: `127.0.0.1:<port>` or `localhost:<port>` (host comparison is case-insensitive; trailing dot is not accepted). A missing or mismatched `Host` returns `403` JSON before routing.

If an `Origin` header is present, its scheme and host must match `http://127.0.0.1:<port>` or `http://localhost:<port>` (case-insensitive, with no path). Any other origin — including `null`, another port, `https`, or a path — returns `403` JSON. An absent `Origin` is allowed for same-origin navigation. Rejected requests never start a run.

## Errors and limits

- Top-level errors are JSON objects `{"error": "..."}` with an appropriate 4xx/5xx status.
- Unknown routes return `404`. Wrong methods return `405` with an `Allow` header.
- There are no CORS headers.
- **No authentication.** The UI is loopback-only by design; do not bind it to another interface, proxy it, or forward its port. Any process or page that can reach the loopback listener with the right `Host`/`Origin` can read request listings and trigger runs (including live `POST /api/run`), so run it only on a trusted machine and terminate it when done.
- Results are redacted with the same known-value rules as CLI output. Request listing hides `{{secret:NAME}}` placeholders as `***`; actual secret values are resolved only during runs and never rendered.

Next: [Versions](versions.html) or the full [UI API reference](reference.html#local-browser-ui).

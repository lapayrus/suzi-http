# Run requests

`suzi run [PATH]` sends the requests in your `.http` files and reports what passed. The [command index](cli.html) lists every other command.

`PATH` is a single `.http` file or a directory (default `.`). A directory runs all `**/*.http` recursively in sorted order.

Searching a directory skips hidden folders (names starting with `.`), `node_modules`, `target`, and, inside a git repository, anything matched by a `.gitignore` file, so requests shipped in dependencies never run by accident. `suzi list`, `suzi check`, `--watch`, the UI, and the MCP default pattern follow the same rules. Pass `--no-ignore` to `run`, `list`, or `check` to search everything. A file or folder you name directly is always used, even if it is hidden or ignored. Outside a git repository `.gitignore` files have no effect.

## Common run examples

```bash
suzi run .                                  # all **/*.http sorted, default PATH .
suzi run api.http --dry-run --request login # resolve and redact, send nothing
suzi run api.http --tag smoke               # only requests with tag smoke
suzi run api.http --verbose --body-limit 1024
suzi run api.http --fail-fast --timeout 10 --junit junit.xml
suzi run api.http --cacert ca.pem --client-cert client.pem --client-key client.key
suzi run api.http --env dev --env-file .env.local --session dev
suzi run api.http --record fixtures
suzi run api.http --replay fixtures
suzi run api.http --oauth-login-timeout 120 --no-browser
suzi run api.http --stream --json
suzi run api.http --var base=http://localhost:4000
suzi run api.http --data users.csv          # once per row, columns as variables
suzi run api.http --tag smoke --watch       # re-run on every save
printf 'GET http://localhost:3000/health\n' | suzi run -  # one-off request, no file
```

## Selection

- `--tag <tag>` (repeatable) selects requests having **any** listed tag (OR).
- `--request <name>` (repeatable) selects requests whose exact name equals **any** listed name (OR).
- With both flags, a request must match at least one tag **and** at least one name (AND between groups).
- Selection is applied after all files parse; parse errors still abort before any HTTP call.
- If nothing matches, suzi exits `2` naming the filters before any HTTP call.
- Selection does **not** auto-run capture dependencies by default. A selected request depending on an earlier capture fails with the usual missing-variable error.
- `--with-deps` (opt-in, default off) statically computes each request's dependency names from plain `{{name}}` template references that are declared captures; file variables, built-ins, and `{{secret:NAME}}` references are not dependencies. For each selected request it transitively prepends the latest earlier same-file request that declares each needed capture, preserving original file order and deduplicating. It applies only when a selection filter (`--tag`/`--request`) is present; without selection flags, `run` still runs everything. Dependencies never cross files: a needed capture whose only producer is later in the same file (ordering conflict or cycle), the request itself (self-cycle), or a request in another file (cross-file boundary) fails closed with exit `2` and an actionable error naming the request, file, and producer before sending any request. A name with no producer anywhere is treated as an external variable and fails normally at run time if unresolved.
- Dependency expansion warns when it adds a potentially mutating request (non-GET, `@download`, or `@oauth` without an explicit `Authorization` header): human output prints a redacted `WARN  dependency expansion added potentially mutating request ...` line, and `--json` includes a top-level `warnings` array only when non-empty. CLI runs proceed with the warning. MCP's live mutation guard (`allow_mutating: false`) still rejects the added mutating request unless `allow_mutating: true`, or `dry_run: true` runs without sending; warnings are returned whenever the run proceeds. The UI has no mutation guard and surfaces the warning in its result document (prefer Dry-run before Run).
- With `--record`/`--replay`, duplicate-key validation and recording/replaying apply only to selected requests (including dependencies expanded by `--with-deps`).
- Without selection flags, `run` runs everything.

```bash
suzi run . --tag smoke
suzi run api.http --request login --request get-users
suzi run api.http --tag smoke --request get-users
```

## Flags

Precedence for effective settings: CLI flags > selected environment (`env_file`) > `[defaults]` > built-in defaults. Relative paths in `suzi.toml` resolve from the config file's directory; CLI paths and the secret store root resolve from the working directory. `[policy]` from project and user config limits request hosts and can mark the selected environment read-only; the stricter rule wins.

### Choose requests

| Flag | Behavior |
| --- | --- |
| `--request <name>` | Repeatable exact-name selection. See [Selection](#selection). |
| `--tag <tag>` | Repeatable tag selection. See [Selection](#selection). |
| `--with-deps` | Opt-in dependency-aware selection: transitively prepend earlier same-file capture producers needed by selected requests, preserving order and deduplicating. Fails closed (exit `2`) on cycles, later-only producers, and cross-file producers; warns for added potentially mutating requests. Only applies with `--tag`/`--request`. Default off. |
| `--no-ignore` | Also run `.http` files in hidden folders, `node_modules`, `target`, and `.gitignore` matches. |
| `--data <FILE>` | Runs the selection once per row of a CSV, JSON, or NDJSON file, with its columns as variables. See [Data-driven runs](#data-driven-runs). |
| `--watch` | Re-runs whenever a matched `.http` file, `suzi.toml`, `--config`, `--env-file`, `--spec`, or `--data` changes, until interrupted. With `--json`, each run prints one JSON line. Live mutating requests are sent again on every change. Files named by `@body-file`, `@form-file`, `@proto`, or `@assert schema` are not watched. Cannot combine with stdin (`-`). |

### Output

| Flag | Behavior |
| --- | --- |
| `--json` | Print one JSON document on stdout (shape below). `--verbose` is ignored with `--json`. |
| `--compact` | With `--json`: passing results omit `response` and `timing` and replace `assertions` with an `assertions_passed` count, and the document gains top-level `"compact": true`. Failed results are identical to plain `--json`, and `warnings`, `summary`, and `unasserted` are kept. A passing `@download` or streamed response keeps only `response.download` or `response.stream` (`content_type`, `event_count`). The dry-run `request` object is kept whole. An unasserted response counts as passing, whatever its status, unless `--fail-on-status` fails it. `--body-limit` still caps the bodies of failures; `--verbose` stays ignored with `--json`; `--junit` and incremental `--stream` lines are unchanged. Leave it off when you need a value from a passing response: getting it later means sending the request again. Without `--json` it is a usage error (exit `2`). |
| `--verbose` | In human output, add an indented redacted response block after each completed request line (and after failed assertion details): a `timing:` line with the measured phases, status, lowercased headers, and body subject to the body limit. Error results without a response print no response block. Ignored with `--json`; `--dry-run` keeps its own rendering. For streamed responses the body is not repeated; the stream summary and incremental events are shown instead. |
| `--body-limit <BYTES\|full>` | Cap bodies in JSON `response.body`, dry-run `request.body`, and human `--verbose`. Human `--dry-run` output is not truncated. Default `4096` bytes, or `[defaults] body_limit`. Non-negative integer limits bytes; `full` disables truncation. Bodies are redacted first, then truncated on a UTF-8 character boundary. `truncated` is `true` iff bytes were removed (`false` for `full`). Redaction stops once the output limit is exceeded; non-download response bodies over 4 MiB fail per request instead of being buffered in memory. Invalid values exit `2` before any request. |
| `--junit <path>` | Write a JUnit XML report to `<path>` after the run (never stdout). Existing stdout and exit codes are unchanged. One `<testcase>` per request, testsuite `tests`/`failures` counts, durations in seconds, failed cases include the request error and failed assertions (`expr` + actual), redacted and XML-escaped, and run warnings go in a `<system-out>` of the suite. Works with or without `--json`. Unwritable path exits `2` with no normal output; parse/config errors write no report. |
| `--stream` | Auto-detect SSE (`text/event-stream`) and NDJSON (`application/x-ndjson`) live responses and emit redacted events incrementally as they arrive. Other content types run buffered normally. `# @stream` requires streaming and fails the request on other content types. Incremental lines go to stdout in human mode and stderr with `--json`, so stdout stays one JSON document; with `--json --error-json`, incremental lines are omitted so stderr stays newline-delimited JSON; if any selected request in the run has `@capture`, incremental lines are suppressed for the whole run because captured values are only known after response bodies complete (final output still redacts them), and credentials first detected by a later response are redacted in final output but cannot retroactively redact already-emitted lines. An event tail that could start a supported whole-value spelling (including JSON `\uXXXX` and percent escapes in either hex case) is held back with its owning event (which keeps its original index/time): if the next event continues that spelling, the tail is carried into it and both are redacted; otherwise the tail is released back and the next event is unchanged. A trailing held tail at stream end becomes `***`, no synthetic event is added, and the aggregated `response.body` is rewritten to match the redacted events. `--dry-run` and `--replay` never stream. Cannot combine `@stream` with `@download`. See [Streaming](http-files.html#streaming). |

### Pass and fail

| Flag | Behavior |
| --- | --- |
| `--dry-run` | Resolve variables and print requests without HTTP calls. Missing variables still fail the request. A request that uses a value an earlier request captures also fails, because a dry run captures nothing; the error names the request that captures it. No downloads, fixtures, retries, token acquisition, or browser flow. With `--json`, each result has a redacted [`request`](#json-output) object. |
| `--fail-fast` | Stop after the first failed request. |
| `--fail-on-status` | Fail a request that has no `# @assert` or `# @snapshot` when its final response status is 4xx or 5xx. Off by default. Requests with assertions are judged only by them. Applies to live and `--replay` runs. |
| `--timeout <secs>` | Request timeout in seconds. Default `30`; overrides `[defaults] timeout_secs`. A request's `# @timeout` overrides both. |
| `--jobs <N>` | Maximum concurrent requests. Default `1` (sequential). Positive integer; `0` or non-integers exit `2` before any request. Each of the N workers starts the next request that is ready as soon as it is free. A request that uses a captured value waits for every earlier request that captures that name, and gets the value a sequential run would give it; if the capture failed, it fails as in a sequential run. It starts with the cookies set by the requests it depends on, directly or through another request, applied in file order. A request that uses no capture starts with an empty cookie jar, so a login that only sets a cookie needs a `@capture` that later requests use, or a sequential run. Captured values are redacted in every result, including requests that finished before the capture. Workers reuse their connections, and output stays in file/request order; `--fail-fast` runs sequentially so no request is sent after the first failure. `--jobs > 1` is rejected (exit `2`) when a session is configured (`--session`/`[defaults] session`), when any selected request uses `@oauth`, when selected requests have duplicate, ancestor/descendant-overlapping, or symlink-aliased resolved `@download` destinations, or when a `@download` destination overlaps a selected `@body-file`/`@form-file` input. When `--fail-fast` makes the run sequential, these parallel-only checks are skipped. |

### Variables and configuration

| Flag | Behavior |
| --- | --- |
| `--var <NAME=VALUE>` | Overrides a plain variable for this run (repeatable). The value is literal and beats file variables, process environment, `suzi.toml`, and env files; only captures beat it. Values are not redacted, so never pass secrets this way. |
| `--env <name>` | Select `[environments.<name>]` from the project config. Unknown environment exits `2` before any request. |
| `--env-file <path>` | Load a dotenv-style file into a per-run variable map without modifying the process environment. Overrides environment/config `env_file`. Format and errors are described in [Configuration](configuration.html#env-files). |
| `--config <path>` | Load project config from `<path>` instead of `./suzi.toml`. Relative paths resolve from the current directory. Always wins over discovery. |
| `--discover-config` | Opt in to searching the current directory and its parents for the closest `suzi.toml` (monorepo service runs). Discovery stops after checking the nearest ancestor containing `.git` or the filesystem root. Default off: only `./suzi.toml` is considered. |
| `--session <NAME>` | Persist cookies and OAuth tokens across live runs under `.suzi/sessions/<NAME>/`. Name must match `[A-Za-z0-9_.-]+`; CLI overrides `[defaults] session`. State loads before any request; corrupt state exits `2`; updated state is saved even when requests fail or `--fail-fast` stops. Concurrent live runs sharing a session serialize load through save; distinct sessions remain concurrent. See [Sessions](auth.html#sessions). |

### Fixtures, snapshots and specs

| Flag | Behavior |
| --- | --- |
| `--record <dir>` | Run live requests and save each completed response (including failed assertions/captures) as an atomic JSON fixture under `<dir>`, creating it if needed. Fixtures are written via a random `create_new(true)` temp file with mode `0600` on Unix, preserving a restrictive existing mode. Responses over the 4 MiB in-memory cap are rejected per request. Known secrets and captured values become placeholders, and binary bodies are left out; see [What fixtures hide](fixtures.html#what-fixtures-hide). Conflicts with `--replay` (exit `2`). `--dry-run --record` sends nothing and writes no fixtures. |
| `--record-raw` | With `--record`, save exact responses, including secrets and binary bodies. Never commit or share the result. Without `--record` it exits `2`. |
| `--replay <dir>` | Evaluate saved fixtures with no network calls, including assertions, captures, cookie handling, response credential scanning, and known-value redaction. Skips OAuth token acquisition. Conflicts with `--record` and `--dry-run` (exit `2`). Missing/malformed fixture fails that request naming the path (exit `1`); other requests still run unless `--fail-fast`. |
| `--update-snapshots` | Save the responses of requests with `# @snapshot` as their new snapshots instead of comparing them. See [Snapshots](assertions.html#snapshots). Conflicts with `--dry-run` (exit `2`). |
| `--spec <file>` | Check each live or replayed response against an OpenAPI 3.x document (YAML or JSON). See [response checks](checks.html#response-checks). An unusable document exits `2` before any request. |

### TLS and login

| Flag | Behavior |
| --- | --- |
| `--cacert <path>` | Trust a custom PEM CA certificate bundle for HTTPS requests. Missing/unreadable/invalid bundle exits `2` before any request (including `--dry-run`). Overrides `[defaults] cacert`. There is **no** `--insecure` flag. |
| `--client-cert <PEM>` | Present a client certificate chain for mutual TLS on every live request, including OAuth token acquisition/refresh. Must be paired with `--client-key` (CLI pair overrides config pair). Read/validate before any request (including `--dry-run`). |
| `--client-key <PEM>` | Matching private key for `--client-cert`. Invalid, mismatched, or unreadable identity files are config errors (exit `2`); key contents never print. `--replay` skips reading certificate/key files (structural pairing still validated). |
| `--no-browser` | For browser OAuth, print the authorization URL to stderr and wait for the loopback callback without trying to open a browser. See OAuth in [`.http` files](auth.html#oauth-2). |
| `--oauth-login-timeout <secs>` | Seconds to wait for the browser OAuth callback. Positive integer, default `300`; `0` or non-integers are usage errors (exit `2`). |

## JSON output

`--json` writes one document on stdout:

```json
{
  "results": [
    {
      "file": "api.http",
      "name": "login",
      "method": "POST",
      "url": "http://localhost:3000/auth/login",
      "status": 200,
      "duration_ms": 42,
      "timing": { "dns_ms": 1, "connect_ms": 12, "headers_ms": 38, "download_ms": 3 },
      "assertions": [
        { "expr": "status == 200", "passed": true, "actual": "200" }
      ],
      "error": null,
      "response": {
        "status": 200,
        "headers": { "content-type": "application/json" },
        "body": "{\"access_token\":\"***\"}",
        "truncated": false
      }
    }
  ],
  "summary": { "total": 1, "passed": 1, "failed": 0 },
  "redactions": []
}
```

A request without assertions passes whatever status the server returns. Its result then has `"unasserted": true`, its human output line ends with `(unasserted)`, and its JUnit testcase carries a `<system-out>` note. Add an `# @assert` or `# @snapshot`, or pass `--fail-on-status` to fail unasserted 4xx/5xx responses. The field is omitted when the request has assertions or no response arrived.

- `status` and `error` are `null` when absent.
- `response` is omitted unless the HTTP call completed.
- An assertion has `expected` only when it failed and its value uses [variables](assertions.html#variables-in-assertions).
- `row` is present only in a [`--data`](#data-driven-runs) run.
- `timing` shows where the time of the last send went. A phase that was not measured is `null`, never estimated. The field is omitted when no response headers arrived, and with `--replay` and `--dry-run`.
  - `dns_ms` and `connect_ms` (TCP, proxy tunnel, and TLS) describe the connection that carried the response. Both are `null` when it was reused, and `dns_ms` is `null` for an IP address.
  - `headers_ms` is the time to first byte: from the start of the send to the response headers, including DNS, connect, and redirects.
  - `download_ms` runs from the headers to the end of the body, and is `null` when the body did not complete.
  - `duration_ms` also includes `@retry` attempts and delays, so it can be longer than `headers_ms + download_ms`.
- Response header names are lowercased; duplicate values are joined with `, `.
- Bodies are redacted then truncated to the effective body limit; `truncated` is `true` iff bytes were removed.
- With `# @download <path>`, the response keeps `status`, `headers`, `body: ""`, `truncated: false`, and adds `"download": {"path": "...", "bytes": N}` (raw bytes are never embedded). Downloads stream to a private random temp file (`0600` on Unix) and may exceed the 4 MiB in-memory cap; assertions/captures and response credential body scanning see up to the first 4 MiB (sensitive response headers are always scanned).
- With a streamed response (`--stream` auto-detected or `# @stream`), the response adds `"stream": {"content_type": "text/event-stream", "event_count": N, "events": [{"index": 1, "elapsed_ms": 12, "data": "..."}]}`. Event `data` is redacted with the run's known values and response credentials; `content_type` and event data are redacted again at final render. `response.body` remains the aggregated raw body (redacted and truncated to the body limit). Incremental event lines are written to stderr in `--json` mode unless `--error-json` is also set; MCP returns only the aggregated document.
- With `--dry-run`, each result that resolved has `"request": {"headers": {...}, "body": "...", "truncated": false}`: the redacted headers and body that human dry-run output shows. Header names, the body limit, and `truncated` work as in `response`, and `body` is `null` when there is none. `@body-file` and form requests show placeholder lines such as `@body-file <path> (<N> bytes)`, never file contents; `@graphql` shows the JSON body that would be sent. Automatic `@auth`/`@oauth` headers are not added, so they are absent. Results with an `error` have no `request`.
- URLs, errors, and warnings use the same redaction as human output.
- Top-level `redactions` is always an array of `{where, rule, count}` entries grouped by location and rule, never values. JSON response/request bodies use paths such as `$.data.pin` (root `$` for non-JSON text); headers use `header:<lowercase-name>`; other locations include `file`, `name`, `method`, `url`, `error`, `assertion`, `request`, `stream`, `websocket`, `download`, and `warning`. Counts are matches found for that rule at that location: detection uses stored result fields before body-limit truncation and compact omission, reports contextual findings once per distinct field finding, and covers header names, dry-run step names/conditions, and WebSocket names/direction groups; a value hidden only because a body was cut short may have no separate entry. For streamed responses, matches are recorded from raw event data before events and the rewritten body are redacted. Path keys and rule names are redacted, including contextual values.
- Top-level `warnings` is present only when dependency expansion added a potentially mutating request; it is an array of redacted warning strings. Human output prints matching `WARN  ...` lines before the summary.

Example pipeline:

```bash
suzi run api.http --json | jq '.summary'
suzi run api.http --tag smoke --junit report.xml
suzi run api.http --replay fixtures --json
```

## Data-driven runs

`--data <FILE>` runs the whole selection once per row, with the columns as plain variables. The extension picks the format:

| Extension | Content |
| --- | --- |
| `.csv` | Comma-separated with a header row. Cells may be quoted (RFC 4180), so they can hold commas, `""` quotes, and line breaks. |
| `.json` | An array of objects. |
| `.ndjson`, `.jsonl` | One object per line. |

```bash
suzi run api.http --request get-user --data users.csv
suzi check api.http --data users.csv   # count the columns as defined variables
```

**Files**

- Files are UTF-8; a UTF-8 byte-order mark is ignored and any other encoding is refused. The limits are 10,000 rows and 16 MiB. Blank lines are skipped.
- Column names must be variable names (`[A-Za-z_][A-Za-z0-9_]*`). Spaces around CSV column names are dropped; spaces in cells are kept.
- Every CSV row needs as many cells as the header. An empty cell is an empty string. A missing JSON key or `null` leaves the variable unset for that row, so a file variable or `??` default applies. Other JSON values are used exactly as written: `1.50`, `true`, `{"a": 1}`.
- An unusable file, including one without rows, exits `2` before any request. Errors name the row, line, or column, never a cell value.

**Variables**

- Precedence is captures > `--var` > columns > file variables > the rest. For `--with-deps`, columns count like file variables.
- Cells are literal text: `{{name}}` or `{{secret:NAME}}` in a cell is sent as written. Cells are not redacted, so keep secrets in the secret store and reference them from the `.http` file.

**Expected values**

A column can also hold what to expect, because [assertion values take variables](assertions.html#variables-in-assertions):

```csv
id,expected
1,200
999,404
abc,4xx
```

```http
# @name get-user
# @assert status == {{expected}}
GET {{base}}/users/{{id}}
```

**Rows**

- Each row is a separate pass: captures, cookies, and OAuth tokens never reach another row, so a browser login is repeated for each row. Open connections are reused.
- Rows run in order. With `--jobs <N>` rows also run in parallel, and output keeps row order. `--fail-fast` stops the whole run at the first failure in any row.
- JSON results have a 1-based `row`, not counting the header. Human output, JUnit test cases, and streamed event lines show `get-user [row 2]`, and `--error-json` has `context.row`. Secrets and captures of every row are redacted in the whole output.
- `# @snapshot` keeps one file per row, `<request>@row-<N>.json`. Files follow the row number, so add new rows at the end.
- `--dry-run` prints every row, and `--watch` also re-runs when the data file changes.
- Sessions (`--session` or `[defaults] session`), `--record`, `--replay`, and requests with `# @download` are refused (exit `2`), because rows would share cookies or files.

## Requests from stdin

`suzi run -` (and `suzi list -`) reads `.http` source from stdin. Results use the file name `stdin.http`, and relative file directives resolve from the current directory.

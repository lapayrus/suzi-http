# CLI

`suzi` exposes one binary with commands for running, listing, storing secrets, managing sessions, agent integration, local UI, and shell completions.

```text
suzi run [PATH|-] [--dry-run] [--json] [--compact] [--fail-fast] [--fail-on-status] [--jobs <N>] [--timeout <secs>] [--verbose]
         [--stream] [--body-limit <BYTES|full>] [--cacert <path>]
         [--client-cert <PEM>] [--client-key <PEM>] [--junit <path>]
         [--env-file <path>] [--record <dir>] [--record-raw] [--replay <dir>] [--spec <file>]
         [--update-snapshots] [--config <path>] [--discover-config] [--env <name>] [--session <NAME>]
         [--no-browser] [--oauth-login-timeout <secs>]
         [--tag <tag>]... [--request <name>]... [--with-deps]
         [--var <NAME=VALUE>]... [--data <FILE>] [--watch] [--no-ignore]

suzi list [PATH|-] [--tag <tag>]... [--request <name>]... [--json] [--detailed] [--no-ignore]
suzi init [--json]
suzi doctor [--json]
suzi check [PATH|-] [--data <FILE>] [--json] [--no-ignore]
suzi coverage --spec <FILE> [PATH|-] [--fail-under <PERCENT>] [--json] [--no-ignore]
suzi schema [DIRECTIVE]... [--json]
suzi import <openapi|postman|har|curl> <FILE|-> [--out <DIR>]
suzi export curl [PATH|-] --request <NAME> [--env <NAME>] [--config <PATH>] [--discover-config]
suzi mock <DIR> [--port <PORT>]

suzi secret set NAME
suzi secret list [--json]
suzi secret rm NAME

suzi env list [--json] [--config <path>] [--discover-config]
suzi config show [--json] [--env <name>] [--config <path>] [--discover-config]

suzi session list
suzi session rm NAME

suzi skill [--stdout [--reference <NAME>]] [--check] [--harness <NAME>]...
suzi install [--harness <NAME>]... [--project|--global] [--skill] [--mcp]
suzi completions <SHELL>
suzi mcp
suzi ui [PATH] [--port <PORT>]
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All requests passed, or the command succeeded. `list` exits `0` even when no request matches a filter, `check` and `doctor` when they find no errors, and `init` when it skips existing files. |
| `1` | Any request, assertion, capture, or variable/secret lookup failed; a fixture is missing/malformed during replay; or `suzi skill --check` found a missing/stale skill. |
| `2` | Usage, parse, or config error — unknown flags, invalid values, malformed `.http`/`suzi.toml`/env file/fixtures, unknown environment, bind error, or no requests matched selection. |

`run` parses every selected `.http` file and validates configuration before sending any request. Parse errors report `file:line`; config errors name the affected path; nothing goes on the wire.

## Structured errors

Pass the global `--error-json` flag (alias `--json-errors`) before or after any subcommand to emit machine-readable error envelopes on stderr. Without the flag, stderr stays human (`error: ...`, sometimes followed by a `hint:` line); exit codes are the same either way; successful stdout, including `suzi run --json`, is byte-compatible with or without the flag. Help and version output stay human and exit `0`.

Each error is one JSON object on one line:

```json
{"error":{"code":"missing_var","message":"missing variable `token` ...","context":{"command":"run","file":"api.http","request":"get-users","variable":"token"}}}
```

An error that suzi can suggest a fix for also has a `hint` string, printed as an indented `hint:` line in human output: the closest request, tag, environment, or directive names (or up to five existing ones), or the expected syntax of a malformed line:

```json
{"error":{"code":"no_match","message":"no requests match selection: --request `aa`","hint":"did you mean request `a`?","context":{"command":"run"}}}
```

Hints never repeat rejected input and leave out names that contain a known secret. Over MCP they name only requests and environments the list tools already show.

Stable codes:

| Code | Meaning |
| --- | --- |
| `parse` | Malformed `.http` file or directive; context includes `file` and `line`. |
| `config` | Malformed/invalid `suzi.toml`, env file, fixture, secret/keyring/session/TLS/config-file problem; context includes `file`/`line`/`column` when known. |
| `usage` | Invalid CLI arguments/options, invalid glob or tool arguments, invalid secret name, or a mutation/path safety guard. Context may include `command` and `argument`. |
| `no_match` | No requests matched a selection, or an empty directory/pattern selected no `.http` files. |
| `missing_var` | Missing plain variable or secret during a request; context includes `request`, `file`, and `variable`. |
| `transport` | HTTP send/response-read failure or invalid request method/headers; context includes `request` and `file`. |

Additional coherent codes are `assertion` (failed assertions), `capture` (capture failure), `io` (local file download/fixture I/O), `cancelled` (run cancelled), and `internal`. Context fields are omitted when not applicable: `command`, `tool`, `argument`, `file`, `line`, `column`, `request`, `row`, `variable`, `environment`. Messages and context are redacted with the run's known secret and captured values; resolved secrets and captures never appear in envelopes.

Fatal usage/parse/config/no-match errors keep exit `2`, print no stdout, and emit one envelope line on stderr. For `run`, failed requests keep exit `1` and unchanged stdout (`PASS`/`FAIL` lines or the `--json` document); each failed result also emits one envelope line on stderr when `--error-json` is active.

## suzi run

`PATH` is a single `.http` file or a directory (default `.`). A directory runs all `**/*.http` recursively in sorted order.

Searching a directory skips hidden folders (names starting with `.`), `node_modules`, `target`, and, inside a git repository, anything matched by a `.gitignore` file, so requests shipped in dependencies never run by accident. `suzi list`, `suzi check`, `--watch`, the UI, and the MCP default pattern follow the same rules. Pass `--no-ignore` to `run`, `list`, or `check` to search everything. A file or folder you name directly is always used, even if it is hidden or ignored. Outside a git repository `.gitignore` files have no effect.

### Selection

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

### Flags

| Flag | Behavior |
| --- | --- |
| `--dry-run` | Resolve variables and print requests without HTTP calls. Missing variables still fail the request. A request that uses a value an earlier request captures also fails, because a dry run captures nothing; the error names the request that captures it. No downloads, fixtures, retries, token acquisition, or browser flow. With `--json`, each result has a redacted [`request`](#json-output) object. |
| `--json` | Print one JSON document on stdout (shape below). `--verbose` is ignored with `--json`. |
| `--compact` | With `--json`: passing results omit `response` and `timing` and replace `assertions` with an `assertions_passed` count, and the document gains top-level `"compact": true`. Failed results are identical to plain `--json`, and `warnings`, `summary`, and `unasserted` are kept. A passing `@download` or streamed response keeps only `response.download` or `response.stream` (`content_type`, `event_count`). The dry-run `request` object is kept whole. An unasserted response counts as passing, whatever its status, unless `--fail-on-status` fails it. `--body-limit` still caps the bodies of failures; `--verbose` stays ignored with `--json`; `--junit` and incremental `--stream` lines are unchanged. Leave it off when you need a value from a passing response: getting it later means sending the request again. Without `--json` it is a usage error (exit `2`). |
| `--fail-fast` | Stop after the first failed request. |
| `--fail-on-status` | Fail a request that has no `# @assert` or `# @snapshot` when its final response status is 4xx or 5xx. Off by default. Requests with assertions are judged only by them. Applies to live and `--replay` runs. |
| `--no-ignore` | Also run `.http` files in hidden folders, `node_modules`, `target`, and `.gitignore` matches. |
| `--verbose` | In human output, add an indented redacted response block after each completed request line (and after failed assertion details): a `timing:` line with the measured phases, status, lowercased headers, and body subject to the body limit. Error results without a response print no response block. Ignored with `--json`; `--dry-run` keeps its own rendering. For streamed responses the body is not repeated; the stream summary and incremental events are shown instead. |
| `--stream` | Auto-detect SSE (`text/event-stream`) and NDJSON (`application/x-ndjson`) live responses and emit redacted events incrementally as they arrive. Other content types run buffered normally. `# @stream` requires streaming and fails the request on other content types. Incremental lines go to stdout in human mode and stderr with `--json`, so stdout stays one JSON document; with `--json --error-json`, incremental lines are omitted so stderr stays newline-delimited JSON; if any selected request in the run has `@capture`, incremental lines are suppressed for the whole run because captured values are only known after response bodies complete (final output still redacts them), and credentials first detected by a later response are redacted in final output but cannot retroactively redact already-emitted lines. `--dry-run` and `--replay` never stream. Cannot combine `@stream` with `@download`. See [Streaming](http-files.html#streaming). |
| `--jobs <N>` | Maximum concurrent requests. Default `1` (sequential). Positive integer; `0` or non-integers exit `2` before any request. Each of the N workers starts the next request that is ready as soon as it is free. A request that uses a captured value waits for every earlier request that captures that name, and gets the value a sequential run would give it; if the capture failed, it fails as in a sequential run. It starts with the cookies set by the requests it depends on, directly or through another request, applied in file order. A request that uses no capture starts with an empty cookie jar, so a login that only sets a cookie needs a `@capture` that later requests use, or a sequential run. Captured values are redacted in every result, including requests that finished before the capture. Workers reuse their connections, and output stays in file/request order; `--fail-fast` runs sequentially so no request is sent after the first failure. `--jobs > 1` is rejected (exit `2`) when a session is configured (`--session`/`[defaults] session`), when any selected request uses `@oauth`, when selected requests have duplicate, ancestor/descendant-overlapping, or symlink-aliased resolved `@download` destinations, or when a `@download` destination overlaps a selected `@body-file`/`@form-file` input. When `--fail-fast` makes the run sequential, these parallel-only checks are skipped. |
| `--timeout <secs>` | Request timeout in seconds. Default `30`; overrides `[defaults] timeout_secs`. A request's `# @timeout` overrides both. |
| `--body-limit <BYTES\|full>` | Cap bodies in JSON `response.body`, dry-run `request.body`, and human `--verbose`. Human `--dry-run` output is not truncated. Default `4096` bytes, or `[defaults] body_limit`. Non-negative integer limits bytes; `full` disables truncation. Bodies are redacted first, then truncated on a UTF-8 character boundary. `truncated` is `true` iff bytes were removed (`false` for `full`). Redaction stops once the output limit is exceeded; non-download response bodies over 4 MiB fail per request instead of being buffered in memory. Invalid values exit `2` before any request. |
| `--junit <path>` | Write a JUnit XML report to `<path>` after the run (never stdout). Existing stdout and exit codes are unchanged. One `<testcase>` per request, testsuite `tests`/`failures` counts, durations in seconds, failed cases include the request error and failed assertions (`expr` + actual), redacted and XML-escaped, and run warnings go in a `<system-out>` of the suite. Works with or without `--json`. Unwritable path exits `2` with no normal output; parse/config errors write no report. |
| `--cacert <path>` | Trust a custom PEM CA certificate bundle for HTTPS requests. Missing/unreadable/invalid bundle exits `2` before any request (including `--dry-run`). Overrides `[defaults] cacert`. There is **no** `--insecure` flag. |
| `--client-cert <PEM>` | Present a client certificate chain for mutual TLS on every live request, including OAuth token acquisition/refresh. Must be paired with `--client-key` (CLI pair overrides config pair). Read/validate before any request (including `--dry-run`). |
| `--client-key <PEM>` | Matching private key for `--client-cert`. Invalid, mismatched, or unreadable identity files are config errors (exit `2`); key contents never print. `--replay` skips reading certificate/key files (structural pairing still validated). |
| `--env-file <path>` | Load a dotenv-style file into a per-run variable map without modifying the process environment. Overrides environment/config `env_file`. Format and errors are described in [Configuration](configuration.html#env-files). |
| `--config <path>` | Load project config from `<path>` instead of `./suzi.toml`. Relative paths resolve from the current directory. Always wins over discovery. |
| `--discover-config` | Opt in to searching the current directory and its parents for the closest `suzi.toml` (monorepo service runs). Discovery stops after checking the nearest ancestor containing `.git` or the filesystem root. Default off: only `./suzi.toml` is considered. |
| `--env <name>` | Select `[environments.<name>]` from the project config. Unknown environment exits `2` before any request. |
| `--var <NAME=VALUE>` | Overrides a plain variable for this run (repeatable). The value is literal and beats file variables, process environment, `suzi.toml`, and env files; only captures beat it. Values are not redacted, so never pass secrets this way. |
| `--data <FILE>` | Runs the selection once per row of a CSV, JSON, or NDJSON file, with its columns as variables. See [Data-driven runs](#data-driven-runs). |
| `--watch` | Re-runs whenever a matched `.http` file, `suzi.toml`, `--config`, `--env-file`, `--spec`, or `--data` changes, until interrupted. With `--json`, each run prints one JSON line. Live mutating requests are sent again on every change. Files named by `@body-file`, `@form-file`, or `@assert schema` are not watched. Cannot combine with stdin (`-`). |
| `--session <NAME>` | Persist cookies and OAuth tokens across live runs under `.suzi/sessions/<NAME>/`. Name must match `[A-Za-z0-9_.-]+`; CLI overrides `[defaults] session`. State loads before any request; corrupt state exits `2`; updated state is saved even when requests fail or `--fail-fast` stops. Concurrent live runs sharing a session serialize load through save; distinct sessions remain concurrent. See [Sessions](configuration.html#sessions). |
| `--record <dir>` | Run live requests and save each completed response (including failed assertions/captures) as an atomic JSON fixture under `<dir>`, creating it if needed. Fixtures are written via a random `create_new(true)` temp file with mode `0600` on Unix, preserving a restrictive existing mode. Responses over the 4 MiB in-memory cap are rejected per request. Known secrets and captured values become placeholders, and binary bodies are left out; see [What fixtures hide](configuration.html#what-fixtures-hide). Conflicts with `--replay` (exit `2`). `--dry-run --record` sends nothing and writes no fixtures. |
| `--record-raw` | With `--record`, save exact responses, including secrets and binary bodies. Never commit or share the result. Without `--record` it exits `2`. |
| `--replay <dir>` | Evaluate saved fixtures with no network calls, including assertions, captures, cookie handling, response credential scanning, and known-value redaction. Skips OAuth token acquisition. Conflicts with `--record` and `--dry-run` (exit `2`). Missing/malformed fixture fails that request naming the path (exit `1`); other requests still run unless `--fail-fast`. |
| `--update-snapshots` | Save the responses of requests with `# @snapshot` as their new snapshots instead of comparing them. See [Snapshots](http-files.html#snapshots). Conflicts with `--dry-run` (exit `2`). |
| `--spec <file>` | Check each live or replayed response against an OpenAPI 3.x document (YAML or JSON). See [response checks](#response-checks). An unusable document exits `2` before any request. |
| `--tag <tag>` | Repeatable tag selection (see above). |
| `--request <name>` | Repeatable exact-name selection (see above). |
| `--with-deps` | Opt-in dependency-aware selection: transitively prepend earlier same-file capture producers needed by selected requests, preserving order and deduplicating. Fails closed (exit `2`) on cycles, later-only producers, and cross-file producers; warns for added potentially mutating requests. Only applies with `--tag`/`--request`. Default off. |
| `--no-browser` | For browser OAuth, print the authorization URL to stderr and wait for the loopback callback without trying to open a browser. See OAuth in [`.http` files](http-files.html#oauth-2). |
| `--oauth-login-timeout <secs>` | Seconds to wait for the browser OAuth callback. Positive integer, default `300`; `0` or non-integers are usage errors (exit `2`). |

Precedence for effective settings: CLI flags > selected environment (`env_file`) > `[defaults]` > built-in defaults. Relative paths in `suzi.toml` resolve from the config file's directory; CLI paths and the secret store root resolve from the working directory.

### JSON output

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
  "summary": { "total": 1, "passed": 1, "failed": 0 }
}
```

A request without assertions passes whatever status the server returns. Its result then has `"unasserted": true`, its human output line ends with `(unasserted)`, and its JUnit testcase carries a `<system-out>` note. Add an `# @assert` or `# @snapshot`, or pass `--fail-on-status` to fail unasserted 4xx/5xx responses. The field is omitted when the request has assertions or no response arrived.

- `status` and `error` are `null` when absent.
- `response` is omitted unless the HTTP call completed.
- An assertion has `expected` only when it failed and its value uses [variables](http-files.html#variables-in-assertions).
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
- With `--dry-run`, each result that resolved has `"request": {"headers": {...}, "body": "...", "truncated": false}`: the redacted headers and body that human dry-run output shows. Header names, the body limit, and `truncated` work as in `response`, and `body` is `null` when there is none. `@body-file` and form requests show placeholder lines such as `@body-file <path> (<N> bytes)`, never file contents; `@graphql` shows the JSON body that would be sent. `@auth` and `@oauth` are skipped, so their headers are absent. Results with an `error` have no `request`.
- URLs, errors, and warnings use the same redaction as human output.
- Top-level `warnings` is present only when dependency expansion added a potentially mutating request; it is an array of redacted warning strings. Human output prints matching `WARN  ...` lines before the summary.

Example pipeline:

```bash
suzi run api.http --json | jq '.summary'
suzi run api.http --tag smoke --junit report.xml
suzi run api.http --replay fixtures --json
```

### Data-driven runs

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

A column can also hold what to expect, because [assertion values take variables](http-files.html#variables-in-assertions):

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

### Requests from stdin

`suzi run -` (and `suzi list -`) reads `.http` source from stdin. Results use the file name `stdin.http`, and relative file directives resolve from the current directory.

### Common run examples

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

## suzi list

`suzi list [PATH] [--tag <tag>]... [--request <name>]... [--json]` parses `.http` files and prints matching requests **without resolving variables or sending HTTP**. Selection semantics match `suzi run`. Missing paths, parse or I/O errors, and empty directories exit `2`; no matching requests exit `0`.

Human output is one line per request:

```text
<file>  <name>  <METHOD>  <url>  tags=<comma-joined>
```

`--json` prints an array of `{file, name, method, url, tags}`. `{{secret:NAME}}` in URLs prints as `***`; plain placeholders stay literal; untagged requests have `tags: []`.

`--detailed` requires `--json` and prints one masked metadata object per request: `file`, 1-based `index` (matching `suzi run` targeting and the UI API), `name`, `method`, redacted `url`, `tags`, `headers` (`[{name, value}]`), `body_type` (`none`, `json`, `text`, `graphql`, `form`, or `body_file`), `body_template`, `required_variables` (`[{name, secret}]` from URL, headers, body, auth, OAuth, GraphQL, form, and assertion value templates), `provided_variables` (`[{name, source}]` from file variables and declared captures), `requires` (sorted unique plain dependency names from request templates, excluding file variables, built-ins, and secrets), `provides` (sorted unique declared capture names), `assertions` (`[{expr}]`), `captures` (`[{name, kind, expr}]` where `kind` is `status`, `jsonpath`, `header`, or `body_regex`), masked `auth` (scheme, user, and `***` password; `null` when absent), masked `oauth` (flow, token URL, client ID, client secret, scope, and flow-specific fields), `graphql` (`variables`/`operation` or `null`), `form` (`[{kind, name, value|path}]`), `download`, `body_file`, `stream`, `timeout`, `redirects`, `retry` (`{attempts, delay_ms, backoff}`), and `mutating`. `mutating` is `true` for non-GET requests, `@download`, or `@oauth` without an explicit `Authorization` header. Secret placeholders become `***` throughout; OAuth client secrets, refresh tokens, codes, and code verifiers are always `***` when present. No secret is resolved. Plain `list --json` output is unchanged.

```bash
suzi list api.http --detailed --json
```

```bash
suzi list api.http
suzi list . --tag smoke --json
suzi list . --detailed --json | jq '.[0]'
```

## suzi init

`suzi init [--json]` adds a small working example to the current directory, so a new project reaches a passing request in two commands, offline:

```bash
suzi init
suzi run example.http --replay example-fixtures
```

- It creates `suzi.toml`, `example.http`, and a saved response in `example-fixtures/`, and makes `.gitignore` cover `.suzi/`: it appends that one line when no project `.gitignore` rule covers it yet, and changes nothing else in the file.
- Existing files are never overwritten and symlinks are never followed; both are listed as skipped, with the reason. If you already have a different `example.http`, the saved response is skipped too.
- To send the example over HTTP, run `suzi mock example-fixtures --port 4000`, then `suzi run example.http --env local`.
- `--json` prints `{ok, created: [path], updated: [path], skipped: [{path, reason}], errors: [{path, message}], next}`. `next` is the command to run next: the replay above, or `suzi doctor` when the example cannot run as it is.
- Exit `0`, also when files were skipped; `2` when a file could not be written. The other files are still written.

## suzi doctor

`suzi doctor [--json]` reports every setup problem of the project in the current directory at once. It is read-only: it writes nothing, sends no HTTP, prints secret names but never values, and does not open the OS keyring. Exit `2` when a finding is an error, `0` otherwise.

`--json` prints one document:

```json
{
  "ok": false,
  "version": "2.3.0",
  "files": 1,
  "requests": 2,
  "environments": ["dev"],
  "findings": [
    {
      "code": "missing_secret",
      "severity": "error",
      "file": "api.http",
      "line": 4,
      "message": "secret `api_token` is not set",
      "fix": "run `suzi secret set api_token`, or set `SUZI_SECRET_API_TOKEN` in the environment or an env file"
    }
  ]
}
```

Every finding has a `fix`; `file` and `line` are `null` when they do not apply. A code always has the same severity:

| Severity | Codes |
| --- | --- |
| `error` | `invalid_config`, `parse_error`, `invalid_request` (`@stream` with `@download`), `unreadable_file`, `unreadable_default_env_file`, `missing_tls_file`, `missing_secret`, `invalid_secret_name`, `unreadable_secret_store`, `secret_store_not_ignored` |
| `warning` | `unasserted_request`, `undefined_variable`, `duplicate_name` (as in `suzi check`), `unreadable_env_file` (of one environment), `environment_missing_variable` (requests use it and another environment defines it), `env_file_not_ignored` (an env file with `SUZI_SECRET_*` values), `gitignore_entry_missing`, `stale_skill`, `unreadable_skill`, `no_requests` |
| `info` | `secrets_not_checked`, `not_a_git_repository`, `skill_not_installed` |

- A secret counts as set when the process environment, any configured env file, or the file store has it. With the keyring backend or a broken `suzi.toml`, the remaining names are listed under `secrets_not_checked` instead of being called missing.
- `.gitignore` files, `.git/info/exclude`, and global excludes count for what git ignores. `doctor` does not notice files that are already committed.
- The skill is checked for every harness that has it installed in the project, not in the home directory.
- With `--error-json`, each error is also written to stderr as an error envelope.

## suzi check

`suzi check [PATH|-] [--json] [--no-ignore]` reports every problem in the matching `.http` files at once, where `run` and `list` stop at the first parse error. It sends no requests and never opens the secret store. After an error it recovers at the next directive, header, or `###`. Exit `2` when there are errors, `0` when there are none; warnings do not change the exit code.

`--json` prints one document (MCP `validate` returns the same one):

```json
{
  "ok": false,
  "files": 1,
  "requests": 2,
  "errors": [
    {
      "code": "parse",
      "file": "api.http",
      "line": 3,
      "message": "malformed @timeout directive: `soon`",
      "expected": "# @timeout <secs>",
      "hint": "expected syntax: # @timeout <secs>"
    }
  ],
  "warnings": [
    {
      "code": "undefined_variable",
      "file": "api.http",
      "line": 9,
      "request": "get-user",
      "message": "variable `usr_id` is not defined by ..."
    }
  ]
}
```

- `ok` is `true` when `errors` is empty. `requests` counts requests with errors too.
- Error `code` is `parse`, `config` (a broken `suzi.toml` or `--data` file, or `@stream` combined with `@download`), or `io` (an unreadable `.http` file). `expected` is the syntax for a malformed line, otherwise `null`. `hint` suggests a fix, or is `null`.
- Warning `code` is one of:
  - `unasserted_request`: the request has no `# @assert` or `# @snapshot`.
  - `undefined_variable`: nothing defines a plain variable by the time a request uses it. File variables, captures from earlier requests, every `suzi.toml` environment, configured env files, the process environment, built-ins, and `??` defaults all count. Values you only pass with `--var`, `--env-file`, or `--config` are not known to `check`; columns of a `--data` file are when you pass it to `check` too. Each variable is reported once per file.
  - `duplicate_name`: an earlier request in the same file has the same name.
  - `unreadable_env_file`: a configured env file could not be used, so undefined variables were not checked.
- `line` is `null` when a problem is not tied to a line; `request` is `null` for `unreadable_env_file`.
- Messages for malformed `@auth`, `@oauth`, and `@form-field` lines leave out the rejected text, which may hold credentials. `SUZI_SECRET_*` values from the process environment and configured env files are redacted.

With `--error-json`, each error is also written to stderr as an error envelope.

```bash
suzi check .
suzi check api.http --json | jq '.errors'
printf 'GET http://localhost:3000/health\n' | suzi check -
```

## suzi coverage

`suzi coverage --spec <FILE> [PATH|-] [--fail-under <PERCENT>] [--json] [--no-ignore]` reports which operations of an OpenAPI document (YAML or JSON; 3.x or Swagger 2.0) the matching `.http` files test. It sends nothing, resolves no secrets, and never fetches a remote `$ref`.

- An operation is `tested` when at least one request has its method and path. `untested` lists the others.
- `unmatched` lists requests that belong to no operation, with the reason. `unasserted` lists requests that match an operation but have no `# @assert` or `# @snapshot`; they still count as tested.
- Paths match with or without a base path from `servers` (or `basePath`), so `{{base}}/users`, `http://localhost:3000/users`, and `https://api.example.com/v1/users` can all be `/users`. The host, query, and fragment are ignored.
- File variables are replaced by their values. A segment with any other variable, such as `/users/{{id}}`, matches a path parameter but not a fixed segment.
- The most specific path wins, so `/users/me` is not counted for `/users/{id}`. As in OpenAPI, the path is chosen before the method.
- `--json` prints `{spec, summary: {operations, tested, untested, percent, requests, unmatched, unasserted}, tested: [{method, path, operation_id, requests: [{file, name}]}], untested: [same], unmatched: [{file, name, method, url, reason}], unasserted: [{file, name, method, path}], warnings: [string]}`. URLs omit the query, and secrets show as `***`.
- Exit codes: `0` when the report was made, whatever the coverage; `1` when less than `--fail-under <PERCENT>` (0 to 100) of the operations is tested; `2` for usage errors, unreadable or invalid files, and a document without operations.

```bash
suzi coverage --spec openapi.yaml
suzi coverage requests --spec openapi.yaml --fail-under 80
suzi coverage --spec openapi.yaml --json | jq '.untested'
```

### Response checks

`suzi run --spec <FILE>` checks each live or replayed response against an OpenAPI 3.x document. The operation is found as in `suzi coverage`, using the URL that was sent. Results are ordinary assertions named `spec <METHOD> <path> ...`, so they fail the run (exit `1`) and appear in every output like `# @assert`:

- `status`: the status is documented, exactly, as a range such as `2XX`, or by `default`.
- `<status> content type`: the `Content-Type` is documented for that status, exactly or by a wildcard. Skipped when the response documents no content.
- `<status> body`: a JSON body matches the schema. Failures name the path, such as `$.items[0].id: expected integer, got string`, and never the value.

What cannot be checked is never a passed assertion. It is listed in `warnings` (also in JUnit, as suite `<system-out>`) and does not fail the run:

- Requests that match no operation, operations without `responses`, streams, `@download` bodies, and bodies that are not JSON.
- Schemas with keywords suzi does not support, such as `propertyNames` or `unevaluatedProperties`, regular expressions it cannot run (lookaround), and external or unresolved `$ref`s. Mismatches found in the rest of the schema still fail.
- `format` is an annotation: the body can pass, and its `actual` and one warning say that `format` was not checked.

In OpenAPI 3.0, `nullable: true` allows `null` wherever it is written, also next to `$ref`, `allOf`, or `enum`. A missing `required` property is allowed when it is `writeOnly`. `# @poll` waits only for `# @assert` lines, and `--fail-on-status` still applies to requests without them. A result with any `spec` assertion is not marked `unasserted`.

## suzi schema

`suzi schema [DIRECTIVE]... [--json]` prints the supported `.http` directives and `suzi.toml` settings. `--json` emits one deterministic JSON document (`schema_version: 1`) with `http` directive entries (`name`, `syntax`, `repeatable`, `description`) and `config.tables`/settings (`name`, `type`, `default`, `description`). Use it to validate authoring tools and agents without scraping the docs; the JSON contract is stable for snapshot tests. Without `--json`, the same schema prints as human-readable text. Directive names, such as `suzi schema assert capture --json`, limit it to those directives and leave out `config`; an unknown name is a usage error (exit `2`).

## suzi import

`suzi import <openapi|postman|har|curl> <FILE|-> [--out <DIR>]` bootstraps `.http` files from an OpenAPI JSON/YAML document, a Postman v2.1 collection, or a HAR archive. Without `--out`, the generated source is written to stdout; with `--out DIR`, the directory is created if needed and the file is written to `<sanitized-input-stem>.http`. Existing files are never overwritten (exit `2`).

```bash
suzi import openapi spec.yaml --out requests
suzi import postman collection.json
suzi import har session.har --out requests
pbpaste | suzi import curl - > login.http   # or: wl-paste, xclip -o
```

- Generated files contain `# @name`, tags, headers, example bodies, status assertions (`# @assert status == N`), and file variables such as `@base`; output is validated by the normal parser before anything is written and works with `suzi list` and `suzi run --dry-run` once referenced `{{secret:NAME}}` values are configured.
- Secrets are never copied. Sensitive headers, auth schemes, URL userinfo and sensitive query values, Postman variables, and sensitive JSON/form body fields become deterministic `{{secret:NAME}}` placeholders; set them with `suzi secret set NAME` or `SUZI_SECRET_<NAME>`.
- Unsupported constructs (cookies, unsupported body media types, unresolved/external references, callbacks, and similar) are skipped with `warning: ...` lines on stderr.
- Exit `0` on success; `2` for malformed input, no importable requests, invalid generated output, or output-path errors. With `--error-json`, structured errors include `context.command = "import"`.

`curl` reads one or more pasted curl commands (terminal history, API docs, browser "Copy as cURL"). Shell `$NAME` references outside single quotes become `{{NAME}}`; `-u` becomes `# @auth basic` (a user without a password is commonly an API key, so it becomes a placeholder too), `-F` becomes form directives, `-d @file` becomes `# @body-file`, and `-m` becomes `# @timeout`. Credentials become `{{secret:NAME}}` placeholders, and ignored options warn by name only.

## suzi export

`suzi export curl [PATH|-] --request <NAME>` prints one request as a `curl` command, to share it with someone who does not use suzi. It sends nothing and never resolves a secret.

```bash
suzi export curl api.http --request create-user
```

```sh
: "${api_token:?}" &&
curl https://api.example.com/users \
  --header "Authorization: Bearer ${api_token}" \
  --header 'Content-Type: application/json' \
  --data-raw '{"name":"Ada"}' \
  --compressed \
  --location
```

The output is for POSIX `sh` (also bash and zsh), not PowerShell, `cmd`, or fish. The first line stops the command when a variable is not set.

- **Secrets:** `{{secret:NAME}}` becomes `${NAME}`, or `${SUZI_SECRET_NAME}` when another value or the shell itself uses that name.
- **Plain variables:** values from the `.http` file, the `--env` environment in `suzi.toml`, or a `??` fallback are copied. Captured values and values from the process or an env file stay `${NAME}`. Precedence is that of `suzi run --request`.
- **Literal credentials:** what `suzi import` would replace, such as an `Authorization` header or a JSON `password`, becomes a variable too, with a warning. So does what a dry run hides, such as `Bearer <token>` in any header or body, and a variable with a name such as `token`.
- **Transforms and built-ins:** `base64`, `urlencode`, and `json` of a variable, `$uuid`, and the timestamps are computed in the shell with `base64`, `od`, `awk`, `tr`, and `date`. `$randomInt` is generated once, with a warning.
- **Not exported:** `@oauth` (the command expects an access token in a variable), `@assert`, `@snapshot`, `@capture`, `@retry`, `@poll`, `@download`, and sessions. Each prints a `warning: ...` line on stderr.
- **Differences:** curl adds its own `User-Agent`, and a `Content-Type` to each `@form-file` part. It repeats methods such as `PUT` after a `303` redirect, where suzi switches to `GET`; the last two print a warning. It follows more than suzi's 10 redirects unless `# @redirects` is set, and has no 30-second default timeout.

File paths are relative to the current directory. Exit `0` on success; `2` when no request or several requests have the name, or the request cannot be exported.

## suzi mock

`suzi mock <DIR> [--port <PORT>]` serves fixtures written by `suzi run --record` on `127.0.0.1` and prints the base URL (default: an ephemeral port). It matches method, path, and query (in any order), then falls back to the first fixture for that method and path. Unknown paths return `404`, and recorded paths with another method return `405`. Where a fixture has a [placeholder](configuration.html#what-fixtures-hide) in its path or query, any value matches, after exact matches. Fixtures load once at startup, `Host` must be loopback, and anything on this machine can read the responses. A missing, empty, or malformed fixture directory exits `2`.

```bash
suzi run api.http --record fixtures
suzi mock fixtures --port 4000
suzi run api.http --var base=http://127.0.0.1:4000
```

## suzi env and config

```bash
suzi env list                          # environment names, sorted
suzi env list --json                   # {"environments":["dev","prod"]}
suzi config show                       # effective redacted settings
suzi config show --json --env dev      # select an environment; env_vars values are ***
suzi config show --discover-config     # opt in to closest parent suzi.toml
```

- `env list` prints `[environments.<name>]` names from the effective config only (never values), one per line, or `{"environments":[...]}` with `--json`.
- `config show` prints the effective settings, config path (`null` when no config), whether it was discovered, selected environment, resolved config paths, secret backend, and `env_vars`. Every `env_vars` value is always redacted as `***`; secret values are never read or printed. `--json` emits `{"config":...,"discovered":...,"env":...,"settings":{"timeout_secs":...,"body_limit":...,"session":...,"env_file":...,"cacert":...,"client_cert":...,"client_key":...,"secret_backend":...,"env_vars":{...}}}`.
- `--config`/`--discover-config` follow the same rules as `run`: explicit `--config` wins; discovery is opt-in, picks the closest `suzi.toml`, and stops at the nearest `.git` directory boundary. Malformed configs exit `2` with an actionable error naming the config path.

## suzi secret and session

```bash
suzi secret set api_token       # hidden TTY prompt, or one line from piped stdin
suzi secret list                # names sorted, never values; --json for {"secrets":[...]}
suzi secret rm api_token        # idempotent; prints only the name
suzi session list               # persisted session names, never contents
suzi session rm dev             # removes session dir; missing name succeeds
```

- `secret` commands load `./suzi.toml` from the working directory to choose the backend (`file` or `keyring`); there is no `--config` flag on `secret`.
- Only names are printed; secret values and keyring failures never print values; failures exit `2`.
- `secret rm` on a missing name is idempotent (exit `0`); invalid names are config errors.
- `session rm` removes the named session directory and prints only the name; removing a missing session is idempotent. Invalid names exit `2`. Never print, copy, or commit session contents.

See [Configuration](configuration.html#secrets-and-redaction) for backends and redaction details.

## suzi skill

```bash
suzi skill              # write SKILL.md and references/ to .claude/skills/suzi/
suzi skill --stdout     # print the core skill instead
suzi skill --stdout --reference auth  # print one reference file
suzi skill --check      # exit 0 if installed copy matches embedded skill
suzi skill --check --harness codex  # check Codex project skill path
```

`suzi skill` creates directories, overwrites stale files atomically, and refuses to follow symlinks. `--reference <NAME>` requires `--stdout`; an unknown name exits `2` and lists the valid ones. `--check` defaults to comparing the installed `.claude/skills/suzi/SKILL.md` and its `references/*.md` with the embedded skill: exit `0` when identical, `1` when any file is missing or stale (stderr names the first one and the fix), `2` for usage errors such as `--stdout --check` or read/config errors (unreadable, symlinked, or non-file installed path). Pass repeatable or comma-separated `--harness <NAME>` names (aliases accepted) with `--check` to check each selected harness's project skill path instead (for example `.agents/skills/suzi/SKILL.md` for Codex); for non-Claude harnesses the fix hint is `suzi install --harness <name> --skill`. `--harness` requires `--check`. Use `suzi skill --check` in CI to detect a stale installed skill.

## suzi install

`suzi install [--harness <NAME>]... [--project|--global] [--skill] [--mcp]` installs the embedded skill and/or stdio MCP server entry into one or more coding-agent harnesses.

```bash
suzi install                                   # interactive prompts on a TTY
suzi install --harness claude,codex            # project scope, skill and MCP
suzi install --harness opencode --global --mcp
suzi install --harness cursor --skill
```

- Supported harnesses, path table, aliases, merge behavior, and defaults are in [Coding agents](agents.html).
- OpenCode `.jsonc` configs accept `//` and `/* */` comments and trailing commas (rewritten as strict JSON on install). GitHub Copilot CLI global skill/MCP paths honor `$COPILOT_HOME` when set (empty ignored), otherwise `~/.copilot`.

## suzi mcp

`suzi mcp` runs a stdio MCP server exposing `list_requests`, `describe_requests`, `run_requests`, `validate` (the `suzi check --json` document), `get_schema` (the `suzi schema --json` document), and read-only names-only `list_environments`, `list_secrets`, and `list_sessions` (`{"environments":[...]}`, `{"secrets":[...]}`, `{"sessions":[...]}`; never values or session contents; malformed config is a tool error). Each returns the same JSON payload as text content and, where the protocol allows, `structuredContent`; `describe_requests` returns the same masked metadata objects as `suzi list --detailed --json` and is read-only, non-destructive, idempotent, and closed-world. Matched files, run path options (`config`, `env_file`, `cacert`, `client_cert`/`client_key`, `record`, `replay`), config-derived paths, and `@download` destinations are confined to the server working directory. Live non-GET requests, GET requests with `@download`, and requests that acquire an OAuth token require `allow_mutating: true`; browser OAuth is refused unless `no_browser: false` and `allow_mutating: true` are passed. Run options mirror `suzi run` flags (`env_file`, `session`, `timeout`, `body_limit`, `cacert`, `client_cert`/`client_key`, `record`, `replay`, `no_browser`, `oauth_login_timeout`), plus `discover_config` (default `false`, confined to the server root). `list_environments`, `list_secrets`, and `list_sessions` are read-only, non-destructive, idempotent, closed-world tools that return sorted names only (`{"environments":[...]}`, `{"secrets":[...]}`, `{"sessions":[...]}`), never values or session contents. Cancellation is observed between requests, and concurrent tool calls are supported. See [Coding agents](agents.html#mcp-server) for tool schemas, annotations, and examples.

### MCP structured errors

MCP tool errors return `isError: true` with the same `{"error":{"code","message","hint","context"}}` envelope (`hint` only when there is a suggestion) as both the text content and `structuredContent` (the envelope is an object, so it is available to legacy and modern peers). Error `context` includes `tool` plus safe fields such as `file`, `line`, `column`, `request`, `variable`, `environment`, or `argument`; resolved secret values are never included, and invalid argument values are replaced with `***`. Invalid tool arguments, invalid globs, and rejected run options map to `usage`; malformed `.http` files map to `parse` with `file`/`line`; malformed/unknown config maps to `config` with `file`/`line`/`column`/`environment`; missing files or empty selections map to `no_match`.

Successful MCP `structuredContent` payloads are unchanged. Per-request failures in `run_requests` (`missing_var`, `assertion`, `capture`, `transport`, fixture/download errors) remain in the successful JSON run document with `isError: false` (the same document as `suzi run --json`); use CLI `--error-json` to receive per-request envelopes.

## suzi ui

```bash
suzi ui [PATH] [--port <PORT>]
```

Serves the embedded, loopback-only UI at `http://127.0.0.1:<port>/?token=<token>` (default port `0` picks an ephemeral port); prints the URL containing the per-start access token and serves until terminated. Invalid ports and bind errors exit `2` with no URL on stdout. `/` and every API route require that token (as `X-Suzi-Token` header or `token` query parameter) in addition to Host/Origin checks. See [Local UI](ui.html) for features and the JSON API.

## suzi completions

`suzi completions <SHELL>` prints a completion script to stdout for `bash`, `zsh`, `fish`, `powershell`, or `elvish` (exact lowercase); missing/unknown shell is a usage error (exit `2`). It never writes files or touches the network.

```bash
# bash
suzi completions bash > ~/.local/share/bash-completion/completions/suzi
source <(suzi completions bash)

# zsh (ensure ~/.zfunc is in your fpath)
suzi completions zsh > ~/.zfunc/_suzi

# fish
suzi completions fish > ~/.config/fish/completions/suzi.fish
```

For the complete contract and error details, see [Reference](reference.html).

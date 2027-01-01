# suzi run

`suzi run [PATH|-] [flags]` runs one `.http` file or a directory (default `.`).

## What runs

- A directory runs every `**/*.http` in sorted order. Hidden folders, `node_modules`, `target`, and (in a git repository) `.gitignore` matches are skipped.
- Name a skipped path directly, or pass `--no-ignore` to `run`/`list`, to include it. The MCP default pattern skips them too.
- `-` reads `.http` source from stdin. Results use the file name `stdin.http`, and relative file directives resolve from the current directory. `suzi list -` works the same way.
- All files parse before anything is sent. A parse error reports `file:line` and stops the run.

## Selection

- `--tag <tag>` (repeatable) selects requests with any listed tag. `--request <name>` (repeatable) selects exact names. With both, a request must match at least one of each.
- Selecting nothing is a config error (exit `2`) naming the filters.
- Selection does not pull in dependencies by default: a request that needs an unselected capture fails with a missing-variable error.

`--with-deps` (off by default, only meaningful with selection flags) adds the requests that produce needed captures:

- For each selected request it adds the latest earlier producer in the same file, transitively, in file order, without duplicates. File variables, built-ins, and `{{secret:NAME}}` are not dependencies.
- It fails closed (exit `2`, nothing sent, error names the request) when a capture is produced only later in the file, only by the request itself, or only in another file.
- A name with no producer anywhere is an external variable and fails normally at run time if unresolved.
- If it adds a possibly mutating request (non-GET, `@download`, or `@oauth` without an explicit `Authorization` header), it warns: a redacted `WARN  ...` line before the human summary, or a top-level `warnings` array in `--json`, present only when non-empty.
- After a warning, CLI runs and dry runs continue. MCP still blocks added mutating requests unless `allow_mutating=true`.
- `--record`/`--replay` and their duplicate-key checks cover only the selected and added requests.

## Flags

- `--dry-run` resolves variables and prints requests without sending HTTP. It does not add `@auth`/`@oauth` headers, so missing auth secrets do not fail it. Host-binding and `[policy] allow_hosts` refusals fail the request with the rule and send nothing; read-only environments still allow dry runs. Nothing is captured, so a request that uses an earlier capture fails with exit `1` and an error naming the request that captures it; that is expected.
- `--var <NAME=VALUE>` (repeatable) overrides a plain variable for this run. The value is literal and beats everything except captures. It is not redacted, so never pass a secret.
- `--data <file>` runs the selection once per row: see "Data-driven runs" below.
- `--fail-fast` stops after the first failure. `--fail-on-status` fails requests without assertions on a 4xx or 5xx status.
- `--timeout <secs>` sets the request timeout; `# @timeout` overrides it.
- `--jobs <N>` runs up to `N` requests at once (positive integer, default `1`) in stable output order. A request waits for the earlier requests whose captures it uses and gets only their cookies. A login that only sets a cookie therefore needs a `@capture` that later requests use, or a run without `--jobs`.
  - With `--fail-fast` it runs sequentially, and the rejections below do not apply.
  - `N > 1` is rejected (exit `2`) with sessions, `@oauth`, or `@download` destinations that are duplicate, overlapping, symlink-aliased, or overlap a `@body-file`/`@form-file` input. Run those sequentially.
- `--body-limit <BYTES|full>` caps bodies in JSON and `--verbose` output. Default `4096`, or `[defaults] body_limit`; the CLI wins. `full` disables truncation. Invalid values exit `2`.
- `--compact` needs `--json` (otherwise exit `2`). Passing results omit `response` and `timing` and replace `assertions` with an `assertions_passed` count; the document gains `"compact": true`. Use it only when you do not need a value from a passing response.
  - Failed results, `warnings`, `summary`, and `"unasserted": true` are unchanged. `--body-limit` still caps failure bodies.
  - A passing download or stream keeps only `response.download` or `response.stream` (`content_type`, `event_count`).
  - With `--dry-run`, results keep their full `request` object (`headers`, `body`, `truncated`).
  - An unasserted 4xx/5xx passes, so its body is omitted too unless you add `--fail-on-status`.
- `--verbose` adds a `timing:` line and redacted status, lowercased headers, and body to human output, after failed assertion details. It has no effect with `--json` or on `--dry-run`. Streamed responses show a stream summary and events instead of repeating the body.
- `--watch` re-runs when a matched `.http` file, `suzi.toml`, `--config`, `--env-file`, `--spec`, or `--data` changes, until interrupted. **Agents should not use it.**
  - With `--json`, each run prints one line. Live mutating requests are sent again on every change.
  - Files named by `@body-file`, `@form-file`, `@proto`, or `@assert schema` are not watched. It cannot combine with `-`.
- `--junit <path>` writes a JUnit XML report to a file, never stdout.
  - One `<testcase>` per request, `tests`/`failures` counts, seconds, and `<failure>` details with the error and failed assertions. Known values are redacted and text is escaped.
  - Stdout and exit codes do not change. A write failure exits `2` with no normal output. Parse and config errors write no report.
- `--stream` streams SSE and NDJSON responses: see [syntax](syntax.md#streaming).
- `--no-browser`, `--oauth-login-timeout <secs>`: see [auth](auth.md#browser).
- `--config`, `--discover-config`, `--env`, `--env-file`, `--session`, `--cacert`, `--client-cert`, `--client-key`: see [config](config.md).
- `--update-snapshots` saves the responses of requests with `# @snapshot` instead of comparing them: see [assertions](assertions.md#snapshots). It cannot combine with `--dry-run`.
- `--spec <file>` checks each response against an OpenAPI 3.x document. Status, content type, and JSON body become ordinary assertions named `spec GET /users/{id} ...`, and failures give the path in the body.
  - **Read `warnings`:** whatever could not be checked (no matching operation, unsupported schema keywords, external `$ref`, non-JSON bodies, `format`) is listed there and does not fail.
- `--record <dir>`, `--record-raw`, `--replay <dir>`: see [fixtures](fixtures.md).

## Data-driven runs

`--data users.csv` runs the whole selection once per row, with the columns as plain variables. Use it instead of copying a request.

- `.csv` needs a header row, `.json` is an array of objects, and `.ndjson`/`.jsonl` has one object per line. UTF-8 only, at most 10,000 rows and 16 MiB. Column names must be variable names.
- Precedence: captures > `--var` > columns > file variables. A missing JSON key or `null` is unset; an empty CSV cell is an empty string. Other JSON values are used as written.
- Cells are literal and not redacted. **Never put secrets in a data file**; `{{secret:NAME}}` in a cell is plain text.
- A column can hold the expected result: `# @assert status == {{expected}}`, with cells such as `200` or `4xx`.
- Each row starts without captures, cookies, or OAuth tokens from other rows. Rows can run in parallel with `--jobs`. `--fail-fast` stops all rows.
- JSON results add a 1-based `row`; names in human and JUnit output end with `[row N]`. Snapshots are kept per row number.
- Refused (exit `2`): sessions, `--record`, `--replay`, and requests with `@download`.
- `suzi check <path> --data <file>` checks the file and knows its columns.

## JSON output

```json
{"results":[{"file","name","method","url","status","duration_ms",
  "timing":{"dns_ms","connect_ms","headers_ms","download_ms"},
  "assertions":[{"expr","passed","actual"}],"error",
  "response":{"status","headers","body","truncated"}}],
 "summary":{"total","passed","failed"},
 "redactions":[{"where","rule","count"}]}
```

- A failed assertion whose value uses `{{...}}` adds `expected`, the resolved value, unless it looks like a credential.
- `status` and `error` are `null` when absent. `response` is omitted unless the HTTP call completed. `"unasserted": true` means nothing was checked.
- `timing` covers the last send; unmeasured phases are `null`. `dns_ms` and `connect_ms` (TCP and TLS) are `null` on a reused connection. `headers_ms` is the time to first byte, including both and any redirects. `timing` is omitted without a live response.
- Response headers are lowercased; duplicates are joined by `, `.
- Bodies are redacted, then cut on a UTF-8 character boundary. `truncated` is `true` only if bytes were removed. Redaction stops once the output limit is exceeded.
- Top-level `redactions` is always present, grouped by location and rule, never values. Locations are JSON paths (`$.data.pin`), `$` for non-JSON text, `header:<name>`, or `file`/`name`/`method`/`url`/`error`/`assertion`/`request`/`stream`/`websocket`/`download`/`warning`; counts are detections in stored fields before truncation/compact, including header names and step/WebSocket names.
- Stream matches come from raw event data before redaction. Path keys and rule names redact contextual values too.
- Streams add `response.stream`; downloads add `"download":{"path","bytes"}`.
- A non-download body over 4 MiB (`4194304` bytes) fails that request instead of being buffered.

## Transport

- HTTP/2 is used when the server negotiates it over TLS (ALPN), otherwise HTTP/1.1.
- `gzip`, `deflate`, and `brotli` responses are decoded. Bodies are decoded with the `Content-Type` charset or a byte-order mark; without a usable one they are read as lossy UTF-8.
- `HTTP_PROXY`, `HTTPS_PROXY` (via `CONNECT`), and `NO_PROXY` are honored.

## Exit codes and structured errors

- `0` all passed. `1` a request failed, an assertion failed, or a variable was missing. `2` usage, parse, or config error.
- The global `--error-json` (alias `--json-errors`), before or after the subcommand, writes one envelope per stderr line: `{"error":{"code":"...","message":"...","context":{...}}}`.
- Some errors add `"hint"` (a `hint:` line in human output): the closest request, tag, environment, or directive name, or the expected syntax. Apply it and retry.
- It changes neither exit codes nor successful stdout. Without it, stderr is human text. Help and version stay human.
- With `suzi run --error-json`, failed requests keep exit `1` and normal stdout, plus one envelope each. Fatal errors exit `2` with one envelope and no stdout.

| Code | Meaning | Context |
|---|---|---|
| `parse` | malformed `.http` | `file`, `line` |
| `config` | bad config, env file, backend, session, TLS, or fixture | `file`, `line`, `column` when known |
| `usage` | bad argument, option, glob, secret name, or safety guard | optional `argument` |
| `no_match` | no file or request matched | |
| `missing_var` | missing variable or secret | `request`, `file`, `variable`, `row` with `--data` |
| `transport` | HTTP build, send, or read failure | `request`, `file` |

Other codes: `assertion`, `capture`, `io`, `cancelled`, `internal`. Context may also hold `command`, `tool`, or `environment`. Values are redacted and never contain resolved secrets or captures.

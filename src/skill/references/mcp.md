# MCP server

`suzi mcp` runs a stdio MCP server. Tools return the same JSON in text content and in `structuredContent`. Tool descriptions are short; the details are here and in error hints.

| Tool | Returns |
|---|---|
| `list_requests(pattern?, tags?, request?)` | `[{file,name,method,url,tags}]` |
| `describe_requests(pattern?, tags?, request?)` | the same objects as `suzi list --detailed --json` |
| `run_requests(...)` | the same document as `suzi run --json` |
| `validate(pattern?, source?, data?)` | the same document as `suzi check --json`; call it before `run_requests` |
| `get_schema(directives?)` | the same document as `suzi schema --json`; `directives: ["assert"]` returns only those, without config settings |
| `list_environments`, `list_secrets`, `list_sessions` | names only, never values or session contents; command backend names come from `[secrets.commands]` without running programs |

- Everything except `run_requests` is read-only and sends nothing. `run_requests` is marked destructive and open-world.
- `tags` matches any listed tag; `request` matches exact names; with both, a request must match both. Empty or omitted means no filter.
- Secret placeholders show as `***`; other placeholders stay literal.
- The default `pattern`, `**/*.http`, skips hidden folders, `node_modules`, `target`, and `.gitignore` matches. Name such a folder in the pattern to include it.
- `validate` counts the columns of `data` as defined variables. File directives in inline `source` resolve from the server root.

## run_requests

- `pattern` picks files, or `source` passes inline `.http` text instead. `vars` overrides plain variables; do not put secrets there. `data` is a CSV, JSON, or NDJSON file to run [once per row](run.md#data-driven-runs).
- Always set `fail_on_status: true`. Set `compact: true` only when pass or fail is enough: it omits passing responses, and reading one later means sending the request again.
- `dry_run`, `tags`, `request`, `with_deps`, `env`, `config`, `discover_config`, `fail_fast`, `env_file`, `session`, `timeout`, `body_limit`, `compact`, `cacert`, `client_cert`, `client_key`, `record`, `replay`, `update_snapshots`, `spec`, `no_browser`, and `oauth_login_timeout` mirror the `suzi run` flags. See [run](run.md).
- `redact` adds rules for that call only: an object of `keys`, `headers`, `variables`, `packs`, and `rules` (`[{name, pattern | jsonpath}]`). It never accepts `allow` exceptions (exceptions live in the user config or, after `suzi trust`, an approved project config) and obeys the config limits; invalid rules are a tool error.
- Project `[secrets.commands]` programs and project `[[redact.allow]]` entries only load after `suzi trust` approval (or `SUZI_TRUST=1` in CI). MCP has no approval tool; an unapproved config returns a tool error telling the human to run `suzi trust`.
- These cannot be combined: `source` with `pattern`; `record` with `replay`; `dry_run` with `replay` or `update_snapshots`; `data` with `session`, `record`, `replay`, or `@download`. `client_cert` and `client_key` need each other.
- `jobs` (default 1) above 1 rejects sessions, `@oauth`, and `@download` paths that overlap each other or a `@body-file`/`@form-file` input. `fail_fast` runs sequentially, so it skips these checks.
- `stream: true` returns recognized SSE and NDJSON responses as redacted events in `response.stream`.
- `run_requests` returns the same JSON shape as `suzi run --json`, including top-level `redactions` (`{where, rule, count}`, never values).
- `timeout` and `oauth_login_timeout` are seconds, at least 1. `body_limit` is a string: bytes or `full`.
- `with_deps: true` returns a tool error without running if a dependency is cyclic, produced only later, or in another file.

## Safety guard

- By default (`allow_mutating: false`) these live requests are blocked, including ones added by `with_deps`: non-GET, GET with `@download`, and any that acquire an OAuth token. `update_snapshots: true` is blocked too.
- Use `dry_run: true` to inspect them. Pass `allow_mutating: true` only when the mutation is intended.
- `[policy.environments.<env>] read_only = true` blocks those live mutations even with `allow_mutating: true`; `[policy] allow_hosts` restricts every request host from project and user config (stricter wins). `dry_run: true` still works unless `allow_hosts` refuses the host.
- Browser OAuth is non-interactive (`no_browser: true`) and fails instead of blocking. To allow it, pass both `no_browser: false` and `allow_mutating: true`.

## Path confinement

- Matched files must be inside the server's working directory. `../`, outside absolute paths, and symlinks to outside files are excluded from every tool.
- `config`, `env_file`, `cacert`, `client_cert`, `client_key`, `record`, `replay`, `spec`, `data`, and `@download` destinations are confined too, including paths that come from the config.
- `discover_config` finds `suzi.toml` only at the server root, never in a parent.

## Errors and limits

- Tool errors (`isError: true`) carry the `{"error":{...}}` envelope with `context.tool`, and `hint` says how to fix the call when suzi knows. Codes are in [run](run.md#exit-codes-and-structured-errors); an invalid value shows as `***`, with its argument in `context.argument`, and an unknown argument name is an error that lists the accepted ones.
- Bad config, unknown `env`, invalid arguments, an empty selection, and dependency errors fail before any request runs.
- Per-request failures (missing variable, transport, assertion, capture, fixture) stay inside a successful result with `isError: false`. For per-request codes use the CLI with `--error-json`.
- Cancellation takes effect between requests; HTTP already in flight is not aborted. Tool calls can run in parallel.
- Before protocol `2026-07-28`, `list_requests` and `describe_requests` return their arrays only as text.

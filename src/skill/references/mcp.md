# MCP server

`suzi mcp` runs a stdio MCP server. Tools return the same JSON in text content and in `structuredContent`.

| Tool | Returns |
|---|---|
| `list_requests(pattern?, tags?, request?)` | `[{file,name,method,url,tags}]` |
| `describe_requests(pattern?, tags?, request?)` | the same objects as `suzi list --detailed --json` |
| `run_requests(...)` | the same document as `suzi run --json` |
| `validate(pattern?, source?, data?)` | the same document as `suzi check --json`; call it before `run_requests` |
| `get_schema` | directive and config syntax |
| `list_environments`, `list_secrets`, `list_sessions` | names only, never values or session contents |

- Everything except `run_requests` is read-only and sends nothing. `run_requests` is marked destructive and open-world.
- `tags` matches any listed tag; `request` matches exact names; with both, a request must match both. Empty or omitted means no filter.
- Secret placeholders show as `***`; other placeholders stay literal.

## run_requests

- `pattern` picks files, or `source` passes inline `.http` text instead. `vars` overrides plain variables; do not put secrets there. `data` is a CSV, JSON, or NDJSON file to run [once per row](run.md#data-driven-runs).
- Always set `fail_on_status: true`. Set `compact: true` unless you need a passing response.
- `dry_run`, `tags`, `request`, `with_deps`, `env`, `config`, `discover_config`, `fail_fast`, `env_file`, `session`, `timeout`, `body_limit`, `compact`, `cacert`, `client_cert`, `client_key`, `record`, `replay`, `update_snapshots`, `spec`, `no_browser`, and `oauth_login_timeout` mirror the `suzi run` flags. See [run](run.md).
- `with_deps: true` returns a tool error without running if a dependency is cyclic, produced only later, or in another file.

## Safety guard

- By default (`allow_mutating: false`) these live requests are blocked, including ones added by `with_deps`: non-GET, GET with `@download`, and any that acquire an OAuth token. `update_snapshots: true` is blocked too.
- Use `dry_run: true` to inspect them. Pass `allow_mutating: true` only when the mutation is intended.
- Browser OAuth is non-interactive (`no_browser: true`) and fails instead of blocking. To allow it, pass both `no_browser: false` and `allow_mutating: true`.

## Path confinement

- Matched files must be inside the server's working directory. `../`, outside absolute paths, and symlinks to outside files are excluded from every tool.
- `config`, `env_file`, `cacert`, `client_cert`, `client_key`, `record`, `replay`, `spec`, `data`, and `@download` destinations are confined too, including paths that come from the config.
- `discover_config` finds `suzi.toml` only at the server root, never in a parent.

## Errors and limits

- Tool errors (`isError: true`) carry the `{"error":{...}}` envelope with `context.tool`. Codes are in [run](run.md#exit-codes-and-structured-errors); invalid argument values show as `***`.
- Bad config, unknown `env`, invalid arguments, an empty selection, and dependency errors fail before any request runs.
- Per-request failures (missing variable, transport, assertion, capture, fixture) stay inside a successful result with `isError: false`. For per-request codes use the CLI with `--error-json`.
- Cancellation takes effect between requests; HTTP already in flight is not aborted. Tool calls can run in parallel.
- Before protocol `2026-07-28`, `list_requests` and `describe_requests` return their arrays only as text.

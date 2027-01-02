# Set up coding agents

This guide is for people who connect suzi to a coding agent. Agents have their own short page: [For agents](for-agents.html).

`suzi` gives coding agents two ways to work with your `.http` files:

- **The embedded skill** teaches an agent the `.http` syntax, directives, and workflow. It is procedural knowledge, not an executable.
- **The stdio MCP server** (`suzi mcp`) exposes `list_requests`, `describe_requests`, `run_requests`, `validate`, `get_schema`, `list_environments`, `list_secrets`, and `list_sessions` as tools the agent can call directly.

Both paths use the same parser, runner, output, and redaction code as the CLI. An agent sees redacted results with known secret values replaced by `***`, not the values themselves.

## Install with `suzi install`

`suzi install` sets up the embedded skill, the MCP server entry, or both in one or more agent harnesses. It works interactively on a terminal and non-interactively with flags for scripts.

```bash
# Interactive prompt: choose scope, harnesses, and skill/MCP/both
suzi install

# Non-interactive: Claude Code + Codex, project scope, skill and MCP
suzi install --harness claude,codex

# Skill and MCP, global scope
suzi install --harness omp --global --skill --mcp

# Cline MCP settings are global-only
suzi install --harness cline --mcp --global
```

### Flags and prompts

| Option | Effect |
| --- | --- |
| `--harness <NAME>` | Harness to configure. Accepts comma-separated and/or repeated names; case-insensitive; aliases are accepted, duplicates deduplicated. Required for non-interactive runs. |
| `--project` | Install into the current project directory. Default when `--harness` is given. Conflicts with `--global`. |
| `--global` | Install into the user's home-directory config root. |
| `--skill` | Install only the embedded skill. |
| `--mcp` | Install only the MCP server entry. |

- Without `--harness` on a TTY, suzi prompts for scope (project or global), harnesses (numbers or `all`), and component (skill only, MCP only, or both).
- Without a TTY and without `--harness`, installation fails with exit `2` and tells you to pass `--harness` or run in a terminal.
- With `--harness`, omitted scope defaults to the current project and omitted `--skill`/`--mcp` installs both components.
- An unknown harness is a usage error that lists the valid harnesses.

### Harness support

| Harness | CLI name (aliases) | Project skill | Project MCP config | Global skill | Global MCP config | MCP config style |
| --- | --- | --- | --- | --- | --- | --- |
| Claude Code | `claude` (`claude-code`) | `.claude/skills/suzi/SKILL.md` | `.mcp.json` | `~/.claude/skills/suzi/SKILL.md` | `~/.claude.json` | JSON `mcpServers.suzi`, `"type":"stdio"` |
| Codex | `codex` (`codex-cli`) | `.agents/skills/suzi/SKILL.md` | `.codex/config.toml` | `~/.agents/skills/suzi/SKILL.md` | `~/.codex/config.toml` | TOML `mcp_servers.suzi` |
| OpenCode | `opencode` (`open-code`) | `.opencode/skills/suzi/SKILL.md` | First existing of `opencode.json`, `opencode.jsonc`, `.opencode/opencode.json`, `.opencode/opencode.jsonc`; otherwise `opencode.json` | `~/.config/opencode/skills/suzi/SKILL.md` | First existing `~/.config/opencode/opencode.json` or `.jsonc`; otherwise `opencode.json` | JSON/JSONC `mcp.servers.suzi`, `"type":"local"` |
| omp | `omp` | `.omp/skills/suzi/SKILL.md` | `.omp/mcp.json` | `~/.omp/agent/skills/suzi/SKILL.md` | `~/.omp/agent/mcp.json` | JSON `mcpServers.suzi`, `command`/`args` |
| Pi | `pi` | `.pi/skills/suzi/SKILL.md` | `.pi/mcp.json` | `~/.pi/agent/skills/suzi/SKILL.md` | `~/.pi/agent/mcp.json` | JSON `mcpServers.suzi`, `command`/`args` |
| Cursor | `cursor` | `.cursor/skills/suzi/SKILL.md` | `.cursor/mcp.json` | `~/.cursor/skills/suzi/SKILL.md` | `~/.cursor/mcp.json` | JSON `mcpServers.suzi`, `"type":"stdio"` |
| Gemini CLI | `gemini` (`gemini-cli`) | `.gemini/skills/suzi/SKILL.md` | `.gemini/settings.json` | `~/.gemini/skills/suzi/SKILL.md` | `~/.gemini/settings.json` | JSON `mcpServers.suzi`, `command`/`args` |
| GitHub Copilot CLI | `copilot` (`github-copilot`, `copilot-cli`) | `.github/skills/suzi/SKILL.md` | `.github/mcp.json` | `~/.copilot/skills/suzi/SKILL.md` (`$COPILOT_HOME` override) | `~/.copilot/mcp-config.json` (`$COPILOT_HOME` override) | JSON `mcpServers.suzi`, `"type":"local"` |
| Cline | `cline` | `.cline/skills/suzi/SKILL.md` | Not supported (global only) | `~/.cline/skills/suzi/SKILL.md` | `~/.cline/data/settings/cline_mcp_settings.json` (override with `CLINE_MCP_SETTINGS_PATH`) | JSON `mcpServers.suzi`, Cline entry |
| Devin | `devin` (`windsurf`) | `.devin/skills/suzi/SKILL.md` | `.devin/mcp_config.json` | `~/.config/devin/skills/suzi/SKILL.md` | `~/.config/devin/mcp_config.json` | JSON `mcpServers.suzi`, `command`/`args` |

Cline MCP settings are global-only: requesting `--harness cline --mcp` in project scope is an error, and the error tells you to rerun with `--global` or select only the skill.

### Config formats written

- **Claude Code and Cursor** add a `mcpServers.suzi` entry:
  ```json
  {
    "mcpServers": {
      "suzi": {
        "type": "stdio",
        "command": "suzi",
        "args": ["mcp"]
      }
    }
  }
  ```
- **GitHub Copilot CLI** uses `"type": "local"` with `command: "suzi"`, `args: ["mcp"]` under `mcpServers.suzi`.
- **Cline** writes `{"command":"suzi","args":["mcp"],"disabled":false,"autoApprove":[]}` under `mcpServers.suzi`.
- **omp, Pi, Gemini CLI, and Devin** use `mcpServers.suzi` with `command: "suzi"` and `args: ["mcp"]`.
- **OpenCode** writes `mcp.servers.suzi = {"type":"local","command":["suzi","mcp"]}` in JSON. Existing `.jsonc` configs accept `//` line comments, `/* */` block comments, and trailing commas; the merged file is rewritten as strict JSON.
- **Codex** writes `[mcp_servers.suzi]` with `command = "suzi"` and `args = ["mcp"]` in TOML.

### Merge, errors, and output

Config writes are atomic (temp file + rename), create missing parent directories, and preserve existing file permissions. Existing JSON/TOML files are merged: other servers and settings are preserved, and only the `suzi` entry is added or updated. GitHub Copilot CLI global skill and MCP paths use `$COPILOT_HOME` when set (empty is ignored), otherwise `~/.copilot`. Malformed or non-object configs are left untouched and reported, for example:

- `<path>: mcpServers must be a JSON object`
- `<path>: mcp must be a JSON object`
- `<path>: mcp.servers must be a JSON object`
- `<path>: mcp_servers must be a TOML table`

Each installed item prints `installed <component> for <harness>: <path>`. Failures print `error: <message>` to stderr and make the command exit `2`; complete success exits `0`.

## Embedded skill

`suzi skill` manages the embedded agent contract on its own, without the installer:

```bash
suzi skill            # write .claude/skills/suzi/ (overwrites stale copies)
suzi skill --stdout   # print the core skill
suzi skill --stdout --reference auth  # print one reference file
suzi skill --check    # compare installed copy with embedded skill
suzi skill --check --harness codex  # check Codex's .agents/skills/suzi/SKILL.md
```

- The skill is a small core, `SKILL.md`, plus topic files in `references/` next to it (`run`, `syntax`, `assertions`, `auth`, `config`, `fixtures`, `mcp`, `commands`, `redaction`). An agent loads the core and opens a reference only when the task needs it. All ten harnesses get the same layout.
- `suzi skill` writes those files under `.claude/skills/suzi/` in the working directory, creating directories as needed. Each file is replaced atomically, `SKILL.md` last, and symlinks are refused. Use `suzi install` to target other harnesses or global scope.
- `--stdout` prints the core Markdown, which is useful for piping into custom agents or prompts. Add `--reference <NAME>` to print a reference; the core tells agents to use this command when the files are not installed.
- `--check` defaults to Claude Code's `.claude/skills/suzi/SKILL.md`: exit `0` when `SKILL.md` and every reference match the embedded skill, `1` when any is missing or stale (stderr names the first such file and says to run `suzi skill`), and `2` for usage errors such as `--stdout --check`, `--harness` without `--check`, or read/config errors. Pass repeatable or comma-separated `--harness <NAME>` (aliases accepted) to check each selected harness's project skill path instead; errors for non-Claude harnesses suggest `suzi install --harness <harness> --skill`.
- The embedded skill carries portable frontmatter (`name: suzi`, `description: ...`), the agent workflow, and the safety rules. Its references hold the `.http` syntax, command details, and redaction limits.
- The canonical source is [`src/skill/skill.md`](https://github.com/lapayrus/suzi-http/blob/master/src/skill/skill.md) and `src/skill/references/`. `suzi skill --stdout` is always the version compiled into your binary; `suzi update` refreshes installed copies when it upgrades suzi, and `suzi update --skills` does it alone. Both keep skills you edited.

## MCP server

`suzi mcp` runs a stdio Model Context Protocol server from the working directory. It exposes eight tools:

| Tool | Behavior | Annotations |
| --- | --- | --- |
| `list_requests(pattern?, tags?, request?)` | Lists matching requests as `[{file,name,method,url,tags}]`. Default `pattern` is `**/*.http`, which skips hidden folders, `node_modules`, `target`, and `.gitignore` matches like `suzi run .`; any other pattern matches as written. Matched files must resolve inside the server's working-directory root; `../`, outside absolute paths, and symlinks to outside files are excluded. `tags` matches any listed tag (OR); `request` matches exact request names (OR); when both are present, a request must match both groups. Untagged requests report `tags: []`. `{{secret:NAME}}` placeholders become `***`; other placeholders stay literal. | Read-only, non-destructive, idempotent, closed-world |
| `describe_requests(pattern?, tags?, request?)` | Returns the same masked structured metadata objects as `suzi list --detailed --json` for matching requests: `file`, 1-based `index`, `name`, `method`, redacted `url`, `tags`, `headers`, `body_type`, `body_template`, `required_variables`, `provided_variables`, `requires`, `provides`, `assertions`, `captures`, masked `auth`/`oauth`/`graphql`/`form`/`download`/`body_file`, `stream` boolean, `timeout`, `redirects`, `retry`, and `mutating`. `requires` lists sorted unique plain dependency names from request templates (no file variables, built-ins, or secrets); `provides` lists sorted unique capture names. Uses the same pattern, filters, root confinement, and cancellation behavior as `list_requests`; never resolves or exposes secret values. | Read-only, non-destructive, idempotent, closed-world |
| `list_environments()` | Lists sorted environment names from the server root's `suzi.toml` as `{"environments":[...]}`. Names only, never values; malformed or unapproved config returns a tool error. | Read-only, non-destructive, idempotent, closed-world |
| `list_secrets()` | Lists sorted secret names from the configured backend (server root's `suzi.toml`, default file backend) as `{"secrets":[...]}`; for the command backend it lists configured `[secrets.commands]` names without running programs. Names only, never reads secret values, and does not create `.suzi/` or its `.gitignore`; malformed or unapproved config returns a tool error. | Read-only, non-destructive, idempotent, closed-world |
| `list_sessions()` | Lists persisted session names under the server root as `{"sessions":[...]}`. Names only, sorted; never reads or returns session contents. | Read-only, non-destructive, idempotent, closed-world |
| `get_schema(directives?)` | Returns the same document as `suzi schema --json`: every directive and `suzi.toml` setting with exact syntax. `directives` limits it to those directives, without settings. | Read-only, non-destructive, idempotent, closed-world |
| `validate(pattern?, source?, data?)` | Checks matching files, or inline `source` (not combinable with `pattern`; reported as `stdin.http`), and returns the same document as `suzi check --json`, with every parse error and warning at once. Problems in the files are reported in the document (`ok: false`), not as a tool error. Sends no requests, never resolves secrets, and does not read `.http`, config, env, or data files outside the server root. See [suzi check](checks.html#suzi-check) for the shape. | Read-only, non-destructive, idempotent, closed-world |
| `run_requests(pattern?, source?, vars?, data?, dry_run?, tags?, request?, with_deps?, env?, config?, discover_config?, fail_fast?, fail_on_status?, jobs?, env_file?, session?, timeout?, body_limit?, compact?, cacert?, client_cert?, client_key?, record?, replay?, update_snapshots?, spec?, no_browser?, oauth_login_timeout?, stream?, redact?, allow_mutating?)` | Runs matching requests through the normal pipeline and returns the same JSON document as `suzi run --json`. `redact` is an optional object of extra `keys`, `headers`, `variables`, `packs`, and `rules` (`[{name, pattern | jsonpath}]`) for this call only; exceptions (`allow`) are not accepted, and invalid rules are a tool error. Project `[secrets.commands]` programs and project `[[redact.allow]]` entries require prior `suzi trust` approval (or `SUZI_TRUST=1` in CI); MCP has no approval tool. Extra fields mirror the corresponding `suzi run` flags; `data` is the path of a [data file](run.html#data-driven-runs) to run once per row; `jobs` (default `1`) caps concurrent requests: a request waits for the earlier requests whose captures it uses and starts with only their cookies. `jobs > 1` is rejected with sessions, `@oauth`, duplicate/overlapping or symlink-aliased `@download` destinations, and `@download` destinations overlapping `@body-file`/`@form-file` inputs; `fail_fast=true` runs sequentially and skips parallel-only rejections. `fail_on_status=true` (default `false`) fails 4xx/5xx responses from requests without assertions, which otherwise pass with `unasserted: true`. `compact=true` (default `false`; use it when you need no value from a passing response) omits the headers, body, and assertion details of passing requests and keeps full detail for failures; leave it off when you need a passing response. `update_snapshots=true` (default `false`, needs `allow_mutating=true`) saves [snapshots](assertions.html#snapshots) instead of comparing them. `stream=true` (default `false`) auto-detects SSE/NDJSON and returns redacted events in `response.stream` without incremental output; `@stream` directives are honored too. All caller-supplied and config-derived file paths, plus `@download` destinations, must stay inside the server root, and matched `.http` files are confined there too. `dry_run=true` resolves variables and prints requests without sending HTTP or mutating anything. `with_deps=true` (default `false`) transitively prepends earlier same-file capture producers for selected requests, preserving order and deduplicating; unresolved cycles, later-only producers, and cross-file producers return a tool error without running, and warnings for added potentially mutating requests appear in the JSON document's optional top-level `warnings`. Live non-GET requests, GET requests with `@download`, and requests that acquire an OAuth token are rejected unless `allow_mutating=true`; this guard also applies to dependency-expanded requests (so a live with-deps chain whose login is a non-GET needs `allow_mutating=true`, while `dry_run=true` proceeds with warnings). `[policy.environments.<env>] read_only` blocks those live mutations even with `allow_mutating=true`, and `[policy] allow_hosts` restricts hosts for all requests. Browser OAuth is rejected by default (`no_browser=true`) instead of opening a browser or waiting for a callback, unless `no_browser=false` and `allow_mutating=true`. Cancellation is checked between requests; concurrent tool calls can run in parallel. | Mutating/destructive, open-world — prefer `dry_run=true` when unsure |

Missing, malformed, or unapproved config, an unknown `env`, unknown argument names, invalid argument types, a selection matching no requests, or unresolved dependency selection errors return a tool error without running requests. `list_requests`, `describe_requests`, `run_requests`, `validate`, and the three names-only list tools return their JSON payload as text content and carry the same value in `structuredContent`. `list_environments`, `list_secrets`, and `list_sessions` return names only and never values or contents. `run_requests` `discover_config` is confined to the server root and never reads a parent outside the workspace. All tools reject paths outside the server root and ignore non-`.http` files. In `run_requests`, `config`, `env_file`, `cacert`, `client_cert`/`client_key`, and `record`/`replay` paths (including paths supplied by a config file or an implicit `suzi.toml`) are confined to the server root, and `@download` destinations are confined there too and must name a file location (the root directory itself is rejected). `run_requests` validates `body_limit`, TLS cert/key pairs, `timeout`, and `oauth_login_timeout` before running. Cancellation stops a run before its next request (an in-flight HTTP call still finishes), and MCP server shutdown is bounded to 5 seconds total. `run_requests` returns the same JSON document as `suzi run --json`, including top-level `redactions` (`{where, rule, count}`, never values). Use `suzi redact --explain <file>` to test a `[redact]` rule on sample text or JSON without sending HTTP.

### Test an endpoint without writing a file

`run_requests` accepts inline `.http` text as `source` (instead of `pattern`) and plain variable overrides as `vars`. The same redaction, root confinement, and `allow_mutating` guard apply:

```json
{"name": "run_requests", "arguments": {"source": "# @assert status == 200\nGET {{base}}/health\n", "vars": {"base": "http://localhost:3000"}}}
```

From a shell, pipe the same text to `suzi run - --json`.

### Structured errors

When a tool call fails (`isError: true`), both its text content and `structuredContent` carry the same JSON envelope:

```json
{"error":{"code":"parse","message":"broken.http:1: expected request line","context":{"tool":"list_requests","file":"broken.http","line":1}}}
```

Some errors add a `hint` beside `message`, such as ``did you mean request `login`?`` or the expected syntax of a malformed directive. Apply it and retry.

Codes are stable: `parse` (malformed `.http`, with `file`/`line`), `config` (malformed/invalid config, env file, backend, session, TLS, or fixture problem; `file`/`line`/`column` when known), `usage` (invalid arguments, glob, option, or safety guard), `no_match` (no matching files or selection), plus `missing_var`, `transport`, `assertion`, `capture`, `io`, `cancelled`, and `internal` where applicable. Context contains only safe metadata (`tool`, plus optional `argument`, `file`, `line`, `column`, `request`, `variable`, `environment`, `command`); invalid argument values are sanitized to `***`, and resolved secrets are never returned. Successful tool results keep their existing text/`structuredContent` payloads unchanged. In `run_requests`, per-request failures (`missing_var`, `transport`, assertion/capture/fixture errors) stay in the successful JSON run document with `isError: false`; use CLI `--error-json` for per-request error envelopes.

CLI commands accept global `--error-json` (alias `--json-errors`) to emit the same envelope on stderr while preserving human stderr by default, exit codes, and successful `--json` stdout. For example, `suzi run api.http --json --error-json` keeps the JSON run document on stdout and writes one envelope line per failed request to stderr. Combining `--stream` with both `--json` and `--error-json` omits incremental `STREAM` lines so stderr remains valid newline-delimited JSON; the complete events remain in stdout `response.stream`.

### Examples

```json
{"name": "list_requests", "arguments": {"tags": ["smoke"], "request": ["login"]}}
```

```json
{"name": "run_requests", "arguments": {"pattern": "api/**/*.http", "tags": ["smoke"], "env": "dev", "dry_run": true}}
```

```json
{"name": "describe_requests", "arguments": {"pattern": "api/**/*.http", "tags": ["smoke"]}}
```

```json
{"name": "list_environments", "arguments": {}}
{"name": "list_secrets", "arguments": {}}
{"name": "list_sessions", "arguments": {}}
```

### Protocol compatibility

Peers negotiating an MCP protocol version before `2026-07-28` do not receive `structuredContent` for `list_requests` or `describe_requests`, because the SDK strips non-object structured output for legacy peers and their payloads are arrays; the text content still carries the array. Peers using `2026-07-28` or newer receive the arrays in `structuredContent` too. `run_requests` and the names-only list tools return objects (`{"environments":[...]}`, `{"secrets":[...]}`, `{"sessions":[...]}`), so their `structuredContent` is available to both legacy and newer peers.

`run_requests`, `validate`, and the names-only list tools declare an `outputSchema` with their main fields. No field is required, because tool errors return `{"error":{...}}` instead. When a call breaks a rule, such as combining `record` with `replay`, the error's `hint` says how to fix it.

## Security model for agents

- **Same core, same redaction.** The MCP server and installed skill direct agents to run suzi, not to reimplement HTTP calls. Known secret values are redacted from list results, run results, JSON, human output, JUnit, and errors; response credential scanning adds discovered credentials to the known set before rendering.
- **Never expose raw artifacts.** `# @download` files, `.suzi/sessions/` directories, and fixtures recorded with `--record-raw` or before v2.3.0 hold raw data. Keep them out of prompts, PRs, agent context, and git. Other `--record` fixtures have [placeholders for known secrets](fixtures.html#what-fixtures-hide) but can hold personal data. The embedded skill instructs agents not to print or commit them.
- **Treat remote runs as mutating.** `run_requests` and `suzi run` can change state on the target server. Prefer `dry_run=true`, `list_requests`, `describe_requests`, `list_environments`, `list_secrets`, or `list_sessions` while inspecting; run live requests only when intended. Dependency expansion (`with_deps`) can add earlier mutating requests; its warnings are surfaced in the result document, and the live MCP mutation guard still requires `allow_mutating=true`. `[policy.environments.<env>] read_only` wins over `allow_mutating=true`, and `[policy] allow_hosts` restricts hosts from both project and user config.
- **Approve project programs explicitly.** A project config with `[secrets.commands]` or `[[redact.allow]]` only loads after `suzi trust` writes an approval hash outside the repo (or `SUZI_TRUST=1` is set in CI); any change needs approval again. MCP and the UI cannot approve. Commands run directly with the user's privileges and never leak stdout or stderr in errors.
- **Local surfaces use loopback guards.** `suzi ui` is loopback-only and prints a per-start access token in its startup URL; `/` and the API require that token (as `X-Suzi-Token` header or `token` query parameter) in addition to Host/Origin checks. Do not expose it through proxies or port forwarding, or share the startup URL/token. `suzi mcp` speaks stdio and has the same network reach as the process that launches it; file paths passed to its tools and `@download` destinations are confined to the server working-directory root, so keep untrusted `.http` files and config content in a dedicated workspace.

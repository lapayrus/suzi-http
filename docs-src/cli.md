# Commands

`suzi` exposes one binary with commands for running, listing, redacting, storing secrets, managing sessions, agent integration, local UI, and shell completions.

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
suzi redact [PATH|-] [--explain] [--config <path>] [--discover-config] [--env <name>]
suzi coverage --spec <FILE> [PATH|-] [--fail-under <PERCENT>] [--json] [--no-ignore]
suzi schema [DIRECTIVE]... [--json]
suzi import <openapi|postman|har|curl> <FILE|-> [--out <DIR>]
suzi export curl [PATH|-] --request <NAME> [--env <NAME>] [--config <PATH>] [--discover-config]
suzi mock <DIR> [--port <PORT>]

suzi secret set NAME
suzi secret list [--json]
suzi secret rm NAME
suzi trust [--config <path>] [--discover-config]

suzi env list [--json] [--config <path>] [--discover-config]
suzi config show [--json] [--env <name>] [--config <path>] [--discover-config]

suzi session list
suzi session rm NAME

suzi skill [--stdout [--reference <NAME>]] [--check] [--harness <NAME>]...
suzi install [--harness <NAME>]... [--project|--global] [--skill] [--mcp]
suzi update [--check|--skills] [--json]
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

Sends the requests in a file or folder and reports what passed. See [Run requests](run.html):

- [Selection](run.html#selection)
- [Flags](run.html#flags)
- [JSON output](run.html#json-output)
- [Data-driven runs](run.html#data-driven-runs)
- [Requests from stdin](run.html#requests-from-stdin)
- [Common run examples](run.html#common-run-examples)

## suzi redact

`suzi redact [PATH|-] [--explain] [--config <path>] [--discover-config] [--env <name>]` applies the response-redaction engine to arbitrary text or a JSON file (stdin by default, or `-` explicitly). It uses the project/user `[redact]` rules, `SUZI_SECRET_*` process environment values, configured `[redact] variables` values from the selected environment or process environment, and response scanning. It sends nothing and never opens `.suzi/` or the keyring.

```bash
kubectl logs api | suzi redact             # hide secrets in any text
suzi redact --explain response.json        # JSON list of where/rule/count; never values
```

- Normal output preserves the input (including newlines) with detected credentials, rule matches, and contextual JSON fields replaced by `***`.
- `--explain` prints one JSON array `[{where, rule, count}]`, grouped by location and rule, never values. JSON input uses paths such as `$.data.pin`; non-JSON text uses `$`; sensitive header-like `Name: value` lines use `header:<lowercase-name>` and are scrubbed per line (configured `headers` globs and built-in sensitive header names apply). Use it to test a new key/header/PII/regex/JSONPath rule before running requests.
- Config is loaded from `./suzi.toml` by default; `--config`, `--discover-config`, `--env`, user-config `[[redact.allow]]`, and approved project `[[redact.allow]]` follow the `run` rules. Malformed config or unreadable input exits `2` with `context.command = "redact"`.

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

`suzi doctor [--json]` reports every setup problem of the project in the current directory at once. It is read-only: it writes nothing, sends no HTTP, prints secret names but never values, and does not open the OS keyring or run command secret programs. Exit `2` when a finding is an error, `0` otherwise.

`--json` prints one document:

```json
{
  "ok": false,
  "version": "2.4.0",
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
| `warning` | `unasserted_request`, `undefined_variable`, `unbound_secret`, `duplicate_name` (as in `suzi check`), `unreadable_env_file` (of one environment), `environment_missing_variable` (requests use it and another environment defines it), `env_file_not_ignored` (an env file with `SUZI_SECRET_*` values), `gitignore_entry_missing`, `stale_skill`, `unreadable_skill`, `no_requests` |
| `info` | `secrets_not_checked`, `not_a_git_repository`, `skill_not_installed` |

- A secret counts as set when the process environment, any configured env file, or the file store has it. With the keyring or command backend (doctor does not run commands) or a broken `suzi.toml`, the remaining names are listed under `secrets_not_checked` instead of being called missing.
- `.gitignore` files, `.git/info/exclude`, and global excludes count for what git ignores. `doctor` does not notice files that are already committed.
- The skill is checked for every harness that has it installed in the project, not in the home directory.
- With `--error-json`, each error is also written to stderr as an error envelope.

## suzi check

Reports every problem in `.http` files at once and sends nothing. See [suzi check](checks.html#suzi-check).

## suzi coverage

Reports which operations of an OpenAPI document your requests test. See [suzi coverage](checks.html#suzi-coverage) and [response checks](checks.html#response-checks) with `suzi run --spec`.

## suzi schema

Prints the supported directives and settings, as text or JSON. See [suzi schema](checks.html#suzi-schema).

## suzi import

Turns an OpenAPI document, Postman collection, HAR archive, or curl command into a `.http` file. See [suzi import](import-export.html#suzi-import).

## suzi export

Prints one request as a `curl` command without its secrets. See [suzi export](import-export.html#suzi-export).

## suzi mock

Serves recorded fixtures on `127.0.0.1`. See [suzi mock](fixtures.html#suzi-mock).

## suzi env and config

```bash
suzi env list                          # environment names, sorted
suzi env list --json                   # {"environments":["dev","prod"]}
suzi config show                       # effective redacted settings
suzi config show --json --env dev      # select an environment; env_vars values are ***
suzi config show --discover-config     # opt in to closest parent suzi.toml
```

- `env list` prints `[environments.<name>]` names from the effective config only (never values), one per line, or `{"environments":[...]}` with `--json`.
- `config show` prints the effective settings, config path (`null` when no config), whether it was discovered, selected environment, resolved config paths, secret backend, `secret_commands`, host bindings, `policy` (`allow_hosts` after merging project and user lists, and `read_only` for the selected environment), `env_vars`, and the merged `redaction` rules. Every `env_vars` value is always redacted as `***`; secret values are never read or printed. `--json` emits `{"config":...,"discovered":...,"env":...,"settings":{"timeout_secs":...,"body_limit":...,"session":...,"env_file":...,"cacert":...,"client_cert":...,"client_key":...,"secret_backend":...,"secret_commands":{...},"secret_hosts":{...},"policy":{"allow_hosts":null|[...],"read_only":false},"env_vars":{...},"redaction":{"keys":[...],"headers":[...],"variables":[...],"packs":[...],"rules":[...],"allow":[...]}}}`; `allow` comes from approved project config and the user config.
- `--config`/`--discover-config` follow the same rules as `run`: explicit `--config` wins; discovery is opt-in, picks the closest `suzi.toml`, and stops at the nearest `.git` directory boundary. Malformed configs exit `2` with an actionable error naming the config path.

## suzi trust

`suzi trust [--config <path>] [--discover-config]` approves the current project config's `[secrets] backend`, `[secrets.commands]` programs, and project `[[redact.allow]]` entries. It prints `trusted <config>` and stores a SHA-256 hash outside the repository in `$XDG_CONFIG_HOME/suzi/trust.toml` or `~/.config/suzi/trust.toml`, keyed by the configured absolute config path (without resolving symlinks).

- Any change to the selected backend, command definitions, or exception paths changes the hash and requires `suzi trust` again. `SUZI_TRUST=1` opts in for CI without stored approval.
- MCP and the UI cannot approve. Without approval, a project config that uses those entries is a config error before any command runs; the error says to run `suzi trust` or set `SUZI_TRUST=1`.
- It exits `2` when no config exists, the config is invalid, there is nothing to trust, or the trust file is malformed.

## suzi secret and session

```bash
suzi secret set api_token       # hidden TTY prompt, or one line from piped stdin
suzi secret list                # names sorted, never values; --json for {"secrets":[...]}
suzi secret rm api_token        # idempotent; prints only the name
suzi session list               # persisted session names, never contents
suzi session rm dev             # removes session dir; missing name succeeds
```

- `secret` commands load `./suzi.toml` from the working directory to choose the backend (`file`, `keyring`, or `command`); there is no `--config` flag on `secret`.
- `secret set` and `secret rm` reject the read-only command backend; `secret list` returns configured `[secrets.commands]` names without running commands.
- Only names are printed; secret values and keyring failures never print values; failures exit `2`.
- `secret rm` on a missing name is idempotent (exit `0`); invalid names are config errors.
- `session rm` removes the named session directory and prints only the name; removing a missing session is idempotent. Invalid names exit `2`. Never print, copy, or commit session contents.

See [Configuration](secrets.html) for backends, approval, and redaction details.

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

## suzi update

```bash
suzi update            # install the latest release, then refresh installed skills
suzi update --check    # only report: exit 1 when there is a newer release
suzi update --skills   # only refresh skills, offline (after brew, pacman, or cargo)
```

The download must match the release's `SHA256SUMS` and run before it replaces the old binary. Skills you edited are kept and reported. See [Updating](reference.html#updating) for package managers, JSON output, and the daily update notice.

## suzi mcp

`suzi mcp` runs a stdio MCP server exposing `list_requests`, `describe_requests`, `run_requests`, `validate` (the `suzi check --json` document), `get_schema` (the `suzi schema --json` document), and read-only names-only `list_environments`, `list_secrets`, and `list_sessions` (`{"environments":[...]}`, `{"secrets":[...]}`, `{"sessions":[...]}`; never values or session contents; malformed or unapproved config is a tool error). There is no trust approval tool: project `[secrets.commands]` programs and project `[[redact.allow]]` entries must be approved with the CLI `suzi trust` or `SUZI_TRUST=1` before MCP can load them. Each returns the same JSON payload as text content and, where the protocol allows, `structuredContent`; `describe_requests` returns the same masked metadata objects as `suzi list --detailed --json` and is read-only, non-destructive, idempotent, and closed-world. Matched files, run path options (`config`, `env_file`, `cacert`, `client_cert`/`client_key`, `record`, `replay`), config-derived paths, and `@download` destinations are confined to the server working directory. Live non-GET requests, GET requests with `@download`, and requests that acquire an OAuth token require `allow_mutating: true`; browser OAuth is refused unless `no_browser: false` and `allow_mutating: true` are passed. Run options mirror `suzi run` flags (`env_file`, `session`, `timeout`, `body_limit`, `cacert`, `client_cert`/`client_key`, `record`, `replay`, `no_browser`, `oauth_login_timeout`), plus `discover_config` (default `false`, confined to the server root) and `redact` (extra keys/headers/variables/packs/rules for that call; never allow exceptions). `list_environments`, `list_secrets`, and `list_sessions` are read-only, non-destructive, idempotent, closed-world tools that return sorted names only (`{"environments":[...]}`, `{"secrets":[...]}`, `{"sessions":[...]}`), never values or session contents. Cancellation is observed between requests, and concurrent tool calls are supported. See [Coding agents](agents.html#mcp-server) for tool schemas, annotations, and examples.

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

# Other commands

For `run` see [run](run.md), for `mock` see [fixtures](fixtures.md), for `mcp` see [mcp](mcp.md). For `secret` and `session` see [config](config.md).

## import

`suzi import <openapi|postman|har|curl> <FILE|-> [--out <DIR>]` converts an OpenAPI JSON/YAML document, Postman v2.1 collection, HAR archive, or curl commands into `.http` source. `-` reads stdin.

- Without `--out` it prints to stdout. With it, it writes `<sanitized-stem>.http` and refuses to overwrite (exit `2`).
- Output has `# @name`, tags, headers, example bodies, status assertions, and file variables such as `@base`.
- Hardcoded secrets in headers, auth, URLs, Postman variables, and JSON or form bodies become `{{secret:NAME}}` and are never copied. Curl credentials do too, and shell `$NAME` becomes `{{NAME}}`.
- Unsupported constructs are skipped with warnings on stderr. `--error-json` errors use `context.command = "import"`.

## export

`suzi export curl [PATH|-] --request <NAME> [--env <NAME>] [--config <path>] [--discover-config]` prints one request as a curl command for POSIX `sh`. It sends nothing and never resolves a secret.

- `{{secret:NAME}}` becomes `${NAME}`. Captures, process variables, and env-file values also stay shell variables. Values from the file, `suzi.toml`, or a `??` fallback are copied, except ones that look like credentials.
- Read the warnings on stderr and pass them on: they name variables to set and what curl does differently (`@oauth`, `@retry`, `@poll`, `@assert`, `@snapshot`, `@capture`, `@download`).
- To send a request yourself, use `suzi run`, not the exported command: its output is not redacted.

## redact

`suzi redact [PATH|-] [--explain] [--config <path>] [--discover-config] [--env <name>]` applies the redaction engine to arbitrary text or JSON (stdin default, no HTTP). It uses `[redact]` rules, `SUZI_SECRET_*` env values, and configured `[redact] variables` from the selected environment/process env; it never reads `.suzi/` or the keyring.

- Plain output prints the input with matches and contextual fields replaced by `***`; sensitive header-like `Name: value` lines are scrubbed per line with configured `headers`/built-in header rules.
- `--explain` prints JSON `[{where, rule, count}]` grouped by location/rule, never values: JSON paths such as `$.data.pin`, `$` for other text, `header:<name>` for header lines. Use it to test a new rule.
- Config/read errors exit `2` with `context.command = "redact"`.

## list

`suzi list [PATH] [--tag <tag>]... [--request <name>]... [--json] [--detailed]` prints matching requests. It resolves nothing and sends nothing.

- Selection works as in `suzi run`. No match still exits `0`. Usage, parse, and config errors exit `2`, including a missing path or a directory without `.http` files (the hint says how to start).
- Human output is `<file>  <name>  <METHOD>  <url>`, plus `  tags=<list>` when tagged.
- `--json` prints `[{file,name,method,url,tags}]`. Secrets show as `***`; other placeholders stay literal.
- `--detailed` requires `--json` and describes each request:
  - Identity: `file`, 1-based `index`, `name`, `method`, `url`, `tags`, `headers`, `mutating`.
  - Body: `body_type` (`none`, `json`, `text`, `graphql`, `form`, `body_file`) and `body_template`.
  - Variables: `required_variables` (`[{name,secret}]`) and `provided_variables` (`[{name,source}]`).
  - Dependencies: `requires` (capture or external names it needs) and `provides` (names it captures).
  - Checks: `assertions` (`[{expr}]`) and `captures` (`[{name,kind,expr}]`).
  - Settings: `auth`, `oauth`, `graphql`, `form`, `download`, `body_file`, `stream`, `timeout`, `redirects`, `retry`. OAuth secrets, tokens, and codes always show as `***`.

## init and doctor

- `suzi init [--json]` adds `suzi.toml`, `example.http`, a saved response, and a `.suzi/` gitignore entry. It never overwrites files or follows symlinks. Then `suzi run example.http --replay example-fixtures` passes offline.
- `suzi doctor [--json]` lists every setup problem at once: config, env files, missing secret names (never values), unbound secrets (warning, `unbound_secret`), gitignore, stale skill. It is read-only, sends nothing, and never opens the keyring or runs command secret programs. Exit `2` with errors, else `0`.
- `doctor --json` prints `{ok, version, files, requests, environments, findings: [{code, severity, file, line, message, fix}]}`. `secrets_not_checked` means it could not tell, for example with the keyring or command backend. Leave setting secrets to the human.

## check

`suzi check [PATH|-] [--data <FILE>] [--json] [--no-ignore]` reports every parse error in one pass, with file, line, message, and expected syntax. It sends nothing and never resolves secrets. Warnings include `unbound_secret` for a `{{secret:NAME}}` without a `[secrets.hosts]` binding.

- Warnings cover requests without assertions, undefined variables, and duplicate names. A variable you only pass with `--var` or `--env-file` is reported too; ignore that one. Pass the file you use with `suzi run --data` as `--data` so its columns count as defined.
- Exit `2` with errors, `0` with only warnings.
- `--json` prints `{ok, files, requests, errors: [{code, file, line, message, expected, hint}], warnings: [{code, file, line, request, message}]}`.

## coverage

`suzi coverage --spec <FILE> [PATH|-] [--fail-under <PERCENT>] [--json] [--no-ignore]` lists which operations of an OpenAPI document the requests test. It sends nothing and resolves no secrets.

- Groups: `tested`, `untested`, `unmatched` (requests that fit no operation, with a `reason`), and `unasserted` (matching requests without `# @assert` or `# @snapshot`). `summary` has the counts and `percent`.
- `/users/{{id}}` matches a path parameter. File variables use their values, and base paths from `servers` are optional.
- Exit `1` only below `--fail-under`; `2` for usage, spec, or parse errors.
- To check responses against the document, use `suzi run --spec <FILE>`: see [run](run.md#flags).

## schema

`suzi schema [DIRECTIVE]... [--json]` prints the supported directives and `suzi.toml` settings. `--json` gives one deterministic document with `schema_version`, `http.directives`, and `config.tables`. Use it as the contract for authoring and validation. Name directives, as in `suzi schema assert capture --json`, to get only those without `config`; an unknown name exits `2`.

## env and config

- `suzi env list [--json] [--config <path>] [--discover-config]` prints sorted environment names, never values. JSON is `{"environments":[...]}`.
- `suzi config show [--json] [--env <name>] [--config <path>] [--discover-config]` prints effective settings: config path and whether it was discovered, environment, paths, backend, `secret_commands`, `policy` (`allow_hosts` merged with user config, `read_only` for the selected environment), and merged redaction. `env_vars` values always show as `***`. Do not ask for the raw values.

## trust

- `suzi trust [--config <path>] [--discover-config]` approves the project config's `[secrets.commands]` programs and project `[[redact.allow]]` exceptions, storing a hash in the user config directory outside the repo. Any change requires running it again; `SUZI_TRUST=1` opts in for CI. MCP cannot approve. If a config is not trusted, ask the human to run it before running requests.

## skill

- `suzi skill` writes this skill to `.claude/skills/suzi/`: `SKILL.md` and `references/*.md`. It overwrites stale copies and refuses to follow symlinks.
- `suzi skill --stdout` prints the core. Add `--reference <name>` to print one reference.
- `suzi skill --check` compares every installed file with this binary: exit `0` identical, `1` missing or stale (stderr names the file and the fix), `2` usage or read error.
- `--check --harness <NAME>` (repeatable or comma-separated, aliases accepted) checks other harnesses' project paths. `--harness` requires `--check`.
- Run `suzi skill --check` in CI, or before relying on an installed skill.
- `suzi update` installs the latest suzi release and refreshes installed skills. It changes the user's machine: ask first. `suzi update --check [--json]` only reports (exit `1` when there is a newer release). `suzi update --skills` only refreshes skills, offline, and keeps edited ones.

## install

`suzi install [--harness <NAME>]... [--project|--global] [--skill] [--mcp]` installs the skill, the MCP server entry, or both.

- Harnesses: `claude`, `codex`, `opencode`, `omp`, `pi`, `cursor`, `gemini`, `copilot`, `cline`, `devin`.
- Aliases: `claude-code`, `codex-cli`, `open-code`, `gemini-cli`, `github-copilot`, `copilot-cli`, `windsurf`.
- Without `--harness` it prompts on a terminal. With it, the defaults are the current project and both components. `--global` targets the home directory.
- Existing JSON and TOML configs are merged and other servers kept. Malformed or non-object configs are left untouched and reported (exit `2`). OpenCode `.jsonc` may have comments and trailing commas.
- Copilot global paths honor a non-empty `COPILOT_HOME` (default `~/.copilot`).
- Cline MCP settings are global only: `~/.cline/data/settings/cline_mcp_settings.json`, or `CLINE_MCP_SETTINGS_PATH`.

## ui

`suzi ui [PATH] [--port <PORT>]` serves a local browser UI on `127.0.0.1` until stopped and prints a URL containing a fresh token. It is for humans; agents should use `suzi run --json` or MCP.

- **The UI has no mutation guard.** Dry-run before running mutating requests. Dependency warnings appear in the result.
- Port `0` picks an ephemeral port. Port or bind errors exit `2`. Keep the startup URL: `/` needs the token on reload too.
- The page filters by tag and text, runs or dry-runs one request or the filtered set, and has a With deps checkbox (off by default), an environment selector, plain variable overrides, record/replay, and a fail-on-4xx/5xx checkbox.
- Every route needs the token as an `X-Suzi-Token` header or `token` query parameter, otherwise `401`.
- `GET /api/requests` returns `[{file,index,name,method,url,tags}]` for the startup path only, plus `poll` for `@poll` requests. `GET /api/environments` returns `{"environments":[...]}`.
- `POST /api/run` needs `Content-Type: application/json` (else `415`) and returns the `suzi run --json` document. All body fields are optional:
  `{"dry_run":true,"with_deps":false,"tags":["smoke"],"request":["name"],"targets":[{"file":"api.http","index":1}],"env":"dev","fail_on_status":true,"vars":{"base":"http://localhost:4000"},"record":"fixtures"}`
- `vars` are plain values like `--var`, never secrets. `record` (or `replay`) must be a relative folder without `..` or symlinks. Recording overwrites earlier fixtures of the same requests.
- Each of `tags`, `request`, and `targets` matches any listed value; all groups present must match. Unknown fields are ignored.
- Bad bodies, targets, config, dependencies, or empty selections return `400` JSON without running anything.
- `Host` must be `127.0.0.1:<port>` or `localhost:<port>`, and any `Origin` must be the same over `http://`; otherwise `403`, before the token check. No `Origin` is fine.
- Errors are JSON: unknown routes `404`, wrong methods `405` with `Allow`. There are no CORS headers. Responses set `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`.
- Limits: 32 connections (then `503`), 5 seconds for request headers (then `408`), 30 seconds for body and response I/O.

## completions

`suzi completions <bash|zsh|fish|powershell|elvish>` prints a completion script. It writes no files; unknown shells exit `2`. Give the human the line for their shell:

- bash: `suzi completions bash > ~/.local/share/bash-completion/completions/suzi`, or `source <(suzi completions bash)` for the current shell.
- zsh: `suzi completions zsh > ~/.zfunc/_suzi`, with `~/.zfunc` in `fpath`.
- fish: `suzi completions fish > ~/.config/fish/completions/suzi.fish`.

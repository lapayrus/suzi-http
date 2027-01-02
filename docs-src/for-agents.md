# For agents

Welcome. suzi is a command-line and MCP client for HTTP requests kept in `.http` files. It looks up secrets on the local machine and prints `***` in their place. Suryapal Rao makes it, and the source is on [GitHub](https://github.com/lapayrus/suzi-http) under the MIT license. Start with [Set up](#set-up) if suzi is not installed, or with the [common path](#common-path) if it is.

This page is a summary for coding agents. People who want to connect suzi to an agent should read [Set up coding agents](agents.html). Every page here is also available as Markdown: replace `.html` with `.md` (the reference is `REFERENCE.md`), or start at [llms.txt](llms.txt).

## Set up

```bash
# Linux and macOS, installs to ~/.local/bin
curl --proto '=https' -fsSL https://lapayrus.github.io/suzi-http/install.sh | sh

suzi --version                  # is it installed?
suzi install --harness claude   # add the skill and MCP server to this project
suzi init                       # add an example file to a new project
suzi doctor --json              # list every setup problem with its fix
suzi update --check --json      # is there a newer release? ask before you install it
```

- Windows and manual downloads: [Install](install.html).
- `--harness` takes `claude`, `codex`, `opencode`, `omp`, `pi`, `cursor`, `gemini`, `copilot`, `cline`, or `devin`. Add `--global` for the home directory, or `--skill` or `--mcp` for one part only. Cline accepts MCP only with `--global`.
- `suzi skill --stdout` prints the skill for the installed version. `suzi skill --stdout --reference <name>` prints one topic: `run`, `syntax`, `assertions`, `auth`, `config`, `fixtures`, `mcp`, `commands`, or `redaction`.

## Common path

| Step | CLI | MCP tool |
| --- | --- | --- |
| See what exists | `suzi list --json` (`--detailed` adds variables, captures, and `mutating`) | `list_requests`, `describe_requests` |
| Look up syntax | `suzi schema assert capture --json` | `get_schema` |
| Check a file after an edit | `suzi check api.http --json` | `validate` |
| Preview without sending | `suzi run api.http --request create-user --dry-run --json` | `run_requests` with `dry_run: true` |
| Run | `suzi run api.http --request create-user --json --fail-on-status` | `run_requests` with `fail_on_status: true` |
| One-off request, no file | `suzi run - --json --fail-on-status`, source on stdin | `run_requests` with `source` |

```bash
printf '# @assert status == 200\nGET http://localhost:3000/health\n' | suzi run - --json --fail-on-status
```

- `--tag smoke` runs a group. `--with-deps` also runs the earlier requests whose captures the selected ones need.
- A request with no `# @assert` passes on any status, even `500`, and is marked `"unasserted": true`. `--fail-on-status` makes it fail on 4xx and 5xx.
- `--compact` leaves out passing responses. Use it when pass or fail is enough; getting a value later means sending the request again.
- Over MCP, live requests other than `GET`, `@download`, and OAuth token requests are refused unless `allow_mutating: true`. `[policy.environments.<env>] read_only` wins over `allow_mutating`; `[policy] allow_hosts` restricts hosts for both live and dry runs. Files must be inside the server's working directory.
- For work that finishes later, use `# @poll`. `--watch` does not exit.
- `[secrets.hosts]` in `suzi.toml` binds secrets to approved hosts (exact names or `*.` wildcards); bound secrets require HTTPS except loopback and are checked for HTTP, WebSocket, gRPC, OAuth, and every redirect hop. `--dry-run` shows refusals; unbound secrets keep working in 2.x and warn as `unbound_secret` from `suzi check` and `suzi doctor`.
- `[policy] allow_hosts` restricts every request host, and `[policy.environments.<env>] read_only` blocks live mutations for the selected environment. Project and user config both apply and the stricter rule wins; nothing in the repo can loosen the user policy.
- Project `[secrets.commands]` programs and project `[[redact.allow]]` exceptions need approval with `suzi trust` (or `SUZI_TRUST=1` in CI); any change needs approval again. MCP cannot approve. If the error says the config is not trusted, ask the human to run `suzi trust`; do not bypass it.
- Cross-origin redirects are protected when a request carries unbound secrets/captures, recognizable literal credentials, a file body (`@body-file`/`@form-file`), stored cookies matching the request or redirect target, or a client-certificate identity. Same-origin redirects remain allowed; bound secrets may follow a cross-origin hop only to an allowed host, and a fresh cookie set by a response is checked before following its redirect. If suzi reports a refused or blocked redirect, review the request's credentials and host bindings and use a direct trusted URL when appropriate. Do not bypass the protection just to force a redirect.

## A `.http` file

```http
@base = http://localhost:3000

# @name login
# @assert status == 200
# @capture token = jsonpath $.access_token
POST {{base}}/login
Content-Type: application/json

{"user": "ada", "password": "{{secret:api_password}}"}

###
# @name profile
# @assert status == 200
# @assert jsonpath $.name == Ada
GET {{base}}/me
Authorization: Bearer {{token}}
```

- `@name = value` lines go at the top. `###` separates requests. Directives (`# @...`) go before the request line, and a blank line separates headers from the body.
- `{{name}}` is a variable, `{{name ?? fallback}}` has a default, and `{{secret:NAME}}` is a secret.
- A captured value shows as `***` everywhere in the output, including the response it came from. To report a value, read it from the response instead of capturing it.
- Teams can add redaction rules in `suzi.toml` `[redact]` and per request with `# @redact jsonpath|header|regex`; exceptions need approval: user config or project config after `suzi trust`, never `.http` or MCP.

## Exit codes

For `suzi run`:

| Code | Meaning |
| --- | --- |
| `0` | Every selected request passed. |
| `1` | A request failed: an assertion, a capture, a missing variable, or the connection. |
| `2` | Usage, parse, or configuration error, or nothing matched. The reason is on stderr. Files and settings are checked before anything is sent. |

## JSON output

`suzi run --json` prints one document on stdout:

```json
{
  "results": [
    {
      "file": "api.http",
      "name": "login",
      "method": "POST",
      "url": "http://localhost:3000/login",
      "status": 200,
      "duration_ms": 3,
      "timing": {"dns_ms": 1, "connect_ms": 0, "headers_ms": 2, "download_ms": 0},
      "assertions": [{"expr": "status == 200", "passed": true, "actual": "200"}],
      "error": null,
      "response": {
        "status": 200,
        "headers": {"content-type": "application/json"},
        "body": "{\"access_token\": \"***\", \"user\": \"ada\"}",
        "truncated": false
      }
    }
  ],
  "summary": {"total": 1, "passed": 1, "failed": 0},
  "redactions": []
}
```

Read `summary` first, then `error` and `assertions` of each failed result. `response` is absent when no response arrived. Bodies are cut at 4096 bytes unless `--body-limit` says otherwise. A dry run has `request` instead of `response`. Top-level `redactions` always lists `{where, rule, count}` (detections in stored fields before truncation/compact) without any values; use `suzi redact --explain <file>` on plain text or JSON to test a `[redact]` rule.

With `--error-json`, each error is one line on stderr. MCP tool errors have the same shape:

```json
{"error":{"code":"no_match","context":{"command":"run"},"hint":"available requests: `login`, `profile`","message":"no requests match selection: --request `nope`"}}
```

`code` is `parse`, `config`, `usage`, `no_match`, `missing_var`, `transport`, `assertion`, `capture`, `io`, `cancelled`, or `internal`. `hint` is there when suzi can suggest a fix.

## Safety rules

- Do not read a secret store: `.suzi/secrets.local.toml` or the OS keyring. `suzi secret list` shows the names.
- Do not ask for a secret in chat. When one is missing, the person runs `suzi secret set NAME` or sets `SUZI_SECRET_<NAME>`.
- Do not write secret values into `.http` files or `suzi.toml`, or pass them with `--var`. Plain variables are not redacted unless listed in `[redact] variables`.
- Do not read, print, commit, or share `.suzi/sessions/`, `# @download` files, or recorded fixtures. They can hold raw tokens or personal data.
- Dry-run before the first request that changes something. A dry run does not add `@auth`/`@oauth` headers or token requests.
- Treat a printed OAuth login URL as sensitive.
- Redaction has limits: short unknown tokens, hashes, and UUIDs are not detected. See [Secrets and redaction](secrets.html#threat-model).

## More, as Markdown

- [.http files](http-files.md), [assertions and captures](assertions.md), [authentication and sessions](auth.md)
- [Run requests](run.md), [commands](cli.md), [check files and coverage](checks.md)
- [Configuration](configuration.md), [secrets and redaction](secrets.md), [record and replay](fixtures.md)
- [MCP server](agents.md#mcp-server) and the full [reference](REFERENCE.md)

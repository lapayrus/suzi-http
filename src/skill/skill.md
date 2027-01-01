---
name: suzi
description: Run, author, and debug .http API requests with suzi, keeping secrets redacted from output and agent context.
---

# suzi agent skill

`suzi` is a single-binary HTTP client. Requests are plain `.http` files committed in the repository: edit them like code, and humans review the diff. Files name secrets; suzi resolves them locally at run time and redacts them from everything it prints.

## Common path

1. **Find what exists:** `suzi list --json` (add `--detailed` for variables, captures, and `mutating`). It sends nothing. Exit `2` with `no .http files found` means the project has none yet: use step 3, or `suzi init` for an example file.
2. **Check syntax before writing it:** `suzi schema --json` is the exact directive and `suzi.toml` contract for this binary; `suzi schema assert capture --json` prints only the directives you name. Do not guess directives. After writing or editing a file, run `suzi check <path> --json` and fix everything it lists.
3. **One-off request:** pipe source to `suzi run -` instead of creating a throwaway file:
   ```bash
   printf '# @assert status == 200\nGET http://localhost:3000/health\n' | suzi run - --json --fail-on-status
   ```
4. **Dry-run first when it mutates:** `suzi run api.http --request create-user --dry-run --json`. A variable that an earlier request captures is reported as missing, naming that request: only a live run has its value.
5. **Run it:** `suzi run api.http --request create-user --json --fail-on-status`. Use `--tag smoke` for a group, and `--with-deps` to also run the requests whose captures it needs.
6. **Read the result:** exit `0` all passed, `1` a request failed, `2` usage, parse, or config error (read stderr before retrying; `suzi doctor --json` lists every setup problem and its fix). In the JSON, check `summary`, then each result's `error` and `assertions`. Read values you need from `response.body`.

**`--compact`** (MCP `compact: true`) omits passing responses and keeps failures whole. Add it only when pass or fail is all you need, such as for a whole suite. If you may need a value from a response, leave it off the first time: getting the value later means sending the request again, which repeats its effects.

Top-level `redactions` in JSON lists `{where, rule, count}` for hidden output, never values. To test a `[redact]` rule on sample text or JSON, run `suzi redact --explain <file>` (it sends nothing).

**Capture only what a later request needs.** suzi replaces a captured value with `***` everywhere in the output, including the response it came from. To report a value to the human, do not capture it: read it from the response.

With the MCP server, use `list_requests`, `describe_requests`, `get_schema`, `validate`, and `run_requests` (the last two take one-off `.http` text as `source`).

## Core rules

- **ALWAYS pass `--json` when parsing results.** It prints exactly one JSON document on stdout.
- **ALWAYS pass `--fail-on-status`** (MCP `fail_on_status: true`). Without it, a request with no `# @assert` passes on any status, even `500`, and is marked `"unasserted": true`: nothing was checked. Requests with assertions are judged only by them.
- **Prefer `--dry-run` before the first mutating (non-GET) request in a session.** It resolves variables and prints the request without sending; with `--json`, check `request.headers` and `request.body` in each result. Missing variables still fail. It does not add `@auth`/`@oauth` headers.
- **Do not add features outside the `.http` grammar.** Requests, directives, variables, asserts, and captures are the whole model.
- Wait for async work with `# @poll`, not sleeps or re-run loops. Never use `--watch`; it does not exit.
- `[secrets.hosts]` binds secrets to hosts (HTTPS except loopback; checked for HTTP/WebSocket/gRPC/OAuth and redirects; `--dry-run` shows refusals; unbound warn in `check`/`doctor`). `[policy] allow_hosts` and read_only environments apply from project and user config (stricter wins); read-only blocks live mutations, even with MCP `allow_mutating`, not `--dry-run`.
- Cross-origin redirects are protected for unbound secrets/captures, literal credentials, file bodies, applicable stored cookies, and client-certificate identities.
- Same-origin redirects are allowed; bound secrets may follow an allowed cross-origin hop, and fresh response cookies are checked before following a redirect.
- If refused or blocked, review secrets, host bindings, captures, sessions, and certificate settings; do not bypass the protection.

## Secret safety

- **NEVER read a secret store:** not `.suzi/secrets.local.toml`, not the OS keyring.
- **Never ask the human to paste a secret into the chat.** If one is missing, run `suzi secret set NAME` interactively and let the human enter the value, or ask them to set `SUZI_SECRET_<NAME>` in the environment.
- **Never write secret values** into `.http` files or `suzi.toml`, or pass them with `--var`. Reference them as `{{secret:NAME}}`. Plain variables are not redacted unless listed in `[redact] variables`.
- **Never read, print, commit, or share** `.suzi/sessions/**` (raw tokens and cookies), `# @download` output, recorded fixtures (they can hold personal data; with `--record-raw`, secrets), or client key files.
- Treat a printed OAuth authorization URL as sensitive; do not copy or share it.
- Redaction limits: low-entropy values, hashes, UUIDs are not scanned. Exceptions need approval (`suzi trust` for project config, never MCP); `[secrets.commands]` and project `[[redact.allow]]` need `suzi trust` or `SUZI_TRUST=1` (CI), again after changes. Ask the human if untrusted. See [redaction](references/redaction.md).

## `.http` essentials

```http
@base = http://localhost:3000
# @name login
# @tag smoke
# @assert status == 200
# @capture token = jsonpath $.access_token
POST {{base}}/auth/login
Content-Type: application/json

{"user": "me", "password": "{{secret:API_PASSWORD}}"}

###
# @name get-users
# @assert status == 200
# @assert jsonpath $.data[0].id exists
GET {{base}}/api/users
Authorization: Bearer {{token}}
```

- `@name = value` file variables go at the very top. `###` separates requests. Directives (`# @...`) go before the request line; a blank line separates headers from the body.
- `{{name}}` is a plain variable, `{{name ?? fallback}}` has a default, `{{secret:NAME}}` is a secret. Built-ins: `{{$uuid}}`, `{{$timestamp}}`, `{{$isoTimestamp}}`, `{{$randomInt 1 10}}`.
- Assert: `status`, `header <name>`, `jsonpath <expr>`, `body`, `duration`, `schema`, or `@snapshot` for the whole response. Capture: `status`, `header <name>`, `jsonpath <expr>`, `body regex <pattern>`.
- Per request: `@name`, `@tag`, `@timeout`, `@redirects`, `@retry`, `@poll`, `@auth`, `@oauth`, `@graphql`, `@body-file`, `@form-field`, `@form-file`, `@stream`, `@download`, `@redact jsonpath|header|regex`.
- Login cookies are kept for later requests in the same run. Do not add a `Cookie` header.

## References

Open one only when the task needs it. If the file is not next to this skill, run `suzi skill --stdout --reference <name>`.

| Name | Open it for |
|---|---|
| [run](references/run.md) | `suzi run` flags, selection, `--data` rows, dependencies, parallel runs, JSON shape, JUnit, error codes |
| [syntax](references/syntax.md) | File grammar, variables, retry/poll, GraphQL, file and form bodies, streaming, WebSocket, gRPC, downloads |
| [assertions](references/assertions.md) | Every `@assert` and `@capture` form and what its `actual` means, `@snapshot` |
| [auth](references/auth.md) | `@auth basic`, all `@oauth` flows, token refresh, cookies |
| [config](references/config.md) | `suzi.toml`, environments, env files, precedence, secret backends, sessions, TLS certificates |
| [fixtures](references/fixtures.md) | `--record`, `--replay`, `suzi mock` |
| [mcp](references/mcp.md) | MCP tools, arguments, mutation guard, path confinement |
| [commands](references/commands.md) | `init`, `doctor`, `import`, `export`, `list`, `check`, `schema`, `secret`, `session`, `env`, `config`, `skill`, `install`, `ui`, `completions` |
| [redaction](references/redaction.md) | What is redacted, response scanning, and the limits |

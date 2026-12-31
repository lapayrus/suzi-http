# Import and export

Bring existing requests into `.http` files, or hand one to someone who does not use suzi. Neither direction copies a secret.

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
- **Plain variables:** values from the `.http` file, the `--env` environment in `suzi.toml`, or a `??` fallback are copied, unless the variable is listed in `[redact] variables`. Captured values and values from the process or an env file stay `${NAME}`. Precedence is that of `suzi run --request`.
- **Literal credentials:** what `suzi import` would replace, such as an `Authorization` header or a JSON `password`, becomes a variable too, with a warning. So does what a dry run hides, such as `Bearer <token>` in any header or body, and a variable with a name such as `token`. Configured `[redact]` rules (`keys`, `headers`, `packs`, regex rules) and per-request `# @redact` rules apply too.
- **Transforms and built-ins:** `base64`, `urlencode`, and `json` of a variable, `$uuid`, and the timestamps are computed in the shell with `base64`, `od`, `awk`, `tr`, and `date`. `$randomInt` is generated once, with a warning.
- **Not exported:** `@oauth` (the command expects an access token in a variable), `@assert`, `@snapshot`, `@capture`, `@retry`, `@poll`, `@download`, and sessions. Each prints a `warning: ...` line on stderr.
- **Differences:** curl adds its own `User-Agent`, and a `Content-Type` to each `@form-file` part. It repeats methods such as `PUT` after a `303` redirect, where suzi switches to `GET`; the last two print a warning. It follows more than suzi's 10 redirects unless `# @redirects` is set, and has no 30-second default timeout.

File paths are relative to the current directory. Exit `0` on success; `2` when no request or several requests have the name, or the request cannot be exported.

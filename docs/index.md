# HTTP requests as code. Secrets stay secrets.

suzi is a single-binary HTTP client for `.http` files in your repository. You and your coding agents run the same requests. Secrets are looked up on your machine and hidden in everything suzi prints.

```bash
curl --proto '=https' -fsSL https://lapayrus.github.io/suzi-http/install.sh | sh
```

For Linux and macOS. [Windows and other ways to install](install.md)

[**For developers**](quickstart.md)
Write a request, store a secret, and run it in a few minutes.

[**For agents**](for-agents.md)
Commands, exit codes, JSON, and safety rules on one short page.

api.http

```http
@base = http://localhost:3000

### login
# @assert status == 200
# @capture token = jsonpath $.access_token
POST {{base}}/login
Content-Type: application/json

{"user": "ada", "password": "{{secret:api_password}}"}

### profile
# @assert status == 200
# @assert jsonpath $.name == Ada
GET {{base}}/me
Authorization: Bearer {{token}}
```

suzi run api.http --verbose

```text
PASS  login  200  2ms
  timing: dns 1ms, connect 0ms, headers 2ms, download 0ms
  status: 200
  content-length: 58
  content-type: application/json

  {"access_token": "***", "user": "ada"}
PASS  profile  200  1ms
  timing: dns 0ms, connect 0ms, headers 1ms, download 0ms
  status: 200
  content-length: 40
  content-type: application/json

  {"id": 1, "name": "Ada", "plan": "team"}
Summary: 2 passed, 0 failed, 2 total
```

The file names the password but does not contain it. The captured token goes into the second request and shows as `***` in the output.

## Explore the docs

### Start

- [Install](install.md): binaries for Linux, macOS, and Windows, checksums, and shell completions.
- [Quickstart](quickstart.md): from nothing to a tested request. [Start in a minute](quickstart.md#start-in-a-minute) runs offline.
- [How suzi works](overview.md): [why suzi](overview.md#why-suzi), [how it works](overview.md#how-it-works), [secrets and safety](overview.md#secrets-and-safety), [what you can do](overview.md#what-you-can-do), and [how suzi compares](overview.md#how-suzi-compares) with Postman and Bruno.

### Guides

- [.http files](http-files.md): variables, directives, GraphQL, uploads, streaming, and downloads.
- [Assertions and captures](assertions.md): check a response, and use part of it in the next request.
- [Authentication and sessions](auth.md): Basic auth, OAuth 2, and cookies.
- [Run requests](run.md): selection, flags, JSON output, and data files.
- [Secrets and redaction](secrets.md): where secrets are stored, what is hidden, and what is not.
- [Configuration](configuration.md): `suzi.toml`, environments, env files, and TLS.
- [Record and replay](fixtures.md): run the same checks offline, or serve recorded responses.
- [Check files and coverage](checks.md): find mistakes and untested operations before sending anything.
- [Import and export](import-export.md): OpenAPI, Postman, HAR, and curl.
- [Local UI](ui.md): browse and run requests in a page that only your machine can open.

### Agents

- [For agents](for-agents.md): the page an agent reads to use suzi.
- [Set up coding agents](agents.md): the guide for people who connect suzi to an agent.

### Look up

- [Commands](cli.md) and the full [reference](REFERENCE.md).

## Demo

[Download the 96-second demo (MP4)](demo.mp4)

Eight steps in 96 seconds, 2 MB, no sound. It loads when you press play.

Demo transcript

1. **Install:** run the install script. suzi is one small program.
2. **Write a request:** create `api.http` with a name, an `@assert status == 200` check, and `GET {{base}}/users`.
3. **Run it:** `suzi run api.http` sends the request and prints `PASS`.
4. **Catch a mistake:** a check for the wrong name fails and shows the actual value. Fix it and run again.
5. **Use a secret:** save a token with `suzi secret set api_token`, refer to it as `{{secret:api_token}}`, and see `***` in the output.
6. **Chain requests:** `@capture` takes the new user's ID, and the next request uses `{{id}}`.
7. **Ask your agent:** `suzi install --harness claude` connects a coding agent. It runs the same tests and never sees the token.
8. **Run it in CI:** the same command, with the token from the CI secrets.

## Project

suzi is MIT licensed and made by Suryapal Rao. See the [versions](versions.md), how to [contribute](contributing.md), or the [source](https://github.com/lapayrus/suzi-http), [releases](https://github.com/lapayrus/suzi-http/releases), and [issues](https://github.com/lapayrus/suzi-http/issues) on GitHub.

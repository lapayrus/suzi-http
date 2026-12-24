# Quickstart

This page takes you from an installed binary to a tested request with a secret in it. If you do not have suzi yet, [install it](install.html) first.

## Start in a minute

In a project folder, two commands reach a passing request, offline:

```bash
suzi init
suzi run example.http --replay example-fixtures
```

```text
PASS  health  200  0ms
Summary: 1 passed, 0 failed, 1 total
```

`suzi init` adds a small example and never overwrites a file. If something does not work, [`suzi doctor`](cli.html#suzi-doctor) lists every setup problem at once, with a fix for each.

## Write a request

Create `api.http` next to your code. This one logs in, keeps the token, and uses it in a second request:

```http
@base = http://localhost:3000

### login
# @assert status == 200
# @capture token = jsonpath $.access_token
POST {{base}}/login
Content-Type: application/json

{"user": "ada", "password": "{{secret:api_password}}"}

### profile
# @tag smoke
# @assert status == 200
# @assert jsonpath $.name == Ada
GET {{base}}/me
Authorization: Bearer {{token}}
```

- `@base` is a variable for the whole file.
- `###` starts a new request and names it.
- Lines that start with `# @` are directives: [assertions and captures](assertions.html), tags, [retries, and more](http-files.html#request-directives).

`suzi check api.http` reports every syntax error and likely mistake without sending anything.

## Store the secret

The file holds only the name `api_password`. Store the value on your machine:

```bash
suzi secret set api_password   # asks for the value without showing it
```

It goes into `.suzi/`, which suzi keeps out of git, or into your [OS keyring](secrets.html#keyring-backend). In CI, set the environment variable `SUZI_SECRET_API_PASSWORD` instead.

## Run it

Look at a request first; a dry run sends nothing:

```bash
suzi run api.http --request login --dry-run
```

```text
DRY-RUN  login
  POST http://localhost:3000/login
  Content-Type: application/json

  {"user": "ada", "password": "***"}
Summary: 1 passed, 0 failed, 1 total
```

Then run the file:

```bash
suzi run api.http
```

```text
PASS  login  200  2ms
PASS  profile  200  1ms
Summary: 2 passed, 0 failed, 2 total
```

The password and the captured token never appear in the output. Add `--verbose` to see each response.

## Everyday commands

```bash
suzi run .                            # every .http file below this folder
suzi run . --tag smoke                # only requests with this tag
suzi run api.http --request profile --with-deps   # also run the login it needs
suzi run api.http --env dev           # an environment from suzi.toml
suzi run . --junit report.xml         # a report for CI
suzi run . --json                     # one JSON document for scripts
```

The exit code is `0` when everything passed, `1` when a request failed, and `2` for a usage, parse, or configuration error.

In a monorepo, `--discover-config` uses the closest parent `suzi.toml` and stops at the nearest `.git` boundary. An explicit `--config` always wins.

## Connect a coding agent

```bash
suzi install
```

This adds the suzi skill, the MCP server, or both to the agents you choose. The agent can then run your requests and sees `***` where a secret was. See [Set up coding agents](agents.html).

## Already have requests somewhere else?

```bash
suzi import openapi spec.yaml --out requests
```

Suzi also [imports](import-export.html) Postman collections, HAR archives, and curl commands.

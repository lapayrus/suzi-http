# Check files and coverage

These commands find problems before anything is sent: `suzi check` reads your `.http` files, `suzi coverage` compares them with an OpenAPI document, and `suzi schema` prints the exact syntax. `suzi run --spec` adds response checks to a live run.

## suzi check

`suzi check [PATH|-] [--json] [--no-ignore]` reports every problem in the matching `.http` files at once, where `run` and `list` stop at the first parse error. It sends no requests and never opens the secret store. After an error it recovers at the next directive, header, or `###`. Exit `2` when there are errors, `0` when there are none; warnings do not change the exit code.

`--json` prints one document (MCP `validate` returns the same one):

```json
{
  "ok": false,
  "files": 1,
  "requests": 2,
  "errors": [
    {
      "code": "parse",
      "file": "api.http",
      "line": 3,
      "message": "malformed @timeout directive: `soon`",
      "expected": "# @timeout <secs>",
      "hint": "expected syntax: # @timeout <secs>"
    }
  ],
  "warnings": [
    {
      "code": "undefined_variable",
      "file": "api.http",
      "line": 9,
      "request": "get-user",
      "message": "variable `usr_id` is not defined by ..."
    }
  ]
}
```

- `ok` is `true` when `errors` is empty. `requests` counts requests with errors too.
- Error `code` is `parse`, `config` (a broken `suzi.toml` or `--data` file, or `@stream` combined with `@download`), or `io` (an unreadable `.http` file). `expected` is the syntax for a malformed line, otherwise `null`. `hint` suggests a fix, or is `null`.
- Warning `code` is one of:
  - `unasserted_request`: the request has no `# @assert` or `# @snapshot`.
  - `undefined_variable`: nothing defines a plain variable by the time a request uses it. File variables, captures from earlier requests, every `suzi.toml` environment, configured env files, the process environment, built-ins, and `??` defaults all count. Values you only pass with `--var`, `--env-file`, or `--config` are not known to `check`; columns of a `--data` file are when you pass it to `check` too. Each variable is reported once per file.
  - `unbound_secret`: a `{{secret:NAME}}` reference has no `[secrets.hosts]` entry in `suzi.toml`. Unbound secrets still work in 2.x; 3.0 will require binding. Reported once per file and secret.
  - `duplicate_name`: an earlier request in the same file has the same name.
  - `unreadable_env_file`: a configured env file could not be used, so undefined variables were not checked.
- `line` is `null` when a problem is not tied to a line; `request` is `null` for `unreadable_env_file`.
- Messages for malformed `@auth`, `@oauth`, and `@form-field` lines leave out the rejected text, which may hold credentials. `SUZI_SECRET_*` values from the process environment and configured env files are redacted.

With `--error-json`, each error is also written to stderr as an error envelope.

```bash
suzi check .
suzi check api.http --json | jq '.errors'
printf 'GET http://localhost:3000/health\n' | suzi check -
```

## suzi coverage

`suzi coverage --spec <FILE> [PATH|-] [--fail-under <PERCENT>] [--json] [--no-ignore]` reports which operations of an OpenAPI document (YAML or JSON; 3.x or Swagger 2.0) the matching `.http` files test. It sends nothing, resolves no secrets, and never fetches a remote `$ref`.

- An operation is `tested` when at least one request has its method and path. `untested` lists the others.
- `unmatched` lists requests that belong to no operation, with the reason. `unasserted` lists requests that match an operation but have no `# @assert` or `# @snapshot`; they still count as tested.
- Paths match with or without a base path from `servers` (or `basePath`), so `{{base}}/users`, `http://localhost:3000/users`, and `https://api.example.com/v1/users` can all be `/users`. The host, query, and fragment are ignored.
- File variables are replaced by their values. A segment with any other variable, such as `/users/{{id}}`, matches a path parameter but not a fixed segment.
- The most specific path wins, so `/users/me` is not counted for `/users/{id}`. As in OpenAPI, the path is chosen before the method.
- `--json` prints `{spec, summary: {operations, tested, untested, percent, requests, unmatched, unasserted}, tested: [{method, path, operation_id, requests: [{file, name}]}], untested: [same], unmatched: [{file, name, method, url, reason}], unasserted: [{file, name, method, path}], warnings: [string]}`. URLs omit the query, and secrets show as `***`.
- Exit codes: `0` when the report was made, whatever the coverage; `1` when less than `--fail-under <PERCENT>` (0 to 100) of the operations is tested; `2` for usage errors, unreadable or invalid files, and a document without operations.

```bash
suzi coverage --spec openapi.yaml
suzi coverage requests --spec openapi.yaml --fail-under 80
suzi coverage --spec openapi.yaml --json | jq '.untested'
```

## Response checks

`suzi run --spec <FILE>` checks each live or replayed response against an OpenAPI 3.x document. The operation is found as in `suzi coverage`, using the URL that was sent. Results are ordinary assertions named `spec <METHOD> <path> ...`, so they fail the run (exit `1`) and appear in every output like `# @assert`:

- `status`: the status is documented, exactly, as a range such as `2XX`, or by `default`.
- `<status> content type`: the `Content-Type` is documented for that status, exactly or by a wildcard. Skipped when the response documents no content.
- `<status> body`: a JSON body matches the schema. Failures name the path, such as `$.items[0].id: expected integer, got string`, and never the value.

What cannot be checked is never a passed assertion. It is listed in `warnings` (also in JUnit, as suite `<system-out>`) and does not fail the run:

- Requests that match no operation, operations without `responses`, streams, `@download` bodies, and bodies that are not JSON.
- Schemas with keywords suzi does not support, such as `propertyNames` or `unevaluatedProperties`, regular expressions it cannot run (lookaround), and external or unresolved `$ref`s. Mismatches found in the rest of the schema still fail.
- `format` is an annotation: the body can pass, and its `actual` and one warning say that `format` was not checked.

In OpenAPI 3.0, `nullable: true` allows `null` wherever it is written, also next to `$ref`, `allOf`, or `enum`. A missing `required` property is allowed when it is `writeOnly`. `# @poll` waits only for `# @assert` lines, and `--fail-on-status` still applies to requests without them. A result with any `spec` assertion is not marked `unasserted`.

## suzi schema

`suzi schema [DIRECTIVE]... [--json]` prints the supported `.http` directives and `suzi.toml` settings. `--json` emits one deterministic JSON document (`schema_version: 1`) with `http` directive entries (`name`, `syntax`, `repeatable`, `description`) and `config.tables`/settings (`name`, `type`, `default`, `description`). Use it to validate authoring tools and agents without scraping the docs; the JSON contract is stable for snapshot tests. Without `--json`, the same schema prints as human-readable text. Directive names, such as `suzi schema assert capture --json`, limit it to those directives and leave out `config`; an unknown name is a usage error (exit `2`).

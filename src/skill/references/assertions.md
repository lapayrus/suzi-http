# Assertions and captures

A failed assertion or capture fails the request (exit `1`) and appears in human, JSON, and JUnit output with redaction applied.

## Assertions

Each form is followed by the `actual` it reports.

- `# @assert status == <int>` (or `!=`, `<`, `<=`, `>`, `>=`): the status.
- `# @assert status == 2xx` (or `!=`; `1xx` to `5xx`): the status.
- `# @assert jsonpath <expr> == <literal>` (or `!=`, `contains`): the value.
- `# @assert jsonpath <expr> > <number>` (or `>=`, `<`, `<=`): the number, or `not a number (<type>)`.
- `# @assert jsonpath <expr> length == <int>` (or `!=`, `<`, `<=`, `>`, `>=`): the length, or `no length (<type>)`.
- `# @assert jsonpath <expr> matches <regex>`: `"match"` or `"no match"`.
- `# @assert jsonpath <expr> exists`: `"present"`.
- `# @assert jsonpath <expr> type <type>`: the type name.
- `# @assert header <name> == <literal>` (or `!=`, `contains`): the value.
- `# @assert header <name> matches <regex>`: `"match"` or `"no match"`, never the value.
- `# @assert body contains <literal>`: `"match"` or `"no match"`, never the body.
- `# @assert body matches <regex>`: `"match"` or `"no match"`, never the body.
- `# @assert duration < <ms>` (or `<=`, `>`, `>=`): `<N>ms`, from `duration_ms`. The threshold is a non-negative integer.
- `# @assert schema <file-or-inline-json>`: `"valid"` or the path errors.

A path or header that is not there gives `"<missing>"`. A `jsonpath` or `schema` assertion on a non-JSON body gives `"not JSON"`.

- A literal is the rest of the line, trimmed, with one surrounding pair of double quotes removed.
- A value can use `{{name}}`, `{{secret:NAME}}`, defaults, and built-ins: `status == {{expected}}`. Not in JSONPaths, header names, `matches`, `type`, or `schema`.
  - It resolves before the request is sent. An undefined variable, or a value that is not a number or status where one is needed, fails the request unsent.
  - It cannot use a capture of the same request. For literal `{{name}}` text, use a file variable: `@raw = {{name}}`, then `== {{raw}}`.
- `<`, `<=`, `>`, `>=` compare numerically and need a JSON number: the string `"10"` fails. `==` and `!=` compare text, so `1.0` is not `1`.
- `length` counts array items, string characters, or object keys. Its operand is a non-negative integer.
- A JSONPath may contain spaces and operators inside `[...]`: `jsonpath $.items[?(@.price > 10)].qty >= 1`. Only the first match is checked.
- `exists` passes for any JSON value, including `null`. Types are `string`, `number`, `boolean`, `array`, `object`, `null`.
- `matches` on jsonpath tests strings raw, numbers and booleans as JSON text, and arrays and objects as compact JSON.
- Header names are case-insensitive; duplicate headers are joined with `, `.
- Only `jsonpath` and `schema` need a JSON response.
- Regexes compile at parse time. An invalid one is a parse error (`file:line`, exit `2`).

## JSON Schema

- The argument is inline JSON when it starts with `{` or `[`, or is exactly `true` or `false`. Otherwise it is a path.
- A path is relative to the `.http` file's directory, cannot leave it, and must be a regular file of at most 1 MiB.
- Failures list up to eight paths joined by `; `, such as `$.user.id`, `$["key"]`, or `$.items[0]`, never the values.
- Supported: boolean schemas, `type` (including `integer` and arrays of types), `enum`, `const`, `allOf`/`anyOf`/`oneOf`/`not`, `if`/`then`/`else`.
- Objects: `properties`, `patternProperties`, `required`, `additionalProperties`, `minProperties`/`maxProperties`.
- Arrays: `items`/`prefixItems`/`additionalItems`, `minItems`/`maxItems`/`uniqueItems`/`contains`.
- Strings and numbers: length, `pattern`, numeric bounds, `multipleOf`.
- Local `$ref` (`#` or `#/...`) works. A remote or unresolved `$ref`, or a malformed schema, is a parse error. Other keywords are ignored.

## Snapshots

`# @snapshot [ignore <jsonpath>...]` compares status and body with a redacted copy in `<file>.http.snapshots/<request>.json` (`<request>@row-<N>.json` with `--data`). `actual` is `"match"` or up to 20 redacted differences by JSON path or line.

- Only `suzi run ... --update-snapshots` writes the copy. A missing one fails the request. **Check that a changed response is intended before updating**, and update only the requests you mean with `--request`.
- Without an `@assert`, an update saves any response; add `--fail-on-status`. A response that fails another check is never saved.
- JSON key order does not matter; array order does. Headers are not compared.
- Ignored values may change, but the fields must exist. Use this for ids and timestamps.
- Secrets and captured values are saved as `***` or `<redacted number>`. They may change between runs, but not their type.
- The request needs a unique name. It cannot combine with `@download` or inline source. Binary bodies and bodies over 1 MiB fail.
- Snapshots are meant to be committed. Look for undetected secrets first: see [redaction](redaction.md#limits).

## Captures

Captured values are available as `{{ident}}` to later requests in the run and show as `***` in all output, including the response they came from. Capture only what a later request needs; read other values from the response.

- `# @capture <ident> = status`: the status code as text. No JSON needed.
- `# @capture <ident> = header <name>`: case-insensitive; duplicates joined with `, `.
- `# @capture <ident> = jsonpath <expr>`: the first match. Strings are raw, numbers and booleans are JSON text, arrays and objects are compact JSON.
- `# @capture <ident> = body regex <pattern>`: group 1 if the pattern has groups, otherwise the whole match. A group 1 that did not take part is an error.

A capture with no match sets the request's `error` and stops its later captures; earlier ones are kept. The body is never echoed.

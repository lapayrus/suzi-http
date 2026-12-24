# Assertions and captures

An assertion says what a response must look like. A capture keeps part of a response for a later request. Both are comment lines above the request in the [`.http` file](http-files.html).

## Assertions

Assertions run in order against each response. A failed assertion marks the request failed (exit `1`) and appears in human, JSON, and JUnit output. Literals are the trimmed rest of the line, with one surrounding pair of double quotes stripped if present.

| Form | Behavior |
| --- | --- |
| `# @assert status <op> <int>` | Compares the HTTP status. `<op>` is `==`, `!=`, `<`, `<=`, `>`, or `>=`. Works on non-JSON responses. |
| `# @assert status == 2xx` / `!=` | Checks the status class, `1xx` to `5xx`. Actual is the status. |
| `# @assert jsonpath <expr> == <literal>` / `!=` / `contains` | Compares the first JSONPath match. Strings are compared raw; numbers/booleans use JSON text; arrays/objects compact JSON. Missing path fails with actual `"<missing>"`; non-JSON fails with `"not JSON"`. |
| `# @assert jsonpath <expr> <op> <number>` | With `<`, `<=`, `>`, or `>=`, compares the first match numerically. Any other JSON type, including a numeric string, fails with `not a number (<type>)`. Integers up to 64 bits compare exactly, other numbers as doubles. |
| `# @assert jsonpath <expr> length <op> <int>` | Compares the number of array items, string characters, or object keys. `<op>` is `==`, `!=`, `<`, `<=`, `>`, or `>=`. Actual is the length, or `no length (<type>)` for other types. |
| `# @assert jsonpath <expr> matches <regex>` | Regex match against the same scalar rendering. Actual is `"match"` or `"no match"`; regex compiles at parse time. |
| `# @assert jsonpath <expr> exists` | Passes when the JSONPath matches a value (including `null`). Actual is `"present"`, `"<missing>"`, or `"not JSON"`. |
| `# @assert jsonpath <expr> type <type>` | Checks the matched JSON value's type: `string`, `number`, `boolean`, `array`, `object`, or `null`. Actual is the matched type name, `"<missing>"`, or `"not JSON"`. |
| `# @assert schema <file-or-inline-json>` | Validates the JSON response against a JSON Schema. Actual is `"valid"` or up to eight `; `-joined path errors (never instance values); non-JSON actual is `"not JSON"`. |
| `# @assert header <name> == <literal>` / `!=` / `contains` | Case-insensitive header lookup; duplicates joined with `, `. Missing header fails with `"<missing>"`. Does not require JSON. |
| `# @assert header <name> matches <regex>` | Matches the full header value case-insensitively. Actual is `"match"`/`"no match"`, never the header value. |
| `# @assert body contains <literal>` | Substring match against the body. Actual is `"match"`/`"no match"`, never echoes the body. |
| `# @assert body matches <regex>` | Regex match against the body. Actual is `"match"`/`"no match"`, never echoes the body. |
| `# @assert duration <op> <ms>` | Compares reported `duration_ms` with a non-negative integer threshold. `<op>` is `<`, `<=`, `>`, or `>=`. Actual is `<N>ms`. |

A JSONPath may contain spaces and operators inside `[...]`, such as `# @assert jsonpath $.items[?(@.price > 10)].qty >= 1`.

An invalid regex in `body`, `jsonpath`, or `header` `matches` is a parse error (`file:line`, exit `2`).

### Variables in assertions

The value on the right of an `@assert` can use `{{...}}` templates, with the same [precedence](http-files.html#plain-variable-precedence), defaults, and built-ins as the request:

```http
# @assert status == {{expected}}
# @assert jsonpath $.id == {{user_id}}
# @assert jsonpath $.items length >= {{min ?? 1}}
```

- This works for `status`, `duration`, `body contains`, `header` and `jsonpath` with `==`, `!=`, or `contains`, and `jsonpath` with `<`, `<=`, `>`, `>=`, or `length`. JSONPaths, header names, `matches`, `type`, `schema`, and `@snapshot` stay literal.
- Values are resolved once, before the request is sent, so they cannot use what the same request captures. An undefined variable fails the request without sending it. So does a value that is not a number, status, or class (such as `2xx`) where one is needed; the error does not show the value.
- Results show the expression as written. A failure also shows the resolved value: `(actual: Bob, expected: Alice)`, and `expected` in JSON. Secrets and captures used in it are redacted everywhere. `expected` is left out when the value looks like a credential by the response scanning rules, such as one compared with `$.token`.
- Text is compared exactly as resolved: quotes in a variable are part of its value, and `contains` with an empty value always passes.
- To compare with literal `{{name}}` text, put it in a file variable, which is never expanded: `@raw = {{name}}`, then `== {{raw}}`.

### JSON Schema assertions

`# @assert schema <spec>` accepts inline JSON when `<spec>` starts with `{` or `[` or is exactly `true`/`false`; otherwise `<spec>` is a file path relative to the `.http` file's directory. Schema files are confined to that directory, must be regular files up to 1 MiB, and are parsed and shape-checked at parse time (errors exit `2` before any request is sent). Validation error paths use `$.key`, `$["special-key"]`, and `$.items[0]` notation and never include response values; the run's known-value redaction applies to the paths shown in assertion results.

Supported JSON Schema keywords: boolean schemas; `type` (including `integer` and type arrays); `enum`; `const`; `properties`; `patternProperties`; `required`; `additionalProperties`; `items` (schema or tuple), `prefixItems`, `additionalItems`; `minItems`; `maxItems`; `uniqueItems`; `contains`; `minLength`; `maxLength`; `pattern`; `minimum`; `maximum`; `exclusiveMinimum`; `exclusiveMaximum`; `multipleOf`; `minProperties`; `maxProperties`; `allOf`; `anyOf`; `oneOf`; `not`; `if`/`then`/`else`; and local `$ref` pointers (`#` or `#/...` into `$defs`/`definitions`). Other vocabulary keywords are ignored; remote or unresolved `$ref` values are parse errors. Validation depth is capped at 64 and each assertion reports at most eight errors.

## Snapshots

`# @snapshot` compares the whole response with a copy saved earlier, instead of one assertion per field:

```http
# @name get-user
# @snapshot ignore $.updated_at $.items[*].id
GET {{base}}/users/1
```

```bash
suzi run api.http --update-snapshots  # save the current responses; review and commit the files
suzi run api.http                     # compare; a difference fails the request
```

```text
FAIL  get-user  200  12ms
  snapshot (actual: 2 differences from `api.http.snapshots/get-user.json`:
    ~ $.name: "Ada" -> "Bob"
    - $.role: "admin")
```

- **Files:** `<file>.http.snapshots/<request>.json`, next to the `.http` file. A name that is not all lowercase letters, digits, `.`, `_`, and `-` gets a readable form plus a short hash. A [`--data`](run.html#data-driven-runs) run uses `<request>@row-<N>.json`. Two `@snapshot` requests with the same name in one file are a parse error. Give the request a `# @name`: default names change when requests move. Files of removed or renamed requests are not deleted.
- **Updates:** only `--update-snapshots` (MCP `update_snapshots`, which needs `allow_mutating=true`) writes files; add `--request` to limit it. A missing or invalid snapshot fails a normal run. Each written file is listed as a warning. A response that fails another check is not saved. Without other assertions any response is saved, so add `--fail-on-status` to refuse 4xx and 5xx. It cannot combine with `--dry-run`, and works with `--replay`.
- **Compared:** the status and the body, not headers or timing. JSON is compared by structure: key order and formatting do not matter, array order does. Other text is compared exactly and shown by line. Binary bodies and bodies or snapshots over 1 MiB fail the assertion.
- **Ignored paths:** everything after `ignore` is a list of JSONPaths, applied to every match. The value and its type may change, but the field must still exist. They have no effect on a body that is not JSON.
- **Redaction:** known secrets, captured values, and detected credentials are saved as `***`, or as `<redacted number>` and similar when they are not strings. Such a value may differ in the next run, but it must be there, not empty, and of the same type. Capturing a very short value such as `1` hides every number that contains it. If a captured value covers several JSON fields, the snapshot is refused. Diffs are redacted, and limited to 20 lines. [Undetected secrets](secrets.html#limits-and-raw-artifacts) are saved as they are, so review new files before committing.
- **Output:** a snapshot is one more assertion, `snapshot`, in every output format. `actual` is `match` or the differences; after an update it is `created`, `updated`, or `unchanged`.
- **Other directives:** `# @poll` waits only for `# @assert`; the last response is compared. A `# @stream` body is compared as text. `# @download` cannot be combined (parse error), and inline source (stdin or MCP `source`) fails the assertion because it has no file to keep a snapshot next to. Symlinked snapshot files and folders are refused.

## Captures

Captures store values in a run-scoped map for use as `{{name}}` in later requests. A capture failure marks the request failed with an `error`, stops later captures while keeping earlier captures, and never echoes the response body.

| Form | Captures |
| --- | --- |
| `# @capture <ident> = status` | Response status code as decimal text. |
| `# @capture <ident> = body regex <pattern>` | First regex match; if the pattern has capture groups, group 1 is captured (a non-participating group 1 is an error), otherwise the full match. |
| `# @capture <ident> = jsonpath <expr>` | First match: strings raw, numbers/booleans JSON text, arrays/objects compact JSON. |
| `# @capture <ident> = header <name>` | Header value (case-insensitive, duplicates joined with `, `). Missing header is a capture error. |

Assertions still run when captures fail; failed assertions still allow captures to run.

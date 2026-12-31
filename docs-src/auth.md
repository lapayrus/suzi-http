# Authentication and sessions

Suzi can add Basic credentials, get and refresh OAuth 2 tokens, and keep login cookies. Credentials are named with `{{secret:NAME}}` and [hidden from the output](secrets.html).

## Basic auth

```http
# @auth basic user={{secret:api_user}} password={{secret:api_password}}
GET {{base}}/api/profile
```

`# @auth basic user=<template> password=<template>` requires both fields once; values support variables, secrets, captures, built-ins, defaults, and template transforms. On a live request, unless an explicit `Authorization` header already exists in any case spelling (which skips resolving the directive's values), suzi resolves both fields and adds `Authorization: Basic <base64(user:password)>` using standard padded Base64. Missing variables/secrets fail before any HTTP call, naming only the variable/secret and its environment hint, never a resolved value. Resolved user/password and the generated Basic token are known values redacted from every rendered field, including URLs, response headers/bodies, JSON, JUnit, dry-run, fixtures, and errors. `--dry-run` and `--replay` do not add the automatic `Authorization` header like `@oauth`; explicit headers are kept, missing auth secrets do not fail either mode, and `--dry-run` still resolves available `@auth` values for redaction. See [What fixtures hide](fixtures.html#what-fixtures-hide) for recorded fixtures.

## OAuth 2

Declare a grant before the request line. Options may appear in any order after the flow and token URL; values support `{{name}}` and `{{secret:NAME}}`. Unless the request already has an explicit `Authorization` header (case-insensitive), suzi adds `Authorization: Bearer <token>` and refreshes on expiry or a `401`.

| Grant | Required fields | Optional fields |
| --- | --- | --- |
| `client_credentials` | `client_id`, `client_secret` | `scope` |
| `refresh_token` | `client_id`, `refresh_token` | `client_secret`, `scope` |
| `authorization_code` | `client_id`, `code`, `redirect_uri` | `client_secret`, `code_verifier`, `scope` |
| `browser` | `authorize_url`, `client_id` | `client_secret`, `scope` |

Syntax examples:

```http
# @oauth client_credentials {{base}}/oauth/token client_id={{oauth_client}} client_secret={{secret:oauth_secret}} scope=api.read
GET {{base}}/api/profile

###
# @oauth refresh_token {{base}}/oauth/token client_id={{oauth_client}} refresh_token={{secret:oauth_refresh_token}} scope=offline_access
GET {{base}}/api/protected

###
# @oauth authorization_code {{base}}/oauth/token client_id={{oauth_client}} code={{auth_code}} redirect_uri=https://app.example/callback code_verifier={{secret:pkce_verifier}}
GET {{base}}/api/protected

###
# @oauth browser {{base}}/oauth/token authorize_url={{base}}/oauth/authorize client_id={{oauth_client}} scope=openid profile
GET {{base}}/api/profile
```

How it works:

- Token requests are `application/x-www-form-urlencoded` POSTs to `<token-url>` using the request's effective timeout, `--cacert`, and any configured client certificate/key identity. Token acquisition/refresh redirects always use the default limit of `10`, check `[secrets.hosts]` at every hop, and apply the same protected redirect policy: bound secrets may follow an allowed host, while requests carrying unbound secrets, captures, literal credentials, matching cookies, or a client-certificate identity stop at cross-origin redirects.
- A non-2xx response, transport error, invalid JSON, or missing/empty `access_token` fails the request (exit `1`). Token response bodies are never printed.
- Tokens are cached per run by resolved `(token-url, form body)`, so repeated matching requests make one token call; differing grant inputs make separate calls. With `--session`, entries persist across live runs.
- A numeric `expires_in` sets an absolute expiry 30 seconds early. Expired tokens are renewed in place; a target `401` triggers one refresh/retry when a refresh path exists. A retried `401` is returned normally for assertions; the intermediate response is not evaluated, captured, downloaded, scanned, or recorded.
- **Browser login (PKCE):** generates a 43-character URL-safe `code_verifier` from 32 random bytes, its S256 `code_challenge`, and a random `state`; binds a loopback listener on `127.0.0.1` at an ephemeral port; prints the authorization URL alone on stderr; opens the browser unless `--no-browser` is set. The callback listens only on `GET /callback` and validates `state`, duplicate params, and error fields. `--oauth-login-timeout <secs>` sets the callback wait timeout (default `300`; `0` or non-integer is exit `2`).
- **Browser URL safety:** the printed authorization URL deliberately carries `state`/`code_challenge` for manual login; existing known secrets in it are redacted, and `client_secret`, callback code, verifier, and tokens never appear elsewhere. Treat stderr authorisation URLs as sensitive in shared logs.
- **Explicit `Authorization`:** skips token acquisition, browser login/listener, and placeholder resolution for the `@oauth` directive.
- `--dry-run` and `--replay` skip token acquisition and browser flow (no listener, no URL, no automatic `Authorization` header; explicit headers are kept).
- Generated `code_verifier`, `state`, callback code, access/refresh tokens, client secrets, and grant inputs are known values and redacted from all output, headers, response bodies, and errors. Token response bodies never appear in output or errors.
- Unsupported flows, unknown/duplicate keys, missing/empty values, malformed URLs, or duplicate `@oauth` directives are parse errors.

For persisted sessions and cookie reuse across runs, see [Sessions](#sessions).

## Cookies and sessions

When a response sends `Set-Cookie`, suzi stores the cookie using standard matching and expiry rules for the rest of the run and sends it automatically to matching later requests; no explicit `Cookie` header is needed. Without a session, the jar is in-memory only and is not persisted across runs.

With `--session <NAME>` or `[defaults] session`, accepted cookies and OAuth token cache entries persist under `.suzi/sessions/<NAME>/` and are reused by later live runs. Session directories are `0700` and files `0600` on Unix; `.suzi/.gitignore` is updated to ignore `sessions/` and `session-locks/`. Concurrent live runs for the same session serialize load through save; runs on distinct sessions remain concurrent. Session files hold raw tokens and cookies — never commit, copy, or print them. See [Sessions](#sessions) for lifecycle and commands.

## Sessions

Live runs persist cookies and OAuth tokens only when you opt in with `--session <NAME>` or `[defaults] session` in `suzi.toml`. CLI `--session` overrides config. Names must match `[A-Za-z0-9_.-]+`; invalid names are config errors (exit `2`).

- State lives under `.suzi/sessions/<NAME>/`; directories are mode `0700` and files mode `0600` on Unix. `.suzi/.gitignore` is updated to ignore `sessions/` and `session-locks/`.
- Concurrent live runs for the same session serialize from lock acquisition through load, run, and save using a lock file under `.suzi/session-locks/<NAME>.lock` (directories mode `0700`, files mode `0600` on Unix). Runs on different session names do not block each other, and lock files are never listed as sessions or read as session state.
- A live run loads state before any request. A missing session is empty; malformed or corrupt state is a config error (exit `2`) before any request.
- Runs reuse valid cached OAuth tokens and matching cookies, and can refresh expired tokens with persisted refresh tokens.
- Updated state is saved after the run even when requests or assertions fail or `--fail-fast` stops early. Save failures are config errors (exit `2`).
- `--dry-run` and `--replay` do not mutate network-side state; replay skips OAuth token acquisition. With no session, cookies are in-memory only for that run.
- OAuth cache entries persist access token, expiry metadata, refresh token where present, token URL, and grant inputs needed to refresh, keyed opaquely by resolved token URL plus grant form (raw secrets are not used in the key).

```bash
suzi run api.http --session dev
suzi session list
suzi session rm dev
```

`session list` prints names sorted, one per line, without reading contents. `session rm` removes the directory and prints only the name; removing a missing session is idempotent (exit `0`); invalid names exit `2`. Never print, copy, or commit session contents.

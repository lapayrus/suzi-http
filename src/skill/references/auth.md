# Authentication

- An explicit `Authorization` header (any case) wins. suzi then skips `@auth` and `@oauth` completely: no token call, browser, listener, or placeholder resolution.
- `--dry-run` and `--replay` do not add an `Authorization` header, and missing auth secrets do not fail them. `--dry-run` still resolves available `@auth` values for redaction.
- Malformed or duplicate directives and unknown, duplicate, missing, or empty fields are parse errors (`file:line`, exit `2`).
- Values support `{{name}}` and `{{secret:NAME}}`. Missing values fail before HTTP and name only the variable, never a value.

## Basic

`# @auth basic user=<template> password=<template>` adds `Authorization: Basic <base64(user:password)>`.

- Both fields are required and support variables, secrets, captures, built-ins, defaults, and transforms.
- The user, password, and token are redacted everywhere, also in saved fixtures.

## Token in a JSON login

Capture it with `# @capture token = jsonpath $.access_token` and send `Authorization: Bearer {{token}}`.

## Cookies

- `Set-Cookie` values are stored with standard matching and expiry rules and sent to matching later requests in the same run.
- Without a session, the jar is in memory only. `--session` keeps cookies and tokens between runs: see [config](config.md#sessions).

## OAuth 2

```text
# @oauth client_credentials <token-url> client_id=<value> client_secret=<value> [scope=<scope>]
# @oauth refresh_token <token-url> client_id=<value> [client_secret=<value>] refresh_token=<value> [scope=<scope>]
# @oauth authorization_code <token-url> client_id=<value> [client_secret=<value>] code=<value> redirect_uri=<value> [code_verifier=<value>] [scope=<scope>]
# @oauth browser <token-url> authorize_url=<url> client_id=<value> [client_secret=<value>] [scope=<scope>]
```

- Options may be in any order. suzi gets a token before the request and adds `Authorization: Bearer <token>`.
- The token call is a form POST that uses the request's effective timeout, `--cacert`, and the client certificate.
- Tokens are cached for the run by token URL and all grant inputs, so equal requests share one call.
- A failed call (non-2xx, transport error, invalid JSON, or missing `access_token`) fails the request before the target is sent. Token response bodies are never shown or recorded.
- For headless manual grants, supply `refresh_token`, `code`, and `code_verifier` through placeholders.

### Expiry and refresh

- A numeric `expires_in` expires the token 30 seconds early. An expired token is renewed before the next matching request.
- `client_credentials` repeats its grant. The other flows use the latest refresh token with the original client id, secret, and scope; a returned refresh token replaces the old one.
- If renewal is impossible or fails, the request fails before the target is sent.
- On a target `401`, suzi refreshes once and retries the target once if it can. A second `401` is returned for assertions; a failed refresh fails the request. Without a refresh path the `401` is returned.

### Browser

The `browser` flow is an authorization-code login with PKCE (S256).

- `authorize_url` and `client_id` are required. URLs must be absolute `http`/`https`; templates such as `{{base}}/token` or `https://{{host}}/path` are fine.
- suzi listens on `127.0.0.1` at a random port with `redirect_uri = http://127.0.0.1:<port>/callback`, prints the authorization URL on stderr, and opens a browser.
- Existing query parameters in `authorize_url` are kept.
- `--no-browser` prints the URL and waits without opening a browser.
- `--oauth-login-timeout <secs>` sets the wait: a positive integer, default `300`; other values exit `2`.
- The listener accepts only `GET /callback` with one matching `state`, a non-empty `code`, and no duplicate parameters. Other methods and paths get `405`/`404` and it keeps waiting.
- An OAuth error, wrong or missing state, missing code, or timeout fails the request (exit `1`) and the target is not sent.
- **Do not copy or share the printed URL.** It contains a live `state` and `code_challenge` so that manual login works. It never contains `client_secret`. Treat it as sensitive in shared logs.

### Redaction

`client_secret`, `code`, `code_verifier`, `state`, and every access and refresh token, including refreshed and rotated ones, are redacted from all output, errors, and JUnit. The printed authorization URL is the only place `state` and `code_challenge` appear.

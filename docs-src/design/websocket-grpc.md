# WebSocket and gRPC support

**Status, 2026-12-25:** the owner decided to build both. WebSocket follows this design. gRPC starts with `.proto` files and unary calls, but over suzi's own HTTP client instead of `tonic`, so TLS, proxies, and redaction are shared. The rest of this file is the proposal as written before that decision. This file is not a docs page: `docs-src/build.mjs` publishes only the pages in `navGroups`.

## Summary

- **WebSocket: build it**, as a scripted exchange. One request connects, sends messages, waits for the expected ones, closes, and reports like any other request. In a test build it added 0.34 MiB and three crates that are not in `Cargo.lock`.
- **gRPC: do not build it now.** It added 2.5 MiB and 26 crates, needs a schema system, and has no demand in our tracker. `grpcurl` covers ad hoc calls.

Demand is weak for both. No issue title in the suzi repository (76 issues, checked 2026-12-24) asks for either. Elsewhere, Hurl has open requests for [WebSocket](https://github.com/Orange-OpenSource/hurl/issues/1096) (9 reactions) and [gRPC](https://github.com/Orange-OpenSource/hurl/issues/3411) (16), and Bruno has one for [WebSocket in its CLI](https://github.com/usebruno/bruno/issues/8074). The case for WebSocket is that it costs little and few tools can test it in CI.

## How other tools do it

| Tool | WebSocket | gRPC |
| --- | --- | --- |
| [Hurl](https://hurl.dev/docs/request.html) | Not supported; [not a priority](https://github.com/Orange-OpenSource/hurl/issues/1096) | Not in the docs; a beta is [in development](https://github.com/Orange-OpenSource/hurl/issues/3411) |
| [httpYac](https://httpyac.github.io/guide/request.html) | `WS <url>`, body sent on connect; more messages from JavaScript in a `@streaming` hook | `GRPC host/Service/method`, `proto < file` or `# @grpc-reflection`; `===` between messages, `=== wait-for-server` |
| [JetBrains HTTP Client](https://www.jetbrains.com/help/idea/http-client-in-product-code-editor.html) | `WEBSOCKET <url>`; `===` between messages, `=== wait-for-server` | `GRPC host/Service/Method` |
| [Bruno](https://docs.usebruno.com/send-requests/websocket/ws-interface.md) | List of named messages in the request file; the [CLI skips it](https://github.com/usebruno/bruno/pull/9906) | In the app; [`bru run` does not execute it](https://docs.usebruno.com/send-requests/grpc/overview) |
| [Postman](https://learning.postman.com/docs/use/send-requests/protocols/websocket/websocket-overview) | Interactive; the [CLI docs](https://learning.postman.com/docs/postman-cli/postman-cli-run-collection) list HTTP, gRPC and GraphQL and say other protocols are skipped | The CLI runs unary methods only |
| [grpcurl](https://github.com/fullstorydev/grpcurl) | Not applicable | Reflection by default, or `-proto` / `-protoset`; JSON in and out; all streaming kinds |

JetBrains is included because it shares the `.http` format. Two lessons: `===` and `=== wait-for-server` are already a convention, and none of these file formats can declare which message to wait for without a script.

## WebSocket: file format

The method is `WEBSOCKET`, which JetBrains uses and httpYac [accepts](https://github.com/AnWeber/httpyac/blob/main/src/plugins/websocket/websocketHttpRegionParser.ts) next to its own `WS`. It already parses as a method. The URL may use `ws`, `wss`, `http` or `https`, so `{{base}}/socket` works with an existing `base`.

Headers are unchanged. After the blank line, the body is a list of steps. A line starting with `===` ends one step and starts the next:

| Step | Meaning |
| --- | --- |
| text (first block, or after `===`) | Send one text message |
| `=== wait-for-server` | Wait for the next message; then send the text below, if any |
| `=== expect <name> <condition>` | Wait for a message that matches and name it; then send the text below, if any |
| `=== expect-close [code]` | Wait for the server to close, optionally with this code. Must be last |

- `<condition>` is an existing assertion on one message: `jsonpath ...`, `body contains ...`, or `body matches ...`.
- `expect` skips messages that do not match, such as heartbeats. They stay in the output.
- Each step continues after the last message consumed, so two `expect` steps never match the same message.
- `===` is special only for this method. HTTP bodies that contain it do not change.
- A message cannot contain a line that starts with `===` or `###`; put such text in a variable. `###` already has this limit.
- Trailing blank lines of a block are trimmed, as for bodies today.

### Example 1: echo

```http
### echo
# @timeout 5
# @assert status == 101
WEBSOCKET wss://ws.example.com/echo

{"hello": "world"}
=== expect reply jsonpath $.hello == world
```

### Example 2: log in over HTTP, then subscribe with GraphQL

```http
@base = https://api.example.com

### login
# @capture token = jsonpath $.access_token
POST {{base}}/login
Content-Type: application/json

{"user": "demo", "password": "{{secret:demo_password}}"}

### order-updates
# @timeout 20
# @assert header sec-websocket-protocol == graphql-transport-ws
# @assert message update jsonpath $.payload.data.order.status == PAID
# @capture order_id = message update jsonpath $.payload.data.order.id
WEBSOCKET {{base}}/graphql
Sec-WebSocket-Protocol: graphql-transport-ws

{"type": "connection_init", "payload": {"authorization": "Bearer {{token}}"}}
=== expect ack jsonpath $.type == connection_ack
{"id": "1", "type": "subscribe", "payload": {"query": "subscription { order { id status } }"}}
=== expect update jsonpath $.type == next
{"id": "1", "type": "complete"}

### get-order
# @assert status == 200
GET {{base}}/orders/{{order_id}}
Authorization: Bearer {{token}}
```

### Example 3: rejected credentials

```http
### bad-token-refused
# @assert status == 401
WEBSOCKET wss://ws.example.com/feed
Authorization: Bearer not-a-real-token

### bad-message-closes
WEBSOCKET wss://ws.example.com/feed

{"type": "auth", "token": "not-a-real-token"}
=== expect-close 1008
```

## WebSocket: behaviour

**Handshake.** suzi writes `Upgrade`, `Connection` and the `Sec-WebSocket-*` key and version, and rejects files that set them. It checks `Sec-WebSocket-Accept`. It offers no compression extension. Redirects are not followed, so credentials stay with the named host. A response other than `101` is an ordinary HTTP response: with no steps it is judged by its assertions (example 3); with steps the request fails with `WebSocket upgrade refused: status 401`.

**Variables.** All steps are resolved before connecting, so a missing variable or secret fails without touching the network. A message therefore cannot use a value received earlier in the same exchange (see phase 3).

**Timeouts.** `# @timeout`, `--timeout` or the default 30 s covers the whole exchange, handshake included. The error names the waiting step: `timed out waiting for "ack" (3 messages received)`. There is no per-step timeout in v1.

**Ending.** After the last step suzi sends close `1000`, waits up to one second for the reply, and finishes. A slow close reply is not a failure. If the server closes or disconnects while a step is waiting, the request fails and reports the close code. Pings are answered and not reported.

**Limits.** Received messages share the existing 4 MiB cap, and at most 10,000 are kept. Going over fails the request. Only text can be sent. A received binary message is reported by size and matches no condition.

**Assertions and captures.** Each `expect` and `expect-close` adds an entry to `assertions`, so a request with one is not `unasserted`, and existing reports show it. New directive forms:

```text
# @assert message <name> <condition>
# @capture <var> = message <name> jsonpath <path>
# @capture <var> = message <name> body regex <pattern>
```

`status`, `header` and `duration` work as today; `duration` covers the whole exchange. Bare `jsonpath`, `body` and `schema` apply to an HTTP body, so they are parse errors when the request has steps. An unknown message name is a parse error.

**Other directives.** `@auth`, `@oauth`, `@name`, `@tag` work. `@retry` covers only the handshake, like streams today: nothing is resent once messages may have been processed. `@body-file`, `@form-*`, `@download`, `@graphql`, `@stream`, `@redirects` and `@poll` are parse errors.

**Other commands.** `suzi check`, `list` and `describe_requests` report the steps. `suzi export` refuses these requests, `suzi coverage` and `--spec` ignore them, and `suzi mock` skips their fixtures with a notice.

## WebSocket: output

`status` is `101` and `response.body` is empty. A new `websocket` object sits where `stream` does for SSE:

```json
"websocket": {
  "sent_count": 1,
  "received_count": 2,
  "close": {"code": 1000, "reason": "", "by": "client"},
  "messages": [
    {"index": 1, "direction": "sent", "elapsed_ms": 0, "data": "{\"type\":\"connection_init\"}"},
    {"index": 2, "direction": "received", "elapsed_ms": 8, "data": "{\"type\":\"ping\"}"},
    {"index": 3, "direction": "received", "elapsed_ms": 9, "name": "ack", "data": "{\"type\":\"connection_ack\"}"}
  ]
}
```

- Binary messages have `binary_bytes` instead of `data`.
- `--body-limit` applies to the total message text. Cut messages have `"truncated": true`.
- `--compact`: a passing request keeps only the counts and `close`. A failed one is complete.
- **JUnit:** one `<testcase>` per request, as now. A failed step is a failed assertion, so the format does not change.
- **Human output:** one line per message with `--verbose`; on failure, the pending step and the last message.
- Messages appear only when the request ends. `--stream` does not affect them (see redaction).

## WebSocket: redaction

Every message, sent or received, and the close reason goes through `Redactor`. Assertions and captures use the raw text.

- **Split across frames:** the library joins fragments into whole messages, and suzi scans and prints only those. An incomplete message is dropped, never printed.
- **Found late:** a value in message 9 may already be in message 2. Output waits until all values are known, which is why v1 has no live output. SSE has to suppress live output for runs with captures for the same reason.
- **Unknown credentials:** received text goes through `collect_response_credentials` and sent text through `collect_request_credentials`, one message at a time so JSON scanning works.
- **Split across messages:** SSE documents this as a limit. For WebSocket, suzi can also redact all message text joined together, per direction. If that differs from joining the separately redacted messages, a known value crosses a boundary, and suzi prints `***` for every message in that direction.
- **Remaining limit:** a value split between JSON wrappers, such as `{"d":"abc"}` then `{"d":"def"}`, is not detected. The docs must say so.
- **Cut text:** message text cut by the body limit uses `redact_truncated`, which redacts before cutting.
- **Subprotocols:** some servers take a token in `Sec-WebSocket-Protocol`. `{{secret:...}}` values are covered there. Add the header to the sensitive list only for unknown values that match a token pattern, because ordinary protocol names must stay readable.

Tests must show that a secret and a captured value stay hidden when fragmented, split over two messages, echoed before capture, in the close reason, and in errors, JSON, compact, JUnit, human, UI and MCP output.

## WebSocket: MCP, fixtures, dry run, jobs

**MCP.** Any message can change data, so every `WEBSOCKET` request needs `allow_mutating=true`, even with no messages. The current guard blocks all methods except `GET`, so it already does this. `GET` with a `ws` or `wss` URL must be rejected so that it cannot become a way round. No new paths are read or written, so root confinement is unchanged.

**Record and replay.** The fixture gains an optional `websocket` field with the received messages in order and the close code. Sent messages are not stored: replay does not need them and they often hold credentials. Replay runs the steps against the stored messages with no network. As for HTTP, an exchange that does not complete writes no fixture, `@auth` values are removed, and everything else is raw, so fixtures stay sensitive. Existing fixtures remain valid.

**`--dry-run`.** Opens no connection. The redacted `request` lists the resolved steps in `messages` instead of `body`.

**`--jobs`.** An exchange occupies one worker until it closes, and captures order requests as they do now. Connections are never shared. One request cannot listen while another publishes; this is the largest gap in the design (see phase 3).

**TLS and proxies.** `reqwest` performs the handshake, so `--cacert`, client certificates, system roots, cookies and proxy variables apply without a second TLS setup. Two details:

- The runner uses the blocking client, and `reqwest` 0.13.5 offers `upgrade()` only on the async one. A second client is built on first use with the same settings and `http1_only()`, because this upgrade does not exist in HTTP/2. It runs on a small runtime inside the worker thread.
- With `HTTPS_PROXY`, the test build sent `CONNECT` for `wss://`. With `HTTP_PROXY`, it sent an ordinary `GET http://...` for `ws://`, not the `CONNECT` that [RFC 6455 section 4.1](https://www.rfc-editor.org/rfc/rfc6455#section-4.1) recommends, so some proxies will refuse it. Document this and add a hint to the error.

## Non-goals

- An interactive console, a load generator, or connections that stay open between requests
- Scripts, loops or conditions between messages
- Automatic reconnection
- Socket.IO, STOMP, MQTT or SignalR framing (their text can still be written by hand)
- Compression, sending binary messages, or WebSocket over HTTP/2 or HTTP/3
- Asserting that a message does *not* arrive
- A WebSocket server in `suzi mock`

## Libraries

Versions and dates are from crates.io and GitHub on 2026-12-24. All licences are compatible with MIT.

| Crate | Licence | Latest release | Notes |
| --- | --- | --- | --- |
| `tokio-tungstenite` 0.30.0 | MIT | 2026-07-11 | **Choice.** Active, about 150 M recent downloads. Accepts the stream from `reqwest` |
| `tungstenite` 0.30.0 | MIT or Apache-2.0 | 2026-07-11 | The protocol code under it. Used alone, suzi would have to do TLS and proxies itself |
| `reqwest-websocket` 0.6.0 | MIT | 2026-01-28 | Does this same job, but small (52 stars); we need about 30 lines of it |
| `fastwebsockets` 0.8.1 | Apache-2.0 | 2026-01-01 | Built for speed, which suzi does not need |
| `tonic` 0.14.11, `tonic-reflection` | MIT | 2026-12-16 | gRPC transport and reflection. Active |
| `prost-reflect` 0.16.5 | MIT or Apache-2.0 | 2026-07-09 | JSON to protobuf without generated code |
| `protox` 0.10.0 | MIT or Apache-2.0 | 2026-10-07 | Compiles `.proto` files without `protoc` |

**Measured** in a throwaway crate outside the repository, with suzi's release profile and `reqwest` features, on x86_64 Linux (glibc), starting from suzi's `Cargo.lock`:

| Build | Size | Added | New in `Cargo.lock` | New in the shipped binary's tree |
| --- | --- | --- | --- | --- |
| HTTP only | 6,456,296 bytes | | | |
| With WebSocket | 6,811,200 bytes | 354,904 (0.34 MiB) | 3 | 7 |
| With gRPC | 9,092,272 bytes | 2,635,976 (2.5 MiB) | 26 | 27 |

The three new WebSocket crates are `tokio-tungstenite`, `tungstenite` and `sha1`; the other four are already locked for other uses. The gRPC build had reflection, `.proto` compilation and TLS. These are library costs: suzi's own code would add more, and the change in the real binary may differ. The WebSocket build completed an echo exchange with a local `ws://` server; `wss://` was not tested end to end, and the gRPC build was only compiled.

## gRPC

**Schema.** gRPC messages cannot be encoded without one.

- **`.proto` files** (`# @proto path`): work offline and in review, and make `check`, `--dry-run` and `--replay` possible without a server. They need import paths, and every path needs MCP root confinement.
- **Reflection:** nothing to write, but it needs a live server that enables it, sends a network call before the request, and gives `--dry-run` nothing to check against.

If suzi ever does this, start with `.proto` files and unary calls, and add reflection later.

**Cost.** Besides the size above: a second transport, since `tonic` does not use `reqwest`, so proxies, certificates, cookies and timeouts must be done and tested again; status codes and trailers in assertions and every output format; redaction of protobuf `bytes` fields and binary metadata; and a new fixture format. Four kinds of streaming would come on top.

**Recommendation: no.** The cost is several times that of WebSocket, for users who already have `grpcurl`. Services with a JSON gateway or Connect's JSON protocol for unary calls can be tested with suzi today as plain HTTP. Look again if at least three users ask, or if Hurl's work settles a text format worth sharing.

## Recommendation and plan

Build WebSocket phases 1 and 2 as one release. Close the gRPC part with a pointer to this file.

1. **Format and offline parts.** Parser, `check`, `list`, schema, `--dry-run`, and clear refusals in `export` and `mock`. A live run reports "not supported yet". No new dependency.
2. **Live exchange.** Client, steps, assertions, captures, output, redaction, MCP and UI, record and replay, docs and skill. Adds `tokio-tungstenite`. Done when the redaction tests above pass, and local tests cover `wss://` with a custom CA and client certificate, a `CONNECT` proxy, fragmentation, timeout, early close and cancellation.
3. **Only if asked for.** Using a received value in a later message, a per-step timeout, sending an HTTP request while a connection listens, live output, binary sending.

## Decisions for the owner

1. **Build WebSocket now**, given that nobody has asked for it here? Recommended: yes, because it is cheap. Waiting for a first request is also reasonable.
2. **Decline gRPC** with the conditions above? Recommended: yes.
3. **Syntax:** accept `=== expect <name> <condition>`? It extends the shared `===` convention, so files that use it will not work in JetBrains or httpYac. Recommended: yes.
4. **Method name:** `WEBSOCKET` only, or also httpYac's shorter `WS`? Recommended: `WEBSOCKET` only, since both tools accept it.
5. **No live output in v1**, in exchange for stronger redaction than SSE? Recommended: yes.
6. **Is "listen while another request publishes" needed in v1?** Recommended: no, but it is the most likely first complaint, and adding it would change the design of `--jobs`.

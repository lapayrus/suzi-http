# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-22

Initial public release.

### Added

- Single-binary `suzi` CLI for repo-native `.http` request files with request selection (`--tag`, `--request`), `list`, shell completions, and deterministic exit codes.
- Variables with captures, file variables, process environment, `suzi.toml` environments, dotenv-style `--env-file`, dynamic built-ins, and defaults.
- Assertions for status, JSONPath, headers, body regex, and duration; captures from status, JSONPath, headers, and body regex.
- File and OS keyring secret backends with environment precedence; known-value redaction across output, including URL, JSON, Base64, and percent-encoded forms; response credential scanning.
- HTTP/2, compression, system proxies, custom CA bundles, mutual TLS, redirect policies, per-request timeouts, and retry directives.
- OAuth 2 client credentials, refresh token, authorization code, and browser PKCE flows with token caching, expiry/401 refresh, and opt-in persisted sessions.
- GraphQL requests, raw body files, multipart form fields/files, and atomic downloads.
- JSON, human, and JUnit output with configurable body limits; record/replay fixtures for offline runs.
- Embedded agent skill (`suzi skill`), stdio MCP server (`suzi mcp`), and loopback-only browser UI (`suzi ui`).
- Cross-platform CI (Linux, macOS, Windows) and tag-driven release workflow producing prebuilt archives and `SHA256SUMS`.

[2.0.0]: https://github.com/lapayrus/suzi-http/releases/tag/v2.0.0

# Versions

The current release is **suzi v2.4.0**. This documentation site is built for v2.4.0.

## Release history

| Version | Date | Highlights | Release |
| --- | --- | --- | --- |
| **v2.4.0** | 2026-12-25 | `suzi update` for the binary and the agent skills together, [WebSocket](http-files.html#websocket) exchanges, and unary [gRPC](http-files.html#grpc) calls. | [v2.4.0 release](https://github.com/lapayrus/suzi-http/releases/tag/v2.4.0) |
| **v2.3.0** | 2026-12-25 | Faster, safer testing for developers and agents: one-off runs (`suzi run -`), `@poll`, `--watch`, `--data`, `@snapshot`, `suzi check`, `init`, `doctor`, `mock`, `coverage`, `import curl`, and `export curl`; much wider redaction; a small agent skill and MCP definitions; faster `--jobs`; Linux ARM64 and static builds, install scripts, and build attestations. | [v2.3.0 release](https://github.com/lapayrus/suzi-http/releases/tag/v2.3.0) |
| **v2.2.0** | 2026-12-24 | Feature release: `suzi import` for OpenAPI/Postman/HAR, JSONPath exists/type assertions and JSON Schema validation, structured `--error-json` envelopes, env/config inspection, dependency-aware selection (`--with-deps`), detailed request metadata, secret-safe `@auth basic` and template transforms, opt-in parallel requests (`--jobs`), SSE/NDJSON streaming (`--stream`/`@stream`), hardened concurrent sessions/UI, and the GitHub Pages documentation site. | [v2.2.0 release](https://github.com/lapayrus/suzi-http/releases/tag/v2.2.0) |
| **v2.1.0** | 2026-12-22 | Agent-first `suzi install` for skill and/or MCP across 10 coding-agent harnesses with project/global scopes and atomic config merges; redesigned local UI with light/dark themes, badges, accessible controls, responsive mobile cards, filtering, and a redacted result panel; portable skill frontmatter and documentation updates. | [v2.1.0 release](https://github.com/lapayrus/suzi-http/releases/tag/v2.1.0) |
| **v2.0.0** | 2026-12-22 | Initial public release: single-binary `.http` client, assertions/captures, secrets and redaction, OAuth 2 flows, sessions, fixtures, JSON/JUnit output, embedded skill, stdio MCP server, loopback UI, prebuilt archives, and `SHA256SUMS`. | [v2.0.0 release](https://github.com/lapayrus/suzi-http/releases/tag/v2.0.0) |

Full notes live in [CHANGELOG.md](https://github.com/lapayrus/suzi-http/blob/master/CHANGELOG.md) and on the [GitHub Releases](https://github.com/lapayrus/suzi-http/releases) page.

## Versioning policy

suzi follows [Semantic Versioning](https://semver.org/):

- **Major** versions may make backward-incompatible changes to CLI flags, config keys, `.http` grammar or directives, JSON output fields, fixture/session formats, MCP tool schemas, or the local UI API.
- **Minor** versions add backward-compatible commands, flags, directives, configuration, integrations, and UI improvements.
- **Patch** versions ship backward-compatible bug and security fixes.

Compatibility surfaces include the CLI (`run`, `list`, `check`, `redact`, `init`, `doctor`, `update`, `coverage`, `import`, `export`, `mock`, `schema`, `env`, `config`, `secret`, `session`, `skill`, `install`, `mcp`, `ui`, `completions`), `.http` files and directives, `suzi.toml`, env files, JSON and JUnit output, fixture files, MCP tool arguments/results (including `describe_requests`), and the `/api/*` JSON endpoints. Release tags use the `vMAJOR.MINOR.PATCH` format; pushing a `v*` tag runs the release workflow, which builds the platform archives, generates `SHA256SUMS`, attests the release files, and publishes the GitHub Release.

## Supported platforms and release assets

| Platform | Rust target | Archive (v2.4.0) |
| --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `suzi-2.4.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | `suzi-2.4.0-aarch64-unknown-linux-gnu.tar.gz` |
| Linux x86_64, static (Alpine) | `x86_64-unknown-linux-musl` | `suzi-2.4.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64, static (Alpine) | `aarch64-unknown-linux-musl` | `suzi-2.4.0-aarch64-unknown-linux-musl.tar.gz` |
| macOS Intel | `x86_64-apple-darwin` | `suzi-2.4.0-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `aarch64-apple-darwin` | `suzi-2.4.0-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 | `x86_64-pc-windows-msvc` | `suzi-2.4.0-x86_64-pc-windows-msvc.zip` |

Releases from v2.3.0 on attach all seven archives plus `SHA256SUMS`. The `-gnu` builds need glibc 2.39 or newer (for example Ubuntu 24.04 or Debian 13). The `-musl` builds are static and run on any distribution, including Alpine and older glibc systems. Every archive contains the `suzi` binary (or `suzi.exe`), `README.md`, and `LICENSE`. The binary is built with `rustls`, so OpenSSL is not required. Installation and checksum verification commands are on the [Install](install.html#prebuilt-binaries) page.

## Upgrading

From v2.4.0 on, run `suzi update`: it does all of this. From an earlier version:

1. Run the [install script](install.html#install-script) again and go to step 3, or download the archive for your platform and `SHA256SUMS` from the latest [GitHub Release](https://github.com/lapayrus/suzi-http/releases/latest).
2. Verify the checksum, extract the archive, and replace the `suzi` binary on your `PATH` with the new one.
3. Confirm the version:
   ```bash
   suzi --version
   ```
4. Refresh installed agent assets if you use them:
   ```bash
   suzi skill --check
   # If exit 1 (missing or stale), reinstall for your harnesses:
   suzi install --harness <NAME>
   ```
   `suzi install` overwrites a stale installed skill and merges the MCP entry while preserving your other harness settings. MCP entries point at the `suzi` command, so replacing the binary updates MCP tool behavior automatically; refreshing the skill keeps its agent instructions in sync with the new binary.

### v2.3.0 → v2.4.0

Nothing changes for existing files and settings. v2.3.0 has no `suzi update` yet, so install this version with the steps above. Then:

- Run `suzi update --skills` once if you use the agent skill. From then on, `suzi update` refreshes it.
- `suzi run` on a terminal now asks GitHub for the latest version number, at most once a day. Set `SUZI_NO_UPDATE_CHECK=1` to turn that off.

### v2.2.0 → v2.3.0

Existing `.http` files, `suzi.toml` files, secret stores, sessions, and fixtures keep working. Some defaults changed, so check these first:

- **Ignored folders are skipped.** `suzi run .`, `suzi list .`, the UI, and the default MCP pattern no longer pick up `.http` files in hidden folders, `node_modules`, `target`, or paths matched by `.gitignore`. Name the file or folder directly, or pass `--no-ignore`.
- **`--record` hides secrets.** Fixtures now hold placeholders for known secrets and captured values, and leave out binary bodies. Use `--record-raw` for exact responses, and keep those files private.
- **Variables in `@assert` values resolve.** `== {{name}}` used to compare with that literal text. For the literal text, put it in a file variable.
- **MCP rejects unknown arguments.** A misspelled argument used to be ignored, which could run more requests than intended.
- **`--jobs` reuses connections.** A few simple servers that send headers and body separately can answer about 40 ms slower per request; most are faster.

The agent skill is now a short core with reference files. Run `suzi skill --check` and reinstall it if it is stale.

### v2.1.0 → v2.2.0

No breaking changes. Existing `.http` files, `suzi.toml` files, `.suzi/secrets.local.toml` secret stores, sessions, fixtures, and CLI/JSON/MCP behavior continue to work; new flags, directives, and tools are opt-in. Refresh installed agent assets with `suzi skill --check` after upgrading to pick up guidance for imports, schema assertions, parallel runs, and streaming.

### v2.0.0 → v2.1.0

No breaking changes. Existing `.http` files, `suzi.toml` files, `.suzi/secrets.local.toml` secret stores, sessions, fixtures, and CLI/JSON/MCP behavior continue to work. v2.1.0 adds `suzi install` and the redesigned local UI. If you installed the skill manually with `suzi skill`, run `suzi skill --check` after upgrading and refresh it if stale.

## Verifying and reporting

- Compare archives against `SHA256SUMS` from the same release before installing. From v2.3.0, `gh attestation verify <file> --repo lapayrus/suzi-http` also checks who built a file; see [Verify who built it](install.html#verify-who-built-it). Apple and Windows code signing is [not done](install.html#no-apple-or-windows-code-signing). Release assets are produced by `.github/workflows/release.yml`; CI runs formatting, clippy, and tests on Linux, macOS, and Windows.
- Report bugs or feature requests through [GitHub Issues](https://github.com/lapayrus/suzi-http/issues). Report security vulnerabilities privately as described in [SECURITY.md](https://github.com/lapayrus/suzi-http/blob/master/SECURITY.md); do not open a public issue or paste real secrets.
- Maintainers: update the version in `Cargo.toml`/`Cargo.lock`, `docs-src/build.mjs`, and the docs pages when preparing a release; add a dated entry to `CHANGELOG.md`, rebuild the docs site, and push an annotated `vX.Y.Z` tag to trigger the release workflow.

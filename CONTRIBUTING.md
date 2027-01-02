# Contributing to suzi

Thanks for helping improve `suzi`. This project values small, reviewable changes, deterministic tests, and a simple repo-native workflow.

All participants must follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report security vulnerabilities according to [SECURITY.md](SECURITY.md), not in public issues.

## Before you start

- Open an issue for a larger feature, grammar change, new CLI flag, or redaction rule change so the behavior can be discussed before implementation.
- Small bug fixes, documentation improvements, and tests can go straight to a pull request.
- Never commit real secrets, production `.http` files, fixtures, downloads, or session files. Use dummy values in tests and examples.

## Development setup

You need a stable Rust toolchain (edition 2024) and git.

```bash
cargo build --locked
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The test suite is offline. Integration tests start loopback HTTP/TLS servers on ephemeral ports and exercise the built binary end to end. CI runs the same checks on Linux, macOS, and Windows for every push and pull request.

To exercise the binary directly:

```bash
cargo run -- run api.http
cargo run -- --help
```

### Fuzzing

`fuzz/` is a separate crate that the main build, package, and lockfile do not include. Its targets check the parser (`parser`), the curl importer (`curl`), and redaction (`redact`); the Fuzz workflow runs them weekly and uploads any failing input. To run one with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```bash
cp Cargo.lock fuzz/Cargo.lock
mkdir -p fuzz/corpus/redact
cargo fuzz run -s none redact fuzz/corpus/redact fuzz/seeds/redact -- -max_total_time=300
cargo fuzz run -s none redact fuzz/artifacts/redact/<file>    # replay a failure
```

Turn every failure into a regression test in the normal test suite. Seeds hold fake values only.

### Benchmarks

`benches/compare.py` times two release binaries in turns and fails when a case takes over 1.5 times as long. The Benchmarks workflow runs it on pull requests against the base branch and puts the table in the job summary. To run it yourself: `benches/compare.py <old suzi> <new suzi>`.

## Project layout

| Path | Responsibility |
|---|---|
| `src/parser.rs` | `.http` parsing, directives, request model |
| `src/vars.rs` | Template scanning and variable resolution |
| `src/secrets.rs`, `src/trust.rs` | File/keyring/command secret backends, precedence, and project approval hashes |
| `src/redact/` | Redaction API, known-value redaction, key-name scoring, format parsers, and response credential scanning |
| `src/run/mod.rs` | Module list and public `run::` re-exports |
| `src/run/execute.rs`, `src/run/queue.rs` | Run entry points, per-request execution, dry runs, parallel queue |
| `src/run/options.rs`, `src/run/results.rs` | Run options, result and failure types |
| `src/run/discovery.rs`, `src/run/select.rs`, `src/run/describe.rs` | File discovery, tag/name selection with dependencies, request listing and details |
| `src/run/body.rs`, `src/run/client.rs` | Request, body, and multipart resolution; HTTP client and TLS setup |
| `src/run/transport.rs`, `src/run/stream.rs`, `src/run/download.rs` | Live sends, SSE/NDJSON streaming, `@download` |
| `src/run/websocket.rs` | WebSocket exchanges, live and replayed |
| `src/grpc.rs`, `src/run/grpc.rs` | `.proto` files and JSON conversion; unary gRPC calls |
| `src/run/oauth.rs`, `src/run/retry.rs` | OAuth grants and token cache; retries, backoff, and poll waits |
| `src/run/data.rs` | `--data` files: CSV, JSON, and NDJSON rows |
| `src/run/timing.rs` | DNS and connection timing inside the HTTP client |
| `src/run/assertions.rs`, `src/run/fixtures.rs`, `src/run/scrub.rs` | Assertions and captures; fixture recording and replay; placeholders for secrets in fixtures |
| `src/run/snapshot.rs` | `@snapshot` files, comparison, and diffs |
| `src/output.rs` | Human, JSON, and JUnit output |
| `src/config.rs` | `suzi.toml` loading and environment merge |
| `src/session.rs` | Persisted cookie/OAuth session storage |
| `src/cli.rs` | CLI commands, exit codes, and report wiring |
| `src/check.rs` | `suzi check` and MCP `validate` reports |
| `src/coverage.rs` | `suzi coverage` reports and `suzi run --spec` response checks |
| `src/init.rs`, `src/doctor.rs` | `suzi init` example files; `suzi doctor` setup report |
| `src/hints.rs` | "Did you mean" suggestions and expected syntax for error messages |
| `src/skill.rs`, `src/skill/skill.md`, `src/skill/references/` | Embedded agent skill: core and on-demand references |
| `src/mcp.rs` | Stdio MCP server |
| `src/mock.rs` | Loopback mock server for recorded fixtures |
| `src/curl.rs`, `src/import.rs` | curl command parser and importers |
| `src/ui.rs`, `src/ui/index.html` | Loopback-only browser UI |
| `src/export.rs` | `suzi export curl` command generation and shell quoting |
| `src/install.rs` | Agent harness installer (`suzi install`) |
| `src/update.rs` | `suzi update`: release download, binary replacement, update notice |
| `tests/integration.rs` | End-to-end tests against in-process loopback servers |
| `fuzz/` | Fuzz targets and seeds, a crate of its own |
| `benches/` | Speed comparison of two suzi binaries |
| `docs/REFERENCE.md` | Full CLI, config, format, redaction, and integration reference |
| `docs-src/` | Markdown sources, build script, and package manifest for the documentation site |
| `docs/` | Built documentation site, assets, demo media, and `.nojekyll` for GitHub Pages |
| `docs/install.sh`, `docs/install.ps1` | Install scripts, served by GitHub Pages |
| `evals/` | On-demand agent evals with a recorded baseline; see `evals/README.md`. They use a model, so they are not part of CI |
| `packaging/` | Homebrew and AUR file generator; tests for it and for the install scripts |

Module-level unit tests live next to their implementations under `#[cfg(test)]`.

## Change checklist

1. Keep the shared pipeline shared. The CLI, MCP server, and UI should call the same parser/run/output code rather than duplicating behavior.
2. Add or update tests for observable behavior, edge cases, and error paths. Prefer a narrow unit test for parser/resolver/redaction logic and an integration test for flags, output, and wire behavior.
3. Redaction changes must preserve the core promise: no resolved secret or captured value in rendered output. Check raw, URL-encoded, JSON-escaped, and Base64 forms where relevant, and keep the documented limits in sync.
4. Update documentation when user-visible behavior changes:
   - `docs/REFERENCE.md` for CLI flags, config, directives, transport, output, and redaction details.
   - `docs-src/*.md` for guides, examples, agent integration, UI, and version notes; rebuild the site with `npm --prefix docs-src ci && npm --prefix docs-src run build`. See `docs-src/README.md` for previewing and adding pages.
   - `src/skill/references/*.md` for grammar, directives, flags, and limits; `src/skill/skill.md` (under 8 KB) only for the common path and safety rules. The embedded skill is installed by `suzi skill` and checked with `suzi skill --check`.
   - `README.md` for high-level positioning and examples.
   - `CHANGELOG.md` when preparing a release.
5. Run formatting, clippy, and tests locally before opening a pull request, and rebuild the docs site if you changed documentation.
6. Keep commits focused and write an imperative subject line. Conventional prefixes such as `feat:`, `fix:`, `test:`, `docs:`, and `chore:` are used in history.

## Pull requests

Use the pull request template. Include:

- what changed and why;
- user-visible behavior or breaking changes;
- tests run and their result;
- any documentation updated.

CI must be green before merge. Small, well-tested pull requests are easier to review and ship.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE), the same license as the project.

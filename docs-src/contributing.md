# Contributing

Thanks for helping improve `suzi`. This project values small reviewable changes, deterministic tests, and a simple repo-native workflow. Contributions are welcome under the [MIT License](https://github.com/lapayrus/suzi-http/blob/master/LICENSE).

All participants must follow the [Code of Conduct](https://github.com/lapayrus/suzi-http/blob/master/CODE_OF_CONDUCT.md). Report security vulnerabilities privately as described in [SECURITY.md](https://github.com/lapayrus/suzi-http/blob/master/SECURITY.md), not in public issues.

## Before you start

- Open an issue for a larger feature, grammar change, new CLI flag, or redaction rule change so the behavior can be discussed before implementation.
- Small bug fixes, documentation improvements, and tests can go straight to a pull request.
- Never commit real secrets, production `.http` files, fixtures, downloads, or session files. Use dummy values in tests and examples.

## Development setup

You need a stable Rust toolchain (edition 2024) and git. Building the documentation site additionally needs Node.js 20+ and npm.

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

## Project layout

| Path | Responsibility |
| --- | --- |
| `src/parser.rs` | `.http` parsing, directives, request model |
| `src/vars.rs` | Template scanning and variable resolution |
| `src/secrets.rs`, `src/trust.rs` | File/keyring/command secret backends, precedence, and project approval hashes |
| `src/redact/mod.rs`, `src/redact/matcher.rs` | Redaction API and known-value redaction/response credential scanning |
| `src/run/mod.rs` | Module list and public `run::` re-exports |
| `src/run/execute.rs`, `src/run/queue.rs` | Run entry points, per-request execution, dry runs, parallel queue |
| `src/run/options.rs`, `src/run/results.rs` | Run options, result and failure types |
| `src/run/discovery.rs`, `src/run/select.rs`, `src/run/describe.rs` | File discovery, tag/name selection with dependencies, request listing and details |
| `src/run/body.rs`, `src/run/client.rs` | Request, body, and multipart resolution; HTTP client and TLS setup |
| `src/run/transport.rs`, `src/run/stream.rs`, `src/run/download.rs` | Live sends, SSE/NDJSON streaming, `@download` |
| `src/run/oauth.rs`, `src/run/retry.rs` | OAuth grants and token cache; retries, backoff, and poll waits |
| `src/run/assertions.rs`, `src/run/fixtures.rs`, `src/run/scrub.rs` | Assertions and captures; fixture recording and replay; placeholders for secrets in fixtures |
| `src/run/data.rs`, `src/run/charset.rs`, `src/run/timing.rs` | `--data` rows; response charset decoding; request phase timing |
| `src/run/snapshot.rs` | `@snapshot` files, comparison, and diffs |
| `src/output.rs` | Human, JSON, and JUnit output |
| `src/config.rs` | `suzi.toml` loading and environment merge |
| `src/check.rs`, `src/hints.rs`, `src/schema.rs` | `suzi check` report; "did you mean" hints; directive and settings schema |
| `src/coverage.rs`, `src/jsonschema.rs` | OpenAPI coverage and response checks; JSON Schema validation |
| `src/session.rs` | Persisted cookie/OAuth session storage |
| `src/cli.rs` | CLI commands, exit codes, and report wiring |
| `src/skill.rs`, `src/skill/skill.md`, `src/skill/references/` | Embedded agent skill: core and on-demand references |
| `src/export.rs` | `suzi export curl` command generation and shell quoting |
| `src/install.rs` | Agent harness installer (`suzi install`) |
| `src/mcp.rs` | Stdio MCP server |
| `src/init.rs`, `src/doctor.rs` | `suzi init` example files; `suzi doctor` setup report |
| `src/mock.rs` | Loopback mock server for recorded fixtures |
| `src/curl.rs`, `src/import.rs` | curl command parser and importers |
| `src/ui.rs`, `src/ui/index.html` | Loopback-only browser UI |
| `tests/integration.rs` | End-to-end tests against in-process loopback servers |
| `fuzz/`, `evals/` | Fuzz targets; on-demand agent evals |
| `docs/REFERENCE.md` | Full CLI, config, format, redaction, and integration reference |
| `docs-src/` | Markdown sources, build scripts, and package manifest for the documentation site |
| `docs/` | Built documentation site, assets, demo video/poster, `REFERENCE.md`, and `.nojekyll` for GitHub Pages |
| `docs/install.sh`, `docs/install.ps1` | Install scripts, served by GitHub Pages |
| `packaging/` | Homebrew and AUR file generator; tests for it and for the install scripts |

Module-level unit tests live next to their implementations under `#[cfg(test)]`.

## Documentation workflow

The published documentation site lives in `docs/` and is built from `docs-src/*.md` with [Marked](https://marked.js.org/). Generated HTML in `docs/` is committed; do not edit those generated `.html` files by hand.

```bash
npm --prefix docs-src ci        # install Marked (once; node_modules is gitignored)
npm --prefix docs-src run build # build docs-src/*.md -> docs/, then check links
npm --prefix docs-src run preview # serve docs/ at http://127.0.0.1:8080
```

- **Page content:** edit the relevant Markdown file in `docs-src/` (for example `http-files.md`, `configuration.md`, or `agents.md`). Add a page by creating `docs-src/<key>.md` and registering it in `groups` in `docs-src/build.mjs`, then rebuild. Keep `for-agents.md` short and in line with the embedded skill.
- **Reference page:** edit `docs/REFERENCE.md` and rebuild; `build.mjs` generates `docs/reference.html` from it and rewrites its `../README.md` link to the GitHub copy. Do not maintain a separate copy of the reference in `docs-src/`.
- **Styling and behavior:** `docs/assets/docs.css` and `docs/assets/docs.js` hold the shared styles, theme toggle, copy buttons, and search. The page template is `docs-src/layout.mjs`; its inline script picks the theme and the Product Hunt welcome before the first paint. The site makes no third-party requests and must stay readable without JavaScript.
- **Moving or renaming a heading:** published anchors must keep working. The build fails when one disappears; add the old anchor and its new place to `docs-src/moved.json`.
- **Check the built output:** inspect the affected pages in light and dark themes, verify keyboard navigation and copy buttons, and confirm links and headings work. `docs-src/README.md` covers previewing new pages and adding sidebar entries.
- **Never commit** `docs-src/node_modules/` or local build output outside the expected `docs/` files.

See [`docs-src/README.md`](https://github.com/lapayrus/suzi-http/blob/master/docs-src/README.md) for the full docs-source workflow and page-addition steps.

## Install scripts and packages

```bash
packaging/test-install.sh    # docs/install.sh against a loopback server; needs curl and python3
packaging/test-generate.sh   # Homebrew and AUR files
packaging/test-install.ps1   # docs/install.ps1; runs on Windows in CI
```

## Publishing setup

For the repository owner. The release workflow can publish to three package managers after the GitHub Release is out. crates.io and Homebrew are on since v2.4.0; the AUR is off. For each one, add the account and the secret first, then the variable, under **Settings > Secrets and variables > Actions**. Remove the variable to turn it off again.

| Route | Account | Secret | Variable |
| --- | --- | --- | --- |
| crates.io (`suzi-http`) | A [crates.io](https://crates.io) account with a verified email address | `CARGO_REGISTRY_TOKEN`: an API token with the `publish-new` and `publish-update` scopes, limited to the crate `suzi-http` | `PUBLISH_CRATES_IO` = `true` |
| Homebrew (`lapayrus/tap/suzi`) | A public GitHub repository `lapayrus/homebrew-tap` with at least one commit | `HOMEBREW_TAP_TOKEN`: a fine-grained personal access token for that repository only, with **Contents: Read and write** | `PUBLISH_HOMEBREW` = `true` |
| AUR (`suzi-http-bin`) | An [AUR](https://aur.archlinux.org) account with the public half of a new SSH key | `AUR_SSH_KEY`: the private half, without a passphrase | `PUBLISH_AUR` = `true` |

- The jobs run only for a pushed `vX.Y.Z` tag, not for a pre-release tag or a manual run.
- A crates.io version is permanent: it can be yanked, but not replaced.
- If a job fails, the GitHub Release stays as it is. Fix the cause and rerun the failed job.
- Tokens expire. Note the date, or the next release will not reach that package manager.
- After the first successful run, install from that route once, then add it to `docs-src/install.md`, `docs/REFERENCE.md`, and `README.md`. crates.io also enables `cargo binstall suzi-http`, which downloads the release archives.

## Change checklist

1. Keep the shared pipeline shared. The CLI, MCP server, installer, and UI should call the same parser/run/output code rather than duplicating behavior.
2. Add or update tests for observable behavior, edge cases, and error paths. Prefer a narrow unit test for parser/resolver/redaction logic and an integration test for flags, output, and wire behavior.
3. Redaction changes must preserve the core promise: no resolved secret or captured value in rendered output. Check raw, URL-encoded, JSON-escaped, and Base64 forms where relevant, and keep the documented limits in sync.
4. Update documentation when user-visible behavior changes:
   - `docs/REFERENCE.md` for CLI flags, config, directives, transport, output, and redaction details.
   - `docs-src/` pages for guides, examples, agent integration, UI, and version notes; rebuild with `npm --prefix docs-src run build`.
   - `src/skill/references/*.md` for grammar, directives, flags, and limits; `src/skill/skill.md` (under 8 KB) only for the common path and safety rules. The embedded skill is installed by `suzi skill` / `suzi install` and checked with `suzi skill --check`.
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

By contributing, you agree that your contributions are licensed under the [MIT License](https://github.com/lapayrus/suzi-http/blob/master/LICENSE), the same license as the project.

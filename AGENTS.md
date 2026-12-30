# AGENTS.md

suzi is a CLI and MCP HTTP client for `.http` files. Its promise: agents never see secrets.

[CONTRIBUTING.md](CONTRIBUTING.md) has the project layout, change checklist, and pull request rules. Read it before changing code.

## Commands

```bash
cargo build --locked
cargo test --locked                                    # offline
cargo clippy --all-targets --locked -- -D warnings     # lint
cargo fmt --all -- --check                             # format check
npm --prefix docs-src ci && npm --prefix docs-src run build   # docs site; also checks links and old anchors
```

## Docs to update

| Change | Update |
| --- | --- |
| CLI flag, output, exit code, transport, redaction | `docs/REFERENCE.md`, the matching `docs-src/*.md` guide, `src/skill/references/*.md` |
| `.http` directive or `suzi.toml` setting | The above, plus `src/schema.rs` and `tests/schema-v1.json` |
| Common agent path or safety rule | `src/skill/skill.md` (keep under 8 KB) |
| MCP tool, UI, or agent integration | `docs/REFERENCE.md`, `docs-src/agents.md` or `docs-src/ui.md` |
| Common agent path, exit code, JSON shape, or safety rule | `docs-src/for-agents.md` (keep under 1,500 words and in line with the skill) |
| Positioning or headline examples | `README.md` |
| Release | `CHANGELOG.md` |

Do not edit `docs/*.html`, `docs/llms.txt`, `docs/assets/search.json`, or `docs/*.md` other than `docs/REFERENCE.md`: the docs build generates them.

## Redaction

- No resolved secret or captured value may appear in rendered output, including errors.
- Send every new output path through the existing redactor (`src/redact/matcher.rs`), with a test proving that a secret and a captured value stay hidden.
- Keep MCP root confinement and the `allow_mutating` guard.

## No real secrets

- Use only obviously fake values in tests, examples, and docs.
- Never read, print, or commit real secret stores, tokens, or keys, including `.suzi/`.
- Downloads, session files, and `--record-raw` fixtures can hold raw secrets, and `--record` fixtures personal data. Do not commit or print them.

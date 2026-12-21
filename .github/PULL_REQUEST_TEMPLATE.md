## Summary

<!-- What changed and why? -->

## User-visible behavior

<!-- New/changed flags, directives, output, redaction rules, or compatibility notes. -->

## Tests

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `cargo test --locked`
- [ ] Added/updated targeted tests for behavior and edge cases

## Documentation

- [ ] `docs/REFERENCE.md` updated for CLI/config/format/transport/output changes
- [ ] `src/skill/skill.md` updated for grammar/directive/agent-facing changes
- [ ] `README.md` or `CHANGELOG.md` updated when relevant

## Security

- [ ] No real secrets, tokens, fixtures, or session files in the diff
- [ ] Redaction behavior preserved or covered by tests

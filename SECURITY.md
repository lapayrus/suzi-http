# Security Policy

## Supported versions

Security fixes target the latest `2.x` release line.

## Reporting a vulnerability

Do not open a public issue for a security vulnerability. Report it privately through GitHub Security Advisories:

https://github.com/lapayrus/suzi-http/security/advisories/new

Include the version, operating system, steps to reproduce, impact, and any relevant logs with real secrets removed. Use dummy values in reproduction files.

Reports are handled on a best-effort basis. There is no bug bounty program.

## Security model and known limits

`suzi` is designed so that API secrets referenced through `{{secret:NAME}}`, plus values it captures or scans from responses, are redacted from rendered output. Review [docs/REFERENCE.md](docs/REFERENCE.md#secrets-and-redaction) and the [threat model](docs-src/configuration.md#threat-model) for the exact rules and limits before relying on redaction:

- Known values are found raw and in common encodings (percent, JSON, HTML, hex, and Base64, including inside larger Base64 text). A value in another letter case or reversed, hashes, compression, Base64 of Base64, deeper nesting, parts of a value, and values split across stream events are not detected.
- Unknown credentials are found only by the documented rules. Low-entropy tokens, hex strings, and UUIDs under ordinary keys are shown.
- Redaction protects readers of the output. It does not stop someone who can run suzi or edit `.http` and `suzi.toml` files from sending a secret to a server they control. In 2.x, `[secrets.hosts]` host binding is optional for secrets (unbound secrets warn in `suzi check` and `suzi doctor`); 3.0 requires binding. `[policy]` applies `allow_hosts` and per-environment `read_only` from project and user config, with the stricter rule winning so a repo cannot loosen user policy; a process with a full shell can still edit the user config or call servers directly.
- Project `[secrets.commands]` programs and project `[[redact.allow]]` exceptions need approval with `suzi trust` before use; the approval hash lives outside the repository and changes to those entries require approval again. `SUZI_TRUST=1` opts in for CI, and MCP cannot approve. Approval limits which command programs run from a cloned repository, not what an approved program does: commands run directly with your user's privileges, and a full shell can still run them or edit trust state.
- `# @download` files, `--record-raw` fixtures, and persisted `--session` directories contain raw bytes or values and are intentionally not redacted. Treat them as sensitive material. `--record` fixtures have placeholders for known values, with the same limits as output, and can hold personal data.
- The local `suzi ui` server binds only `127.0.0.1`, validates `Host`/`Origin`, and requires a random access token on every request. Each start creates a new token and prints it in the startup URL. Anyone who has that URL can run your requests until the server stops, so do not share it, and do not expose the server beyond the local machine.
- `suzi` does not provide an option to disable TLS certificate verification. Use `--cacert` for local or private CA bundles.

If you find a bypass of the documented redaction rules, or another vulnerability, report it privately as above.

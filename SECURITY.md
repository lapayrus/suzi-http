# Security Policy

## Supported versions

Security fixes target the latest `2.x` release line.

## Reporting a vulnerability

Do not open a public issue for a security vulnerability. Report it privately through GitHub Security Advisories:

https://github.com/lapayrus/suzi-http/security/advisories/new

Include the version, operating system, steps to reproduce, impact, and any relevant logs with real secrets removed. Use dummy values in reproduction files.

Reports are handled on a best-effort basis. There is no bug bounty program.

## Security model and known limits

`suzi` is designed so that API secrets referenced through `{{secret:NAME}}`, plus values it captures or scans from responses, are redacted from rendered output. Review [docs/REFERENCE.md](docs/REFERENCE.md#secrets-and-redaction) for the exact rules and limits before relying on redaction:

- Unknown low-entropy tokens, pure hex hashes, UUIDs, base64 of non-sensitive payloads, and nested/double-encoded secret variants are not detected.
- `# @download` files, `--record` fixtures, and persisted `--session` directories contain raw bytes or values and are intentionally not redacted. Treat them as sensitive material.
- The local `suzi ui` server binds only `127.0.0.1`, validates `Host`/`Origin`, and has no authentication. Do not expose it beyond the local machine.
- `suzi` does not provide an option to disable TLS certificate verification. Use `--cacert` for local or private CA bundles.

If you find a bypass of the documented redaction guarantees, or another vulnerability, report it privately as above.

# Privacy Policy — Usulnyuk (`usn`)

**Effective Date:** 2026-12-16

Usulnyuk (`usn`) is an **offline-first, zero-telemetry** local security engine.

1. **Zero Data Collection**: Usulnyuk does **not** collect, upload, sell, or transmit telemetry, crash reports, file samples, IP addresses, or usage analytics to any vendor server.
2. **Local Processing Only**: All antivirus scans (SBK), ransomware/canary checks (HWN), SQLite databases, WORM backups, and Reed-Solomon self-healing run 100% locally on the user's host.
3. **Optional AI / MCP & Webhook Integrations**:
   - Disabled unless explicitly launched or configured by the user (`usn mcp`, `usn dashboard`, `usn setup-ai`, or `--alert-webhook`).
   - Defaults to **read-only scope (`--scope readonly`)** and **strict anonymization (`--privacy strict`)**, automatically scrubbing OS usernames, IPv4/IPv6 addresses, emails, PEM private keys, and API tokens before any JSON response leaves the host.
4. **User Control**: Users own and control all local databases (`~/.usulnyuk/`), cryptographic keys, and logs, and can delete them at any time.

# Privacy Policy — Usulnyuk (`usn`)

**Effective Date:** 2026-12-21

Usulnyuk (`usn`) is an **offline-first, zero-telemetry** local security engine. Sections 1–4 cover the `usn` binary; section 5 covers the hosted intel lookup service used by the Claude and ChatGPT connectors.

1. **Zero Data Collection**: Usulnyuk does **not** collect, upload, sell, or transmit telemetry, crash reports, file samples, IP addresses, or usage analytics to any vendor server.
2. **Local Processing Only**: All antivirus scans (SBK), ransomware/canary checks (HWN), SQLite databases, WORM backups, and Reed-Solomon self-healing run 100% locally on the user's host.
3. **Optional AI / MCP & Webhook Integrations**:
   - Disabled unless explicitly launched or configured by the user (`usn mcp`, `usn dashboard`, `usn setup-ai`, or `--alert-webhook`).
   - Defaults to **read-only scope (`--scope readonly`)** and **strict anonymization (`--privacy strict`)**, automatically scrubbing OS usernames, IPv4/IPv6 addresses, emails, PEM private keys, and API tokens before any JSON response leaves the host.
4. **User Control**: Users own and control all local databases (`~/.usulnyuk/`), cryptographic keys, and logs, and can delete them at any time.
5. **Hosted intel lookup service** (`https://usulnyuk-usn-cli.vercel.app`, used by the Claude plugin, the ChatGPT connector and the public API):
   - **What it receives**: only what a lookup needs: an ecosystem, package name and version; an advisory id, package name or keyword; or the text of a YARA rule you choose to validate. It does not accept files, logs, commands, credentials or other personal data, and its tools reject input that is not a plain identifier.
   - **What it does with it**: runs the lookup with the `usn` engine against Usulnyuk's signed threat-intel pack and returns the result. Request content is not stored, logged by the service, sold or shared, and temporary files are deleted after each request.
   - **Hosting**: the service runs on Vercel. Like any web host, Vercel processes connection data such as IP addresses and request metadata (for the REST API this includes the request path and query, which hold the lookup identifiers) to deliver and protect the service; the service uses the client IP only for in-memory rate limiting.
   - **Where data goes**: nowhere else. The service itself only downloads the signed intel pack from this project's GitHub releases.

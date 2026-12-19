# Security Policy — Usulnyuk (`usn`)

## Security Architecture & Honest Scope Boundaries

Usulnyuk is a lightweight, server-first multidisciplinary security engine written in Rust. Operators deploying Usulnyuk should understand its verified capabilities and explicit threat-model boundaries:

1. **Cryptographic Root-of-Trust**:
   - Always generate a persistent encrypted root signing keypair (`usn keygen`) and distribute its standalone `.pub.json` as an **externally pinned key** (`--pinned-key`) on verification/recovery hosts.
   - Store passphrases via environment variables (`USN_KEY_PASSPHRASE`, `USN_BACKUP_PASSPHRASE`, `USN_MCP_TOKEN`) or `0600` key files — never pass secrets as raw CLI arguments on shared multi-user hosts.
   - Post-Quantum Hybrid cryptography (`X25519 + ML-KEM-768`, `Ed25519 + ML-DSA-65`, `SLH-DSA`) uses audited NIST FIPS 203/204/205 algorithms via Rust crates; formal third-party cryptographic audit has not yet been performed on this `0.1.0` codebase.

2. **Network & MCP Exposure**:
   - `usn mcp serve-http` refuses non-loopback binds by default. For multi-server Hermes fleets, expose port `8787` exclusively over **SSH tunneling, WireGuard/Tailscale, or an mTLS reverse proxy** — never raw HTTP over the public internet.
   - Use `--privacy strict` or `--privacy pseudonymous` when connecting external/cloud LLMs so local usernames, IPs, emails, PEM keys, and API tokens are automatically scrubbed.

3. **Kernel & Platform Boundaries**:
   - `usn guard` runs in user-space event-driven mode on every platform (`kqueue` / `inotify` / `ReadDirectoryChangesW`). File events do not identify the writing process, so it detects and logs ransomware-like bursts but does not freeze the writer.
   - A Linux `fanotify` module for pre-execution blocking (`FAN_OPEN_EXEC_PERM` / `FAN_DENY`) and exact-PID freezing exists in `usn-guard` (needs Linux 5.x+ and `CAP_SYS_ADMIN`), but it is not yet wired into `usn guard`.
   - User-space memory protection (`mlock`, `mprotect` guard pages, `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`) protects Usulnyuk's own secrets; it does not replace OS kernel hardening, Secure Boot, or hardware TPM/HSM.

4. **Safe Red-Team Emulation (`usn hwn redteam`)**:
   - All built-in MITRE ATT&CK and OWASP Agentic AI scenarios execute strictly inside an isolated ephemeral temporary directory and clean up automatically. Never modify them to target live systems without explicit authorization.

## Reporting a Vulnerability

If you discover a security vulnerability in Usulnyuk (e.g., detection bypass, path traversal, signature verification flaw, memory leak, or MCP privilege escalation), please report it privately via GitHub Security Advisories before public disclosure.

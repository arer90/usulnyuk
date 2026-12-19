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

4. **Release Integrity & Tamper Resistance**:
   - Release binaries carry a GitHub build-provenance attestation (Sigstore-backed SLSA). Verify before installing: `gh attestation verify usn-* --owner arer90` and `sha256sum -c SHA256SUMS.txt`.
   - They are **not** OS code-signed: no Apple Developer ID signature or notarization, and no Windows Authenticode. Gatekeeper and SmartScreen will warn, and the OS cannot check the publisher by itself; that needs publisher certificates the project does not hold yet.
   - The intel publisher key is built into `usn`, so it comes with the attested binary rather than a separate download. CI and release workflows pin every Action to a commit SHA.
   - On macOS the self-protection lock is the user immutable flag (`uchg`). It stops accidental or unprivileged writes, but the file owner or root can clear it (`chflags nouchg`). Tampering is detected afterwards by `usn self verify` against the pin (`usn self pin`) and by the signed Golden Anchor, not prevented.

5. **Safe Red-Team Emulation (`usn hwn redteam`)**:
   - All built-in MITRE ATT&CK and OWASP Agentic AI scenarios execute strictly inside an isolated ephemeral temporary directory and clean up automatically. Never modify them to target live systems without explicit authorization.

## Reporting a Vulnerability

If you discover a security vulnerability in Usulnyuk (e.g., detection bypass, path traversal, signature verification flaw, memory leak, or MCP privilege escalation), please report it privately via GitHub Security Advisories before public disclosure.

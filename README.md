# Usulnyuk (`usn`) — 어슬녘

Ultra-light (**~3.2 MB** single binary, **~11–14 MB RAM**, **0.0% idle CPU**), server-first multidisciplinary Rust security platform with **17 modular crates**, **100% offline/air-gap autonomy**, and **zero external runtime or database servers**.

## Core Architecture

- **Tier-0 Self-Protection (`usn sp` · `usn-selfprotect`)**: Post-Quantum (`Ed25519 + ML-DSA-65`) pinned-key self-attestation, WORM OS kernel immutable locking (`UF_IMMUTABLE` / `FS_IMMUTABLE_FL`), Reed-Solomon self-healing Golden Anchor, `RLIMIT_CORE=0`, anti-ptrace, and hardened `systemd` / `launchd` watchdogs.
- **SBK · Saebyeok (`usn sbk` · `usn-sbk`)**: High-speed antivirus, webshell/miner/prompt-injection scanner, raw + ZIP/DEFLATE PyTorch `.pt`/`.pkl` Pickle RCE scanner, process lineage invariant auditor, AI Agent/MCP Firewall, encrypted quarantine & 1-click rollback.
- **HWN · Hwanghon (`usn hwn` · `usn-hwn`)**: Watermarked canary & honey-token traps, zero-day ransomware Shannon-entropy + burst `SIGSTOP` freezer (with anti-spoofing `.safetensors`/`.gguf` magic header validation), Cloaked Original Value Masking Vault, Anti-AI Tarpit.
- **Real-Time Guardian (`usn guard` · `usn-guard`)**: Self-heals defender first, applies OS CPU/IO throttling (`nice=10`, macOS `IOPOL_THROTTLE`, Linux `IOPRIO_CLASS_IDLE`), runs OS-native file watching + Linux `fanotify` (`FAN_OPEN_EXEC_PERM` / `FAN_DENY` + exact-PID freeze).
- **Adaptive Crypto (`usn crypto` · `usn-crypto`)**: Tier 1 Light (`ASCON-128a`, `XChaCha20-Poly1305`, `BLAKE3`) → Tier 2 Standard (`AES-256-GCM`, `Argon2id`) → Tier 3 NIST Post-Quantum Hybrid (`X25519 + ML-KEM-768`, `Ed25519 + ML-DSA-65`, `SLH-DSA`).
- **Low-Level & Memory Guard (`usn lowlevel` · `usn-lowlevel`)**: Runtime CPU ISA auto-detection (ARMv8 `NEON/AES/SHA/PAC/BTI`, x86_64 `AES-NI/AVX2/SHA-NI`), 3-page `mmap(PROT_NONE)` + `mlock` + volatile-wipe `GuardedSecret` key vault, `/proc/maps` RWX inspection.
- **Bad-Sector Self-Healing & WORM Backup (`usn storage`, `usn backup`)**: Compact binary `USNFEC01` Reed-Solomon SIMD parity (~25% overhead, heals 25% destroyed sectors), SMART/NVMe telemetry, deduplicated PQC-signed WORM snapshots with per-vault random salt, Zip-Slip path containment, append-only offsite 3-2-1 sync, and single-file `.usnbak` air-gap bundles.
- **Zero-Server Embedded DB (`usn db` · `usn-db`)**: Bundled SQLite 3 (WAL mode, 2MB cache cap) for threat hashes, offline CVEs, incremental scan cache, incidents, and PQC-signed `.usndb` air-gap bundles.
- **Zero-Telemetry & Anonymity (`usn privacy` · `usn-privacy`)**: Zero vendor telemetry/uploads; automatic PII/username/IPv4/IPv6/email/PEM/API-token scrubber for logs and MCP responses (`strict` / `pseudonymous` / `standard`).
- **Built-in Rust MCP Server (`usn mcp` · `usn-mcp`)**: Local `stdio` & hardened remote HTTP (`POST /mcp`, constant-time Bearer auth, loopback-only default, 5s Slowloris timeout, 16-connection cap, PII scrubbing, indirect prompt-injection framing) ready for **Hermes Agent**.

## Quickstart

```bash
usn lowlevel       # CPU ISA auto-opt, OS I/O throttle, mlock/mprotect & fanotify check
usn privacy status # Zero-telemetry & anonymity posture
usn bench          # Run all 13 multidisciplinary verification pillars
usn sbk scan .     # Scan directory (AV, webshells, raw & ZIP-compressed PyTorch .pt models)

# Secure WORM Backup (passphrase via env var or --passphrase-file; never hardcoded)
export USN_BACKUP_PASSPHRASE="YourStrongSecretPassphrase!"
usn backup create --source ./important --vault ./worm_vault --label daily

# Hardened Remote MCP Server for Hermes Agent
export USN_MCP_TOKEN="YourStrongFleetToken"
usn mcp serve-http --bind 127.0.0.1:8787 --scope operator --privacy pseudonymous

# Embedded Ultra-Light Web Dashboard + Live SSE + OpenAPI 3.1 + MCP (Zero Node/React!)
usn dashboard --bind 127.0.0.1:8788 --db ./usulnyuk.db --privacy strict
# -> UI: http://127.0.0.1:8788/  |  SSE: /api/v1/events/stream  |  OpenAPI 3.1: /openapi.json  |  MCP: POST /mcp

# Headless SSH Server Terminal Monitor (htop-style ANSI TUI, zero external UI crates)
usn top --db ./usulnyuk.db --privacy strict

# One-Click Safe AI Client Auto-Integrator (merges MCP + installs SKILL.md with automatic .bak backups)
usn setup-ai --target all --scope readonly --privacy strict --dry-run
usn setup-ai --target all --scope readonly --privacy strict

# Offline / Air-Gap Autonomous Updates (PQC-signed `.usnpack` = DB + YARA) & AI Rule Safety Gate
usn intel export-pack --db ./usulnyuk.db --yara-dir ./rules --out ./offline_2026.usnpack
usn intel apply-pack --pack ./offline_2026.usnpack --db ./usulnyuk.db --yara-out-dir ./rules --pinned-key ./root.pub.json
usn intel verify-rule ./ai_proposed.yar       # Rejects malformed or false-positive-prone AI YARA rules
usn intel triage-packet --db ./usulnyuk.db    # Anonymized Multi-AI Collaborative Triage Packet

# Opt-In Anonymized Emergency Alert Webhook (Default OFF = 100% Zero-Telemetry)
usn alert test --url https://ntfy.sh/your-private-topic --privacy strict
usn guard --watch /var/www --db ./usulnyuk.db --alert-webhook https://ntfy.sh/your-private-topic
```

## Universal AI Platform Integrations (`integrations/`)

Usulnyuk is **CLI-first**, and plugs directly into every major AI platform with **built-in PII anonymization (`--privacy strict`)** and **least-privilege scoping (`--scope readonly` by default)**:

- **Claude Desktop & Claude Code (MCP)**: `integrations/claude/claude_desktop_config.json` (or `claude mcp add usulnyuk -- usn mcp serve --scope readonly --privacy strict`)
- **Gemini CLI & Antigravity (MCP / Extension)**: `integrations/gemini/gemini-extension.json`
- **ChatGPT Custom GPT Actions & OpenAI Agents (OpenAPI 3.1)**: `integrations/chatgpt/openapi_actions.json` (or live `GET /openapi.json` from `usn dashboard`)
- **Hermes Agent (Local stdio & Multi-Server HTTP Fleet)**: `config/hermes_mcp.yaml`
- **Cursor / Windsurf / Generic MCP & Agent Skills**: `integrations/mcp/mcp.json` & `integrations/skill/SKILL.md`


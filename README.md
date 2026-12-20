# Usulnyuk (`usn`) · 어슬녘

Local security for **AI agents and AI hosts**, in one Rust binary. It checks every tool call a coding agent makes before it runs (Claude Code, Codex, Antigravity, Gemini CLI, Cursor), serves read-only security tools over MCP, and scans the code, dependencies and model files those agents work with. Goals, engine roles and how performance is measured: [VISION.md](VISION.md). Changes per release: [CHANGELOG.md](CHANGELOG.md).
Licensed under **Apache-2.0** — free for personal and commercial use.

**Scope.** This repository is the AI-agent side of Usulnyuk:

- **Agent firewall**: `usn setup-ai` installs a pre-execution hook (`usn hook …`) and the MCP server for the AI clients it finds; flagged tool calls ask for approval (Codex: deny).
- **MCP server**: `usn mcp serve --scope readonly --privacy strict` gives agents scans, dependency audits, YARA validation, PII scrubbing and deception checks without changing the system.
- **Plugins and skills**: the Claude plugin, Gemini extension and ChatGPT connector in [`integrations/`](integrations), attached to each release as zips.
- **Threat intel**: `usn intel update` applies the signed daily pack (malware hashes, YARA rules, OSV advisories) that scans and audits use.

The standalone desktop antivirus (one executable with a menu, and the `usn-ca` compromise assessment) is a separate project, **Usulnyuk AV**, built on the same engine crates. `usn` keeps its command-line scanning, quarantine and guard commands for AI hosts and servers.

- **Single Binary**: ~3.3 MB (macOS) / ~4.0 MB (Windows) / ~4.8 MB (static Linux `musl`)
- **Zero Bloat**: ~11–14 MB idle RAM, `0.0%` idle CPU, zero external DB or runtime servers
- **Zero Telemetry**: 100% local execution; automatic PII/IP/key scrubbing (`usn-privacy`) when AI/MCP is enabled
- **Zero Interference**: Automatically yields CPU/disk I/O during gaming, AI model training, and server peaks

---

## Install

Everything installs from this GitHub repository; Usulnyuk is not listed in the Claude plugin directory, which accepts hooks and local MCP servers only from verified organizations.

1. **The `usn` binary** (all clients need it). Download it from the [latest release](https://github.com/arer90/usulnyuk/releases/latest), check it, and put it on your `PATH`:
   ```bash
   gh release download --repo arer90/usulnyuk --pattern 'usn-macos-aarch64' --pattern SHA256SUMS.txt
   shasum -a 256 -c SHA256SUMS.txt --ignore-missing
   gh attestation verify usn-macos-aarch64 --repo arer90/usulnyuk
   install -m 755 usn-macos-aarch64 ~/.local/bin/usn
   ```
   Linux: `usn-linux-x86_64-musl`. Windows: `usn-windows-x86_64.exe`.
2. **Your AI client**:

   | Client | Install |
   |---|---|
   | Claude Code | `/plugin marketplace add arer90/usulnyuk`, then `/plugin install usulnyuk@usulnyuk` (firewall hook, MCP server, skills) |
   | Gemini CLI | `gemini extensions install https://github.com/arer90/usulnyuk` |
   | Codex, Antigravity, Cursor and others | `usn setup-ai --detected-only` (add `--dry-run` to see the changes first) |
   | ChatGPT | The connector in [`integrations/chatgpt`](integrations/chatgpt) looks up package versions, advisories and YARA rules in the signed intel pack; it takes only public identifiers, and `usn` runs locally for everything else |

## Core Capabilities

1. **Self-Protection First (`usn sp`)**: Post-Quantum (`Ed25519 + ML-DSA-65`) pinned-key self-attestation, OS WORM immutable locking (`UF_IMMUTABLE` / `FS_IMMUTABLE_FL`), Reed-Solomon Golden Anchor self-healing, `mlock` + guard-page secret vault, `RLIMIT_CORE=0`, and `systemd`/`launchd` watchdogs.
2. **SBK · Saebyeok (`usn sbk`) — Antivirus, Firewall & Recovery** (blocks and restores):
   - Fast BLAKE3 hash matching, pure-Rust `.yar` YARA engine, webshell/miner/prompt-injection detection, and PyTorch `.pt`/`.pkl` Pickle scanning that lists every import a load would run (raw and ZIP-DEFLATE), finds pickles by content whatever the file is named, and flags a pickle disguised as `.safetensors`/`.json`.
   - **Encrypted Quarantine & 1-Click Rollback**: Isolates detected malware into AES-256-GCM encrypted boxes (`--quarantine`) and restores false positives losslessly (`usn sbk rollback`).
   - Live process behavioral audit (`memfd:`/`(deleted)` fileless exec, server→shell RCE) and AI Agent/MCP firewall.
3. **HWN · Hwanghon (`usn hwn`) — Deception, Detection & Built-in Red-Team** (watches, deceives, tests; leaves file changes to SBK):
   - Host-unique CSPRNG randomized stealth canaries & watermarked honey-tokens.
   - Zero-day ransomware Shannon-entropy + write-burst detector (validates real `.safetensors`/`.gguf` headers to block extension spoofing without disrupting AI training). `usn guard` detects and logs bursts; freezing the writer (`SIGSTOP`) needs its PID, which plain file events do not give, so it is not yet done in `usn guard`. `usn hwn freeze <pid>` freezes a process on demand.
   - Cloaked Original Value Masking Vault + kernel-verified `SO_PEERCRED`/`LOCAL_PEERPID` secret broker.
   - Built-in safe sandboxed 12-scenario MITRE ATT&CK + OWASP Agentic AI Red-Team drill (`usn hwn redteam run`).
4. **Adaptive Crypto, Bad-Sector Self-Healing & WORM Backup (`usn crypto`, `usn storage`, `usn backup`)** — storage healing and backups are SBK's recovery side:
   - Light (`ASCON-128a`, `XChaCha20-Poly1305`, `BLAKE3`) → Standard (`AES-256-GCM`, `Argon2id`) → NIST PQC Hybrid (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA`).
   - Reed-Solomon SIMD parity (`USNFEC01`) healing up to 25% destroyed sectors, plus deduplicated PQC-signed WORM backups and `.usnbak` air-gap bundles.
5. **Lightweight Updates & Optional AI/MCP (`usn intel`, `usn mcp`, `usn dashboard`, `usn setup-ai`)**:
   - Threat intelligence stays **outside** the core binary in compact, PQC-signed `.usndb`/`.usnpack` bundles (hashes, CVEs, `.yar` rules — never raw malware samples).
   - AI-proposed YARA rules must pass deterministic syntax + zero-false-positive verification (`usn intel verify-rule`) before adoption.

---

## Project Tree

```text
usulnyuk/
├── Cargo.toml                  # Workspace manifest (Apache-2.0, hybrid size/SIMD release profile)
├── LICENSE                     # Apache License 2.0
├── NOTICE                      # Attribution & trademark notice
├── TRADEMARK.md                # Official binary & anti-impersonation policy
├── SECURITY.md                 # Security policy & vulnerability disclosure
├── PRIVACY.md                  # Zero-telemetry privacy policy
├── gemini-extension.json       # Root manifest for Gemini CLI Extension Gallery
├── server.json                 # Official MCP Registry manifest
├── crates/
│   ├── usn-cli/                # Single `usn` CLI, 4-role auto-launcher, `usn top` TUI, `setup-ai`
│   ├── usn-sbk/                # SBK (새벽): AV, YARA, Pickle/ZIP `.pt` scanner, quarantine/rollback, agent firewall
│   ├── usn-hwn/                # HWN (황혼): randomized canaries, entropy burst detector, on-demand SIGSTOP, cloaking broker, 12-drill red-team
│   ├── usn-selfprotect/        # PQC pinned attestation, WORM immutable lock, Golden Anchor self-healing
│   ├── usn-guard/              # Real-time daemon, opt-in scrubbed alert webhooks; Linux fanotify module not yet wired in
│   ├── usn-intel/              # Pure-Rust `.yar` engine, MalwareBazaar/OSV feed compiler, `.usnpack`, AI rule gate
│   ├── usn-db/                 # Embedded zero-server SQLite WAL DB (hashes, CVEs, scan cache, incidents)
│   ├── usn-crypto/             # Light (ASCON/XChaCha20) -> Standard (AES-GCM) -> NIST PQC (FIPS 203/204/205)
│   ├── usn-storage/            # SMART/NVMe health telemetry & SIMD Reed-Solomon bad-sector self-healing
│   ├── usn-backup/             # Deduplicated, PQC-signed, WORM-locked 3-2-1 & air-gap `.usnbak` vault
│   ├── usn-vuln/               # Offline CVE (`Cargo.lock`/`requirements.txt`/`package-lock.json`) & port auditor
│   ├── usn-governor/           # Zero-Interference workload governor (Game / AI Training / Server Peak)
│   ├── usn-lowlevel/           # Runtime CPU ISA auto-opt, OS CPU/IO priority syscalls, `mlock`/guard pages
│   ├── usn-privacy/            # Zero-telemetry audit & PII/IP/PEM/token scrubber
│   ├── usn-mcp/                # Built-in Rust MCP server (`stdio` + hardened HTTP, official tool annotations)
│   ├── usn-dashboard/          # Embedded web console (~10 KB HTML, SSE live feed, OpenAPI 3.1, `/mcp`)
│   └── usn-mobile/             # C-ABI/FFI core library for Android & iOS companion shields
├── rules/                      # Custom `.yar` YARA rules (e.g., `custom_ai_server.yar`)
├── scenarios/                  # Online MITRE ATT&CK + OWASP Agentic AI Red-Team catalog
├── keys/intel.pub.json         # Publisher key pinned by `usn intel update`
├── integrations/               # Ready-to-use configs for Claude, Gemini, ChatGPT Actions, MCP, SKILL.md
├── config/                     # Hermes Agent MCP configuration template
├── deploy/                     # Static Linux `musl` Dockerfile, build & server installer scripts
├── ebpf/                       # Linux eBPF LSM reference enforcement hook (`usulnyuk_lsm.bpf.c`)
├── mobile/                     # Android Kotlin VPN & iOS Swift DNS Proxy FFI adapters
└── .github/workflows/          # Multi-OS CI (`ci.yml`) & SLSA-attested release pipeline (`release.yml`)
```

---

## Quickstart

### 1. One-Command Role Modes

| Mode | Command | What Runs Automatically |
|---|---|---|
| **Easy** | `usn start --open-ui` | Auto-init DB, real-time guard, traffic-light local web UI |
| **Dev** | `usn dev` | Project AV/YARA/CVE/Pickle scan + real-time guard + UI |
| **Server** | `usn server` | Headless `enforce` guard + PQC Golden Anchor + `systemd`/`launchd` watchdog |
| **AI Host** | `usn ai --link-ai` | ML model scan + 12/12 OWASP AI drill + safe MCP/OpenAPI console |

Add `--check-only` for a one-shot audit, or `--watch <path>` to target a specific directory.

### 2. Antivirus Scan, Encrypted Quarantine & 1-Click Rollback

```bash
# Initialize local SQLite DB (zero external DB server)
usn db init --path ~/.usulnyuk/usulnyuk.db

# Scan only (AV + YARA + PyTorch .pt/.pkl + incremental cache)
usn sbk scan ./downloads --db ~/.usulnyuk/usulnyuk.db

# Scan and automatically encrypt & quarantine every detected threat
usn sbk scan ./downloads --db ~/.usulnyuk/usulnyuk.db --quarantine ~/.usulnyuk/quarantine

# Inspect quarantined items and restore a false positive losslessly
usn sbk list-quarantine --vault ~/.usulnyuk/quarantine
usn sbk rollback --vault ~/.usulnyuk/quarantine --id <quarantine-id>
```

### 3. Staying Up to Date (Binary & Threat Intelligence)

1. **Engine Binary Updates**: Download the latest official release from GitHub Releases and verify integrity:
   ```bash
   sha256sum -c SHA256SUMS.txt
   gh attestation verify usn-* --owner arer90
   ```
2. **Official Threat-Intel Updates** (daily, signed, local-only):
   ```bash
   # Fetch and apply the latest pack (run daily, e.g. from cron or Task Scheduler)
   usn intel update
   ```
   By default the pack goes to `$USN_HOME/intel` (`~/.usulnyuk/intel`): `usulnyuk.db` and `rules/`.
   `usn vuln audit` (and the MCP `usn_vuln_audit` tool) read the CVE advisories from there, so a
   pinned dependency in `requirements.txt`, `package-lock.json` or `Cargo.lock` that an OSV range
   covers is reported. Python requirements count only when pinned with `==`.
   The publisher key is built into `usn` (from v0.3.0), so it arrives through the attested release
   binary instead of a separate download. For reference, [`keys/intel.pub.json`](keys/intel.pub.json)
   has SHA-256 `d3fe92c451f8639382b031cb48ece26813f9cfa99b9a08c8b61c8d718b10a516`. `--pinned-key`
   (or `USN_INTEL_PINNED_KEY`) is for your own feed.
   - **Source**: the `intel-latest` prerelease of this repository, rebuilt every day at 02:00 UTC.
   - **Contents**: malware hashes, CVE metadata and validated YARA rules. Never malware samples or exploit code.
   - **Checked on your machine before anything is applied**: the hybrid Ed25519 + ML-DSA-65 signature against the pinned key, the 14-day expiry, and that the pack is newer than the last one applied (kept in `<db>.packstate.json`). A replayed, downgraded, stale or re-signed pack is refused, so the download channel needs no trust.
   - Nothing about your machine is sent: the update is a plain HTTPS download through the system `curl`.
   - `--from <file>` applies a pack copied by hand (USB, air-gapped servers).
3. **Your Own Threat DB & YARA Rule Packs (Online or Air-Gap)**:
   - Compile public feeds (MalwareBazaar CSV / OSV CVE JSON) + your own private `.yar` rules into a compact PQC-signed `.usnpack`:
     ```bash
     usn intel compile-feed --db ./feed.db --threat-csv ./bazaar.csv --osv-json ./osv.json --out ./daily.usndb --signing-key ./root.key.json
     usn intel export-pack --db ./feed.db --yara-dir ./private_rules --out ./2026_12.usnpack --signing-key ./root.key.json
     ```
   - Apply verified updates safely to any PC or offline server (pinned key + zero-FP rule validation). Without `--pinned-key`, `apply-pack` accepts only packs signed by the official key built into usn; `--insecure-self-signed` skips the publisher check (testing only):
     ```bash
     usn intel apply-pack --pack ./2026_12.usnpack --db ~/.usulnyuk/usulnyuk.db --yara-out-dir ~/.usulnyuk/rules --pinned-key ./root.pub.json
     ```
   - Validate any AI-proposed YARA rule before accepting it:
     ```bash
     usn intel verify-rule ./proposed.yar
     ```

### 4. Real-Time Monitoring & Optional AI/MCP Integration

```bash
usn top --db ~/.usulnyuk/usulnyuk.db                           # Headless SSH terminal monitor
usn dashboard --db ~/.usulnyuk/usulnyuk.db --privacy strict    # Local web UI + SSE + OpenAPI 3.1
usn setup-ai --target all --detected-only --scope readonly --privacy strict
```

### 5. Guarding AI Coding Agents (Claude Code, Codex, Antigravity)

`usn setup-ai` installs a local `PreToolUse` hook for each agent it finds. The hook runs before every tool call, on your machine only:

| Agent | Hook file | Flagged call | HWN decoy touched |
|---|---|---|---|
| Claude Code | `~/.claude/settings.json` | asks you | denied |
| Codex | `~/.codex/hooks.json` (review it once with `/hooks`) | denied (Codex has no "ask" yet) | denied |
| Antigravity | `~/.gemini/config/hooks.json` | asks you | denied |

- **SBK firewall**: download-and-run, destructive commands, secret-file reads, persistence and security-tool tampering. Set `USN_HOOK_MODE=deny` to block instead of asking.
- **HWN tripwire**: `usn hwn deploy-traps <dir>` and `usn guard` register every decoy they plant in `~/.usulnyuk/hwn_registry.json`. An agent that opens a decoy file, or puts a decoy value into a command, a written file, a patch or an MCP call, is blocked: no legitimate task ever needs them.
- **Self-check**: run `usn self pin` right after a verified install or upgrade. If the usn binary later differs from the pin, every hook call asks you (Codex shows a warning) and `usn mcp serve` logs a warning, until you verify and re-pin. `usn self verify` exits 0 match, 1 not pinned, 2 mismatch. This makes partial tampering visible; a binary replaced wholesale can skip its own check, so also verify releases with `gh attestation verify`.

Ready-made files live in `integrations/claude/plugin/hooks/`, `integrations/codex/` and `integrations/antigravity/`.

---

## Build from Source

```bash
cargo build --release --bin usn                                    # every command (same as release binaries)
cargo build --release --bin usn --no-default-features              # scanner, deception, guard, hooks only
cargo build --release --bin usn --no-default-features --features mcp  # + `usn mcp`, `usn setup-ai`
cargo test --workspace
```

The Claude plugin, Gemini extension and MCP configs need `mcp`. In a smaller build, a command whose feature was left out exits with a message naming the feature to add.

See [SECURITY.md](SECURITY.md), [PRIVACY.md](PRIVACY.md), and [TRADEMARK.md](TRADEMARK.md).

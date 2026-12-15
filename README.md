# Usulnyuk (`usn`) · 어슬녘

Ultra-light, self-defending, self-evolving Rust security engine built for **servers** and **AI-era attacks**.

> **3.2 MB** single binary · **~12 MB** RAM · **0.0%** idle CPU · **Zero** external DB/runtime · **100%** offline-capable

---

## How It Works

```mermaid
flowchart LR
    SP["Tier-0 Self-Protect<br/>PQC Anchor · WORM · mlock"] --> CORE

    subgraph CORE["usn Single Binary (3.2 MB)"]
        direction TB
        SBK["SBK · 새벽 (Defense)<br/>AV · YARA · Pickle .pt · Agent Firewall"]
        HWN["HWN · 황혼 (Deception & Red-Team)<br/>Canary · SIGSTOP Freeze · Original Masking · 12 Drills"]
        GOV["Governor<br/>Game / AI Training / Peak Auto-Yield"]
    end

    CORE --> HEAL["Storage & Backup<br/>Bad-Sector Reed-Solomon · WORM Vault"]
    CORE --> EVOLVE["Self-Evolving Loop<br/>Offline .usnpack / AI Rule Gate"]
```

### Self-Evolving Loop (Offline-First + Optional AI)

```mermaid
flowchart LR
    A["Guard / Scan<br/>Local SQLite DB"] --> B["Scrub PII<br/>Zero-Telemetry"]
    B --> C1["Offline / Air-Gap<br/>PQC-signed .usnpack"]
    B --> C2["Optional Multi-AI<br/>Claude · Gemini · ChatGPT · Local LLM"]
    C1 --> G["Deterministic Gate<br/>verify-rule (0 FP) + 12/12 Red-Team"]
    C2 --> G
    G --> D["Atomic Update<br/>Stronger SBK & HWN"]
```

---

## Modules at a Glance

| Module | Role | Key Commands |
|---|---|---|
| **Self-Protect** | Protects & heals itself first (PQC + WORM + Reed-Solomon + `mlock`) | `usn sp`, `usn storage`, `usn backup` |
| **SBK (새벽)** | AV, YARA, webshells, `.pt`/`.pkl` AI backdoors, Agent firewall, CVE | `usn sbk scan`, `usn sbk processes`, `usn vuln audit` |
| **HWN (황혼)** | Canaries, ransomware `SIGSTOP` freeze, secret cloaking, 12-scenario Red-Team | `usn hwn`, `usn hwn redteam run` |
| **Ops & Evolve** | Real-time guard, SSH TUI, web UI, offline `.usnpack`, optional MCP/AI | `usn guard`, `usn top`, `usn dashboard`, `usn intel`, `usn setup-ai` |

---

## Quickstart

### 1. Standalone (No AI · No Internet)
```bash
usn db init --path ~/.usulnyuk/usulnyuk.db
usn sbk scan . --db ~/.usulnyuk/usulnyuk.db   # AV + YARA + PyTorch .pt/.pkl
usn sbk processes                             # Live process hacking audit
usn hwn redteam run                           # 12/12 self-check drill
```

### 2. Real-Time Server Guard & Monitor
```bash
# Background protection (auto-yields during gaming / AI training / server peak)
usn guard --watch /srv/app --mode freeze --db ~/.usulnyuk/usulnyuk.db

# Headless SSH monitor (htop-style) or local web console (SSE + OpenAPI 3.1)
usn top --db ~/.usulnyuk/usulnyuk.db
usn dashboard --db ~/.usulnyuk/usulnyuk.db --privacy strict
```

### 3. Offline Update & Recovery
```bash
# Bad-sector self-healing & WORM backup
usn storage protect ./data.db && usn storage heal ./data.db
USN_BACKUP_PASSPHRASE="strong-pass" usn backup create --source ./srv --vault ./vault

# Air-gap PQC-signed update pack (DB + YARA) & AI rule safety check
usn intel apply-pack --pack ./offline.usnpack --db ~/.usulnyuk/usulnyuk.db --pinned-key ./root.pub.json
usn intel verify-rule ./proposed.yar
```

### 4. Optional AI / MCP Integration (Claude · Gemini · ChatGPT · Hermes · Cursor)
```bash
# Auto-merges MCP configs with automatic .bak backups (readonly + strict PII scrub)
usn setup-ai --target all --scope readonly --privacy strict
```

Configs & manifests live in `integrations/` (`claude`, `gemini`, `chatgpt`, `mcp`, `skill`) and `config/hermes_mcp.yaml`.

---

## Build
```bash
cargo build --release --bin usn
cargo test --workspace
```

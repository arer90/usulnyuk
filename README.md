# Usulnyuk (`usn`) · 어슬녘

Ultra-light, self-defending, self-evolving Rust security engine for **servers**, **developers**, **AI hosts**, and **everyday users**.

> **3.2 MB** single binary · **~12 MB** RAM · **0.0%** idle CPU · **Zero** external DB/runtime · **100%** offline-capable

---

## Architecture

```mermaid
flowchart LR
    SP["Self-Protect<br/>PQC Anchor · WORM · mlock"] --> CORE
    subgraph CORE["usn Single Binary (3.2 MB)"]
        direction TB
        SBK["SBK · 새벽 (Defense)<br/>AV · YARA · Pickle .pt · Agent Firewall"]
        HWN["HWN · 황혼 (Deception & Red-Team)<br/>Canary · SIGSTOP Freeze · Masking · 12 Drills"]
        GOV["Governor<br/>Game / AI Training / Peak Auto-Yield"]
    end
    CORE --> HEAL["Storage & Backup<br/>Bad-Sector Reed-Solomon · WORM"]
    CORE --> EVO["Self-Evolving Loop<br/>Offline .usnpack / AI Rule Gate"]
```

---

## 1-Command Modes (Pick Your Role)

| Mode | Command | Who It's For | What Runs Automatically |
|---|---|---|---|
| **Easy** | `usn start --open-ui` | Non-experts / Desktop | Auto-init DB + real-time guard + traffic-light web UI |
| **Dev** | `usn dev` | Developers | Workspace AV/YARA/CVE/Pickle scan + live guard + UI |
| **Server** | `usn server` | Linux/macOS Servers | Headless `enforce` guard + PQC Golden Anchor + watchdog unit |
| **AI** | `usn ai --link-ai` | AI/ML & Agent Hosts | ML model scan + 12/12 OWASP AI drill + safe MCP/OpenAPI console |

> Add `--check-only` to any mode for a fast one-shot audit, or `--link-ai` to auto-connect only installed AI apps in safe `readonly + strict` mode.

---

## Keyword Map

| Keyword | Meaning | Common Commands |
|---|---|---|
| **`start` / `easy`** | Non-expert 1-click shield | `usn start --open-ui` |
| **`dev`** | Developer project & code guard | `usn dev`, `usn vuln audit .` |
| **`server`** | Headless server enforce mode | `usn server`, `usn top` |
| **`ai`** | AI/ML & Agentic defense mode | `usn ai --link-ai`, `usn setup-ai --detected-only` |
| **`sbk` (새벽)** | Blue Team defense & recovery | `usn sbk scan .`, `usn sbk processes`, `usn sbk agent-guard` |
| **`hwn` (황혼)** | Deception, freeze & Red-Team | `usn hwn deploy-traps`, `usn hwn redteam run` |
| **`sp`** | Self-protection & anti-tamper | `usn sp status`, `usn sp anchor-seal`, `usn sp lock` |
| **`storage` / `backup`** | Bad-sector heal & WORM backup | `usn storage protect/heal`, `usn backup create/restore` |
| **`intel`** | Offline `.usnpack` & AI rule gate | `usn intel apply-pack`, `usn intel verify-rule` |
| **`top` / `dashboard`** | Live TUI & local web console | `usn top`, `usn dashboard --privacy strict` |

---

## Self-Evolving Loop (Offline-First + Safe AI)

```mermaid
flowchart LR
    A["Guard / Scan"] --> B["PrivacyScrubber<br/>Zero-Telemetry"]
    B --> C1["Offline .usnpack<br/>PQC Pinned-Key"]
    B --> C2["Optional AI<br/>Claude · Gemini · ChatGPT · Ollama"]
    C1 --> G["verify-rule (0 FP)<br/>+ 12/12 Red-Team Gate"]
    C2 --> G
    G --> D["Atomic Update"]
```

- **No AI / No Internet**: 100% autonomous; updates via PQC-signed `.usnpack` (`usn intel apply-pack --pinned-key`).
- **With AI / Internet**: Always loopback/SSH/Tailscale + `--scope readonly --privacy strict`; AI rules must pass `usn intel verify-rule`.

---

## Build & Verify Official Releases
```bash
cargo build --release --bin usn
cargo test --workspace

# Verify official GitHub Release binary (anti-impersonation)
sha256sum -c SHA256SUMS.txt
gh attestation verify usn-* --owner arer90
```

See [SECURITY.md](SECURITY.md), [PRIVACY.md](PRIVACY.md), and [TRADEMARK.md](TRADEMARK.md).

---
name: usulnyuk-security
description: Use when auditing AI agent commands for prompt injection/exfiltration, scrubbing PII or secrets from logs, running MITRE ATT&CK / OWASP Agentic AI red-team drills, demonstrating HWN value-masking deception, or guiding local Usulnyuk (`usn`) CLI installation and defense workflows.
---

# Usulnyuk Security Operations

Usulnyuk (`usn`) pairs two complementary security engines:
- **SBK (Saebyeok / 새벽)**: Antivirus, AI-agent firewall, deterministic YARA verification, and strict PII/secret scrubbing.
- **HWN (Hwanghon / 황혼)**: Cloaked original-value deception masking and isolated red-team resilience drills.

## Live Stateless MCP Tools

Always invoke the connected `usulnyuk` MCP server tools directly instead of guessing verdicts:

1. **AI Agent Firewall (`usn_sbk_eval_agent_action`)**
   - Pass `tool` (e.g., `shell`, `read_file`, `http`) and `action` (the exact proposed command, path, or payload).
   - Report the verdict, risk level, matched policy rationale, and a safer alternative if blocked.
2. **PII & Secret Scrubbing (`usn_privacy_scrub`)**
   - Pass raw log text or diagnostic output in `text` before sharing or summarizing externally.
   - Return the scrubbed text verbatim and list categories redacted (IPs, tokens, PEM keys, emails, usernames).
3. **YARA Rule Validation (`usn_intel_verify_yara`)**
   - Pass complete YARA rule source in `rule` to verify syntax and reject short, over-broad false-positive literals.
4. **HWN Deception Masking Demo (`usn_hwn_cloak_demo`)**
   - Demonstrate how trusted callers retrieve real values while untrusted or hijacked AI sessions receive watermarked decoys.
5. **Isolated 12-Scenario Red-Team Drill (`usn_hwn_redteam_run`)**
   - Pass `category`: `"all"`, `"mitre"`, `"owasp-ai"`, or `"resilience"` and summarize pass/fail coverage concisely.

## Local Offline Endpoint & Server Defense

When the user needs local file scanning, malware quarantine, self-healing protection, or PQC-signed `.usnpack` offline rule updates (which the stateless cloud API intentionally blocks for privacy), guide them to install the single ~3.3 MB Rust binary from `https://github.com/arer90/usulnyuk/releases` and run:
- `usn start` — guided beginner defense mode
- `usn dev` — developer workstation protection + local AI firewall
- `usn server` — headless server guardian & stealth canary traps
- `usn sbk scan <path> --quarantine` — local antivirus scan and quarantine (`usn sbk rollback` to restore)
- `usn setup-ai` — register local `usn` MCP server across Claude, Gemini, Cursor, and Codex

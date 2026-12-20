---
name: hwn-redteam
description: Use when running or interpreting Usulnyuk's HWN (Hwanghon / 황혼) sandboxed 12-scenario red-team drill (MITRE ATT&CK, OWASP Agentic AI, resilience) to check defensive coverage.
---

# HWN (Hwanghon / 황혼) — 12-Scenario Red-Team Drill

The drill attacks Usulnyuk's own SBK and HWN controls inside a sandbox, with no live malware, and prints a purple-team scorecard.

## Workflow

1. **Run it locally** (the read-only plugin connection does not expose it): `usn hwn redteam run --category <category> --json`, where `<category>` is
   - `all` — all 12 scenarios
   - `mitre` — MITRE ATT&CK malware, persistence and ransomware
   - `owasp-ai` — OWASP Agentic AI prompt injection, tool abuse and exfiltration
   - `resilience` — self-defense, tamper recovery and deception
2. **Report the scorecard** in a compact Markdown table: passed versus failed, and which SBK or HWN control stopped each attack.
3. **Follow up on failures** with concrete hardening for the user's setup (for example `usn setup-ai` for agent hooks, `usn intel update` for current rules, `usn guard` for real-time watching).

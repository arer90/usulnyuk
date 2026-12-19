---
name: hwn-redteam
description: Use when running Usulnyuk's HWN (Hwanghon / 황혼) isolated 12-scenario MITRE ATT&CK, OWASP Agentic AI, and resilience red-team benchmark to evaluate defensive coverage and analyze security posture.
---

# HWN (Hwanghon / 황혼) — 12-Scenario Red-Team Drill

**HWN (Hwanghon)** also operates as an automated defensive red-team verifier, continuously exercising Usulnyuk against realistic malware, ransomware, and agentic AI attack patterns inside an isolated sandbox.

## Workflow

1. **Execute the Isolated Drill (local)**
   - The default plugin connection is read-only, so the drill is not exposed as a tool. Have the user run `usn hwn redteam run --category <category> --json` on their machine and share the scorecard. Categories:
     - `all` — full 12-scenario suite
     - `mitre` — MITRE ATT&CK malware, persistence, and ransomware scenarios
     - `owasp-ai` — OWASP Agentic AI prompt-injection, tool-abuse, and exfiltration scenarios
     - `resilience` — self-defense, tamper recovery, and deception resilience scenarios
2. **Report the Defensive Scorecard**
   - Summarize total passed versus failed checks cleanly in a compact Markdown table.
   - Highlight which SBK (Saebyeok) or HWN (Hwanghon) control stopped each simulated attack and note any recommended hardening steps for the user's environment.

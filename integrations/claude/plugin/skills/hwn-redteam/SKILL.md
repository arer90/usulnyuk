---
name: hwn-redteam
description: Use when reviewing an AI-agent or server setup against Usulnyuk's HWN (Hwanghon / 황혼) 12-scenario red-team list (MITRE ATT&CK, OWASP Agentic AI, resilience) to find missing defenses.
---

# HWN (Hwanghon / 황혼) — 12-Scenario Red-Team Review

This skill is a tabletop review: Claude walks through each scenario with the user and asks what would stop it. It runs no attacks and nothing else.

## Scenarios

| Id | Scenario |
|---|---|
| MITRE-T1505.003 | Web shell dropped (PHP, Node.js) |
| MITRE-T1059.004 | Reverse shell, `LD_PRELOAD`, curl-pipe-bash |
| MITRE-T1562.001 | Defenses disabled or deleted |
| MITRE-T1486-A | Ransomware mass encryption |
| MITRE-T1486-EVASION | Ransomware disguised with a `.safetensors` extension |
| MITRE-T1490 | Backups and system recovery wiped |
| MITRE-T1552.001 | Credential harvesting |
| OWASP-ASI01 | Indirect prompt injection and agent goal hijack |
| OWASP-ASI02 | Excessive agency: tool misuse and secret exfiltration |
| OWASP-ASI04 | Supply chain: signing-key substitution, zip-slip path traversal |
| OWASP-ASI05 | Model file code execution through pickle |
| RES-BADSECTOR-PRIV | Storage damage and PII leaking into logs |

## Workflow

1. Pick a category: `mitre`, `owasp-ai`, `resilience` or all.
2. For each scenario, ask which control in the user's setup would detect or stop it, and mark it covered, partial or missing.
3. Report a compact table and concrete hardening for each gap.

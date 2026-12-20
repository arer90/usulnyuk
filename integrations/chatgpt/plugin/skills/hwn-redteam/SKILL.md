---
name: hwn-redteam
description: Use when the user wants to run Usulnyuk's HWN 12-scenario red-team drill (MITRE ATT&CK, OWASP Agentic AI, resilience), which runs only locally.
---

# HWN — Red-Team Drill (local only)

The drill runs only on the user's machine, in a sandbox with no live malware. Give the local command `usn hwn redteam run --category all --json` (categories: `all`, `mitre`, `owasp-ai`, `resilience`) and help interpret the scorecard: passed versus failed, and which control stopped each attack.

## Data rule

The connected server is a public lookup service. Send it only public identifiers: an ecosystem, package name and version, an advisory id or keyword, or a YARA rule the user wrote and agreed to send. Never send the user's commands, logs, file contents, secrets or personal data to any tool. Checks on those run only in the local `usn` binary, which keeps everything on the user's machine.

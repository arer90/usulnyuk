---
name: sbk-firewall
description: Use when the user asks how Usulnyuk's SBK (Saebyeok / 새벽) agent firewall judges risky AI-agent commands, or wants to check their own agent's commands locally.
---

# SBK (Saebyeok / 새벽) — Agent Firewall

1. Explain what the firewall flags: download-and-execute, command substitution, environment exfiltration, secret-key reads and destructive deletes, while normal builds pass.
2. Explain verdicts. Flagged reasons read ``Tool `x` [category] detail``; categories are `destructive`, `download-exec`, `encoded-exec`, `obfuscated-exec`, `exfiltration`, `reverse-shell`, `persistence`, `defense-evasion`, `secret-access`, `nesting` and `oversized`.
3. To check the user's own agent locally, give these commands:
   - `usn setup-ai --detected-only` installs the MCP server and the pre-execution hook for the AI clients found on the machine (Claude Code, Codex, Antigravity, Gemini CLI, Cursor). `--dry-run` previews the changes.
   - `usn sbk agent-guard --tool Bash --action "<command>"` checks a single command in a terminal.

## Data rule

The connected server is a public lookup service. Send it only public identifiers: an ecosystem, package name and version, an advisory id or keyword, or a YARA rule the user wrote and agreed to send. Never send the user's commands, logs, file contents, secrets or personal data to any tool. Checks on those run only in the local `usn` binary, which keeps everything on the user's machine.

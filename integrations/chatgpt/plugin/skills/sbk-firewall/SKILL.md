---
name: sbk-firewall
description: Use when the user asks how Usulnyuk's SBK (Saebyeok / 새벽) agent firewall judges risky AI-agent commands, or wants to check their own agent's commands locally.
---

# SBK (Saebyeok / 새벽) — Agent Firewall Demo

1. Call `usn_demo_agent_firewall` to show real verdicts for built-in samples: a safe build, download-and-execute, command substitution, environment exfiltration, a secret-key read and a destructive delete.
2. Explain each verdict. Flagged reasons read ``Tool `x` [category] detail``; categories are `destructive`, `download-exec`, `encoded-exec`, `obfuscated-exec`, `exfiltration`, `reverse-shell`, `persistence`, `defense-evasion`, `secret-access`, `nesting` and `oversized`.
3. To check the user's own agent locally, give these commands (`usn_local_setup` lists them too):
   - `usn setup-ai --detected-only` installs the MCP server and the pre-execution hook for the AI clients found on the machine (Claude Code, Codex, Antigravity, Gemini CLI, Cursor). `--dry-run` previews the changes.
   - `usn sbk agent-guard --tool Bash --action "<command>"` checks a single command in a terminal.

## Data rule

The connected server is a public demo. It runs the real engine only on built-in samples and does not accept user data. Never send the user's commands, logs, rules, file contents, secrets or personal data to any tool. For real checks, point the user to the local `usn` binary, which keeps everything on their machine (`usn_local_setup` returns the commands).

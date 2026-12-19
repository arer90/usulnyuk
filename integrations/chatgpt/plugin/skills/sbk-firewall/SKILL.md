---
name: sbk-firewall
description: Use when the user asks how Usulnyuk's SBK (Saebyeok / 새벽) agent firewall judges risky AI-agent commands, or wants to check their own commands locally.
---

# SBK (Saebyeok / 새벽) — Agent Firewall Demo

1. Call `usn_demo_agent_firewall` to show real verdicts for built-in samples: a safe build, download-and-execute, command substitution, environment exfiltration, a secret-key read and a destructive delete.
2. Explain each verdict's category and reason.
3. To check the user's own commands, give the local commands from `usn_local_setup`: `usn mcp serve` for MCP clients, and `usn hook claude-pre-tool-use` to check every command before it runs in Claude Code.

## Data rule

The connected server is a public demo. It runs the real engine only on built-in samples and does not accept user data. Never send the user's commands, logs, rules, file contents, secrets or personal data to any tool. For real checks, point the user to the local `usn` binary, which keeps everything on their machine (`usn_local_setup` returns the commands).

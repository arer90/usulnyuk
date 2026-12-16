---
name: sbk-firewall
description: Use when auditing AI agent commands, tool calls, or prompts for prompt injection, secret exfiltration, or destructive execution risks using Usulnyuk's SBK (Saebyeok / 새벽) AI-agent firewall, or when guiding local SBK antivirus and self-defense workflows.
---

# SBK (Saebyeok / 새벽) — AI Firewall and Defense

**SBK (Saebyeok)** is the defensive half of Usulnyuk: protecting hosts, models, and AI agents from malware, prompt injection, credential theft, and destructive tool execution.

## Workflow

1. **Evaluate Proposed Agent Actions (`usn_sbk_eval_agent_action`)**
   - Always call the `usn_sbk_eval_agent_action` MCP tool with the exact `tool` name (for example `shell`, `read_file`, or `http`) and proposed `action` string.
   - Never guess a safety verdict without invoking the tool.
2. **Present the Verdict Clearly**
   - Report whether the action is allowed or blocked, its risk level, and the matched security policy reason.
   - When blocked, explain the concrete threat (such as secret exfiltration, indirect prompt injection, or destructive execution) and suggest a safer, least-privilege alternative.
3. **Local Endpoint Antivirus and Quarantine**
   - Because the remote MCP server is strictly stateless and read-only, direct users who need local file scanning, malware quarantine, rollback, or binary self-protection to the official Usulnyuk guide at https://github.com/arer90/usulnyuk#readme.

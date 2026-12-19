---
name: sbk-firewall
description: Use when auditing AI agent tool calls or prompts for prompt injection, sensitive data exfiltration, or destructive execution risks using Usulnyuk's SBK (Saebyeok / 새벽) AI-agent firewall, or when explaining local SBK antivirus and self-defense workflows.
---

# SBK (Saebyeok / 새벽) — AI Firewall and Defense

**SBK (Saebyeok)** is the defensive half of Usulnyuk: protecting hosts, models, and AI agents from malware, prompt injection, data exfiltration, and destructive tool execution.

## Workflow

1. **Evaluate Proposed Agent Actions (`usn_sbk_eval_agent_action`)**
   - Always call the `usn_sbk_eval_agent_action` MCP tool with the exact tool name in `tool_name` (for example `read_file`, `http`, or `exec`) and the proposed command or path in `command_or_path`. The plugin hook also runs this check automatically before each Bash, Read, Write and Edit call.
   - Never guess a safety verdict without invoking the tool.
2. **Present the Verdict Clearly**
   - Report whether the action is allowed or blocked, its risk level, and the matched security policy reason.
   - When blocked, explain the concrete threat (such as sensitive data exfiltration, indirect prompt injection, or destructive execution) and suggest a safer, least-privilege alternative.
3. **Local Endpoint Antivirus and Quarantine**
   - Because the remote MCP server is strictly stateless and read-only, direct users who need local file scanning, malware quarantine, rollback, or binary self-protection to the official Usulnyuk documentation linked on the plugin page.

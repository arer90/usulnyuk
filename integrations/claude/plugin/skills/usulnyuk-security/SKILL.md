---
name: usulnyuk-security
description: Use when auditing AI agent tool proposals for prompt injection or data exfiltration, anonymizing sensitive logs, demonstrating HWN value-masking deception, running isolated MITRE ATT&CK and OWASP Agentic AI red-team drills, or pointing users to Usulnyuk local defense documentation.
---

# Usulnyuk Security Operations

Usulnyuk pairs two complementary security engines:

- **SBK (Saebyeok)**: Antivirus, AI-agent firewall, deterministic YARA rule validation, and strict PII and credential scrubbing.
- **HWN (Hwanghon)**: Cloaked original-value deception masking and isolated resilience red-team drills.

## Live Stateless MCP Tools

Always invoke the connected `usulnyuk` remote MCP server tools directly rather than guessing results:

1. **AI Agent Firewall (`usn_sbk_eval_agent_action`)**
   - Pass the proposed `tool` name and `action` string to evaluate prompt-injection, secret-exfiltration, or destructive execution risk.
   - Report the verdict, risk level, policy rationale, and a safer alternative when blocked.
2. **PII and Secret Scrubbing (`usn_privacy_scrub`)**
   - Pass raw log text in `text` before sharing or summarizing diagnostic output externally.
   - Return the redacted text cleanly and summarize which sensitive categories were scrubbed.
3. **YARA Rule Validation (`usn_intel_verify_yara`)**
   - Pass a complete YARA rule in `rule` to verify syntax and check for overly broad false-positive strings.
4. **HWN Deception Masking Demo (`usn_hwn_cloak_demo`)**
   - Illustrate how trusted callers access real values while untrusted or hijacked sessions receive watermarked decoys.
5. **Isolated 12-Scenario Red-Team Drill (`usn_hwn_redteam_run`)**
   - Pass `category` (`all`, `mitre`, `owasp-ai`, or `resilience`) and summarize pass/fail coverage concisely.

## Local Offline Endpoint and Server Defense

The cloud MCP endpoint is strictly read-only and stateless for privacy. When a user needs local file scanning, malware quarantine, self-protection, or offline post-quantum signed rule packs, direct them to the official Usulnyuk documentation and release instructions at https://github.com/arer90/usulnyuk#readme.

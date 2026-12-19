# Usulnyuk (어슬녘)

Usulnyuk is an ultra-light, zero-telemetry security and AI defense toolkit organized around two complementary engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated resilience red-team benchmarks.

## Capabilities

- **SBK Firewall (`sbk-firewall`)**: Evaluates proposed AI-agent tool actions for prompt injection, sensitive data exfiltration, and destructive execution risk.
- **SBK YARA and Privacy (`sbk-yara-privacy`)**: Validates YARA malware and ransomware rules for syntax and false-positive safety, and scrubs sensitive PII and IP addresses from diagnostic logs.
- **HWN Deception (`hwn-deception`)**: Demonstrates cloaked original-value masking with watermarked decoys against hijacked AI sessions and explains stealth canary defenses.
- **HWN Red-Team (`hwn-redteam`)**: Provides an isolated 12-scenario MITRE ATT&CK, OWASP Agentic AI, and resilience security scorecard.

## How it runs

Everything runs locally through the `usn` binary on your PATH; requests, logs and code never leave your machine.

- **MCP tools** start `usn mcp serve --scope readonly --privacy strict`.
- **Pre-execution check**: a `PreToolUse` hook passes each Bash, PowerShell, Read, Write and Edit call to `usn hook claude-pre-tool-use`. Normal work passes silently; flagged calls (destructive deletes, download-and-execute, secret reads or exfiltration, persistence, defense evasion) ask for your approval first. Set `USN_HOOK_MODE=deny` to block them instead.
- If `usn` is not found, the hook reports an error and the call proceeds, so the plugin never locks you out.

## License

Licensed under the Apache License, Version 2.0.

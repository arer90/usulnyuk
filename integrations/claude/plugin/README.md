# Usulnyuk (어슬녘)

Usulnyuk is an ultra-light, zero-telemetry security and AI defense toolkit organized around two complementary engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated resilience red-team benchmarks.

## Install

Needs the `usn` binary on your `PATH` ([releases](https://github.com/arer90/usulnyuk/releases/latest)). Then, in Claude Code:

```
/plugin marketplace add arer90/usulnyuk
/plugin install usulnyuk@usulnyuk
```

## Capabilities

- **SBK Firewall (`sbk-firewall`)**: judges proposed agent actions (destructive deletes, download-and-execute, encoded or obfuscated execution, exfiltration, reverse shells, persistence, defense evasion, secret reads).
- **SBK Scan and Audit (`sbk-scan-audit`)**: malware, webshell and malicious AI-model scans, dependency audits against OSV advisories for PyPI, npm and crates.io, signed daily threat-intel updates, download checks and Linux/macOS compromise assessment.
- **SBK YARA and Privacy (`sbk-yara-privacy`)**: validates YARA rules (syntax, over-broad strings, benign-corpus hits) and scrubs PII, IP addresses, keys and tokens from logs.
- **HWN Deception (`hwn-deception`)**: cloaked original-value masking with watermarked decoys, plus ransomware canary traps.
- **HWN Red-Team (`hwn-redteam`)**: a sandboxed 12-scenario MITRE ATT&CK, OWASP Agentic AI and resilience scorecard.

## How it runs

Everything runs locally through the `usn` binary on your PATH ([releases](https://github.com/arer90/usulnyuk/releases)); requests, logs and code never leave your machine.

- **MCP tools** start `usn mcp serve --scope readonly --privacy strict`: read-only checks and scans, nothing that changes your system.
- **Pre-execution check**: a `PreToolUse` hook passes each Bash, PowerShell, Read, Write, Edit, MultiEdit, NotebookEdit, Grep, Glob and WebFetch call, and every MCP tool call, to `usn hook claude-pre-tool-use`. Normal work passes silently; flagged calls ask for your approval first. Set `USN_HOOK_MODE=deny` to block them instead. The firewall also asks before an agent edits hook configs, the `usn` binary or `~/.usulnyuk`.
- **Threat intel**: run `usn intel update` (daily is fine). The pack is verified against the publisher key built into `usn`; dependency audits then use its OSV advisories.
- If `usn` is not found, the hook reports an error and the call proceeds, so the plugin never locks you out.

## License

Licensed under the Apache License, Version 2.0.

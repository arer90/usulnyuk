# Usulnyuk (어슬녘)

Usulnyuk is an ultra-light, zero-telemetry security and AI defense toolkit organized around two complementary engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated resilience red-team benchmarks.

## Directory edition

This is the Claude plugin directory edition: skills only. It has no hooks and no MCP server and uploads nothing. The only network use is `usn intel update`, which downloads the signed threat-intel pack from this project's GitHub releases. The skills tell Claude how to use the `usn` binary ([releases](https://github.com/arer90/usulnyuk/releases/latest)) on your own machine.

The full plugin, with the pre-execution firewall hook and the local read-only MCP server, installs from GitHub:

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

- Checks run locally through `usn` on your PATH; files, logs and code are not uploaded. `usn intel update` (daily is fine) downloads the signed threat-intel pack from GitHub.

## License

Licensed under the Apache License, Version 2.0.

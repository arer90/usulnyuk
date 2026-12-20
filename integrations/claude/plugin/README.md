# Usulnyuk (어슬녘)

Usulnyuk is an ultra-light, zero-telemetry security and AI defense toolkit organized around two complementary engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated resilience red-team benchmarks.

## Directory edition

This is the Claude plugin directory edition: read-only skills. It has no hooks and no MCP server. The skills only run read-only `usn` checks on your own machine: they do not download anything, upload anything, or change files or settings. `usn` itself comes from this project's [GitHub releases](https://github.com/arer90/usulnyuk/releases/latest).

Threat-intel updates, quarantine, canary traps, real-time watching and the pre-execution firewall hook change the machine, so this edition leaves them out; the project README on GitHub describes them.

## Capabilities

- **SBK Firewall (`sbk-firewall`)**: judges proposed agent actions (destructive deletes, download-and-execute, encoded or obfuscated execution, exfiltration, reverse shells, persistence, defense evasion, secret reads).
- **SBK Scan and Audit (`sbk-scan-audit`)**: malware, webshell and malicious AI-model scans, dependency audits against OSV advisories for PyPI, npm and crates.io and download checks.
- **SBK YARA and Privacy (`sbk-yara-privacy`)**: validates YARA rules (syntax, over-broad strings, benign-corpus hits) and scrubs PII, IP addresses, keys and tokens from logs.
- **HWN Deception (`hwn-deception`)**: cloaked original-value masking with watermarked decoys, and checks of existing canary traps.
- **HWN Red-Team (`hwn-redteam`)**: a sandboxed 12-scenario MITRE ATT&CK, OWASP Agentic AI and resilience scorecard.

## How it runs

- Checks run locally through `usn` on your PATH and only read: files, logs and code are not uploaded, and nothing is downloaded or changed.

## License

Licensed under the Apache License, Version 2.0.

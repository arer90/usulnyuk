# Usulnyuk (어슬녘)

Usulnyuk is an ultra-light, zero-telemetry security and AI defense toolkit organized around two complementary engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated resilience red-team benchmarks.

## Directory edition

This is the Claude plugin directory edition. It has no hooks and runs nothing on your machine by itself:

- **Skills** tell Claude how to use the local `usn` binary ([releases](https://github.com/arer90/usulnyuk/releases/latest)) when you run it yourself.
- **MCP server**: the public demo endpoint `https://usulnyuk-usn-cli.vercel.app/mcp` (`usn_demo_agent_firewall`, `usn_demo_yara_validation`, `usn_hwn_cloak_demo`, `usn_local_setup`). It runs fixed sample checks only, does not accept or store your data, and needs no account.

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

- The demo MCP server receives only the tool arguments Claude sends it; send it sample text, never your own files, logs or secrets.
- Real checks run locally through `usn` on your PATH; requests, logs and code never leave your machine. Run `usn intel update` (daily is fine) for current threat intel.

## License

Licensed under the Apache License, Version 2.0.

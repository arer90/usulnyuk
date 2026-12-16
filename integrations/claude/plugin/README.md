# Usulnyuk (어슬녘)

Usulnyuk is an ultra-light, zero-telemetry security and AI defense toolkit organized around two complementary engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated resilience red-team benchmarks.

## Capabilities

- **SBK Firewall (`sbk-firewall`)**: Evaluates proposed AI-agent tool actions for prompt injection, sensitive data exfiltration, and destructive execution risk.
- **SBK YARA and Privacy (`sbk-yara-privacy`)**: Validates YARA malware and ransomware rules for syntax and false-positive safety, and scrubs sensitive PII and IP addresses from diagnostic logs.
- **HWN Deception (`hwn-deception`)**: Demonstrates cloaked original-value masking with watermarked decoys against hijacked AI sessions and explains stealth canary defenses.
- **HWN Red-Team (`hwn-redteam`)**: Provides an isolated 12-scenario MITRE ATT&CK, OWASP Agentic AI, and resilience security scorecard.

## License

Licensed under the Apache License, Version 2.0.

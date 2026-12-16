# Usulnyuk (어슬녘) Claude Plugin

Usulnyuk is an ultra-light, zero-telemetry, offline-first Rust security and AI defense platform built around two complementary engines: **SBK (Saebyeok / 새벽)** for antivirus, AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated MITRE ATT&CK and OWASP Agentic AI red-team drills.

## Included Skills (SBK 새벽 + HWN 황혼)

- **`sbk-firewall` (SBK / 새벽)**: Evaluates proposed AI-agent tool actions for prompt injection, sensitive data exfiltration, and destructive execution risk (`usn_sbk_eval_agent_action`).
- **`sbk-yara-privacy` (SBK / 새벽)**: Deterministically validates YARA malware and ransomware rules (`usn_intel_verify_yara`) and scrubs sensitive PII, IP addresses, and access keys from logs (`usn_privacy_scrub`).
- **`hwn-deception` (HWN / 황혼)**: Demonstrates cloaked original-value masking with watermarked decoys against hijacked AI sessions (`usn_hwn_cloak_demo`) and explains stealth canary defenses.
- **`hwn-redteam` (HWN / 황혼)**: Runs the isolated 12-scenario MITRE ATT&CK, OWASP Agentic AI, and resilience red-team benchmark (`usn_hwn_redteam_run`).

## Remote Stateless MCP Server

Connects over HTTPS with five read-only, zero-auth inspection tools (`usn_sbk_eval_agent_action`, `usn_intel_verify_yara`, `usn_privacy_scrub`, `usn_hwn_cloak_demo`, `usn_hwn_redteam_run`).

## Documentation and Policies

- [Project Documentation](https://github.com/arer90/usulnyuk)
- [Support and Issue Tracker](https://github.com/arer90/usulnyuk/issues)
- [Privacy Policy](https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md)
- License: Apache-2.0

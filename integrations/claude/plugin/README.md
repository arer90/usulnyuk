# Usulnyuk (어슬녘) Claude Plugin

Usulnyuk is an ultra-light, zero-telemetry, offline-first Rust security and AI defense platform built around two complementary engines: **SBK (Saebyeok)** for antivirus, AI-agent firewalling, deterministic YARA rule validation, and strict PII scrubbing, and **HWN (Hwanghon)** for cloaked original-value deception masking and isolated MITRE ATT&CK and OWASP Agentic AI red-team drills.

## Included Capabilities

- **Remote Stateless MCP Server (`usulnyuk`)**: Connects over HTTPS (`https://usulnyuk-usn-cli.vercel.app/mcp`) with five read-only, zero-auth inspection tools (`usn_sbk_eval_agent_action`, `usn_intel_verify_yara`, `usn_privacy_scrub`, `usn_hwn_cloak_demo`, `usn_hwn_redteam_run`).
- **Skills**:
  - `usulnyuk-security`: Guides prompt-injection and data-exfiltration audits, log anonymization, deception demos, and isolated red-team drills.
  - `usulnyuk-yara-audit`: Deterministic YARA malware and ransomware rule authoring and safety verification.

## Documentation and Policies

- Project Home and Local Installation Guide: https://github.com/arer90/usulnyuk
- Support and Issue Tracker: https://github.com/arer90/usulnyuk/issues
- Privacy Policy: https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md
- License: Apache-2.0

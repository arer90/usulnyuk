# Usulnyuk (어슬녘) Claude Plugin

Usulnyuk (`usn`) is an ultra-light (~3.3 MB Rust binary), zero-telemetry, offline-first security and AI defense platform built around two complementary engines: **SBK (Saebyeok / 새벽)** for antivirus, AI-agent command firewalling, deterministic YARA validation, and strict PII/secret scrubbing, and **HWN (Hwanghon / 황혼)** for cloaked original-value deception masking and isolated MITRE ATT&CK / OWASP Agentic AI red-team drills.

## Included Capabilities

- **Remote Stateless MCP Server (`usulnyuk`)**: Connects over HTTPS (`https://usulnyuk-usn-cli.vercel.app/mcp`) with five read-only, zero-auth inspection tools (`usn_sbk_eval_agent_action`, `usn_intel_verify_yara`, `usn_privacy_scrub`, `usn_hwn_cloak_demo`, `usn_hwn_redteam_run`).
- **Skills**:
  - `usulnyuk-security`: Guides prompt-injection/RCE command audits, log anonymization, red-team drills, and local `usn` CLI setup.
  - `usulnyuk-yara-audit`: Deterministic YARA malware and ransomware rule review and safety validation.

## Links

- Source & Releases: https://github.com/arer90/usulnyuk
- Privacy Policy: https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md
- License: Apache-2.0

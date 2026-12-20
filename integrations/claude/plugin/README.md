# Usulnyuk (어슬녘)

Usulnyuk is a security and AI defense toolkit organized around two engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, YARA rule quality and PII scrubbing, and **HWN (Hwanghon / 황혼)** for deception masking and red-team review.

## Directory edition

This is the Claude plugin directory edition: guide-only skills. It has no hooks, no MCP server and no scripts, and its skills run no commands. Claude follows the guides with its own reading and writing; nothing is downloaded, uploaded, installed or changed.

## Capabilities

- **SBK Firewall (`sbk-firewall`)**: judges a proposed agent action against risk categories (destructive deletes, download-and-execute, encoded or obfuscated execution, secret reads, exfiltration, reverse shells, persistence, defense evasion) and suggests a safer command.
- **SBK Scan and Audit (`sbk-scan-audit`)**: review criteria for dependencies, webshells, risky AI model files and suspicious downloads.
- **SBK YARA and Privacy (`sbk-yara-privacy`)**: YARA rule quality review and log redaction of usernames, IP addresses, emails, keys and tokens.
- **HWN Deception (`hwn-deception`)**: design guide for cloaked masking, watermarked decoys and canary files.
- **HWN Red-Team (`hwn-redteam`)**: a tabletop review of a setup against 12 MITRE ATT&CK, OWASP Agentic AI and resilience scenarios.

## More

The project page describes the full toolkit.

## License

Licensed under the Apache License, Version 2.0.

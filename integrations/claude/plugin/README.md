# Usulnyuk (어슬녘)

Usulnyuk is a security and AI defense toolkit organized around two engines: **SBK (Saebyeok / 새벽)** for AI-agent firewalling, YARA rule quality and PII scrubbing, and **HWN (Hwanghon / 황혼)** for deception masking and red-team review.

## Directory edition

This is the Claude plugin directory edition: five skills and one remote MCP server. It installs nothing and changes no files on your machine.

## Data sent to the server

The plugin connects to the Usulnyuk intel lookup server at `https://usulnyuk-usn-cli.vercel.app/mcp`. It has four read-only tools:

| Tool | What it receives |
|---|---|
| `usn_vuln_lookup` | an ecosystem (PyPI, npm or crates.io), a package name and a version, typed by you or, after you agree, read from a dependency file you point to |
| `usn_advisory_search` | an advisory id (CVE, GHSA, RUSTSEC), a package name or a keyword |
| `usn_yara_validate` | the text of a YARA rule you choose to validate |
| `usn_intel_status` | nothing |

The server checks that each value is a plain identifier, refuses any other field, answers from Usulnyuk's signed threat-intel pack and stores nothing. Files, logs, commands, credentials and personal data are not sent; the skills tell Claude to review those in the conversation. The server runs on Vercel, which processes connection data such as IP addresses; see the privacy policy.

## Capabilities

- **SBK Firewall (`sbk-firewall`)**: judges a proposed agent action against risk categories (destructive deletes, download-and-execute, encoded or obfuscated execution, secret reads, exfiltration, reverse shells, persistence, defense evasion) and suggests a safer command.
- **SBK Scan and Audit (`sbk-scan-audit`)**: review criteria for dependencies, webshells, risky AI model files and suspicious downloads, with package version lookups against the threat-intel pack.
- **SBK YARA and Privacy (`sbk-yara-privacy`)**: YARA rule quality review and validation, and log redaction of usernames, IP addresses, emails, keys and tokens.
- **HWN Deception (`hwn-deception`)**: design guide for cloaked masking, watermarked decoys and canary files.
- **HWN Red-Team (`hwn-redteam`)**: a tabletop review of a setup against 12 MITRE ATT&CK, OWASP Agentic AI and resilience scenarios.

## More

The project page describes the full toolkit.

## License

Licensed under the Apache License, Version 2.0.

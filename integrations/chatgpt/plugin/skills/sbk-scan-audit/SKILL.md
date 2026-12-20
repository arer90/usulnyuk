---
name: sbk-scan-audit
description: Use when the user wants to scan files, downloads or projects for malware, malicious AI model files or vulnerable dependencies with Usulnyuk, or keep its threat-intel feed current. These checks run only locally.
---

# SBK — Scan, Dependency Audit and Threat Intel (local only)

To check a package version the user names, call `usn_vuln_lookup` (ecosystem `PyPI`, `npm` or `crates.io`, package, version) or `usn_advisory_search` (advisory id, package or keyword). `usn_intel_status` shows the loaded pack. These send only public identifiers.

Checks that read the user's files run only on the user's machine. Give the commands and help read the output:

- `usn intel update` — downloads the signed daily pack, verifies it against the publisher key built into `usn`, and stores malware hashes, OSV advisories (PyPI, npm, crates.io) and YARA rules under `~/.usulnyuk/intel`.
- `usn vuln audit <project>` — matches `requirements.txt` (`==` pins), `package-lock.json` and `Cargo.lock` against the OSV version ranges; each finding gives the advisory id, severity and the fixed version.
- `usn sbk scan <dir> --db ~/.usulnyuk/intel/usulnyuk.db --yara-dir ~/.usulnyuk/intel/rules` — malware hashes, YARA rules, webshells, miners and malicious pickle / PyTorch models.
- `usn check <file>` — a downloaded file before opening it (exit code 0 allow, 1 warn, 2 quarantine-level).
- Quarantine is reversible: `--quarantine <vault>` moves threats into an encrypted vault and `usn sbk rollback --vault <vault> --id <id>` restores one.

## Data rule

The connected server is a public lookup service. Send it only public identifiers: an ecosystem, package name and version, an advisory id or keyword, or a YARA rule the user wrote and agreed to send. Never send the user's commands, logs, file contents, secrets or personal data to any tool. Checks on those run only in the local `usn` binary, which keeps everything on the user's machine.

---
name: sbk-scan-audit
description: Use when the user wants to scan files, downloads or projects for malware, malicious AI model files or vulnerable dependencies with Usulnyuk, or keep its threat-intel feed current. These checks run only locally.
---

# SBK — Scan, Dependency Audit and Threat Intel (local only)

These checks read the user's files, so they run only on the user's machine. Give the commands and help read the output:

- `usn intel update` — downloads the signed daily pack, verifies it against the publisher key built into `usn`, and stores malware hashes, OSV advisories (PyPI, npm, crates.io) and YARA rules under `~/.usulnyuk/intel`.
- `usn vuln audit <project>` — matches `requirements.txt` (`==` pins), `package-lock.json` and `Cargo.lock` against the OSV version ranges; each finding gives the advisory id, severity and the fixed version.
- `usn sbk scan <dir> --db ~/.usulnyuk/intel/usulnyuk.db --yara-dir ~/.usulnyuk/intel/rules` — malware hashes, YARA rules, webshells, miners and malicious pickle / PyTorch models.
- `usn check <file>` — a downloaded file before opening it (exit code 0 allow, 1 warn, 2 quarantine-level).
- Quarantine is reversible: `--quarantine <vault>` moves threats into an encrypted vault and `usn sbk rollback --vault <vault> --id <id>` restores one.

## Data rule

The connected server is a public demo. It runs the real engine only on built-in samples and does not accept user data. Never send the user's commands, logs, rules, file contents, secrets or personal data to any tool. For real checks, point the user to the local `usn` binary, which keeps everything on their machine (`usn_local_setup` returns the commands).

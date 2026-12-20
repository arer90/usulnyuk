---
name: sbk-scan-audit
description: Use when scanning files, downloads or project folders for malware, webshells, malicious AI model files (pickle / PyTorch) or vulnerable dependencies with Usulnyuk (usn), using read-only checks.
---

# SBK (Saebyeok / 새벽) — Scan, Dependency Audit and Threat Intel

All checks run locally in the `usn` binary and only read. Reports describe files and packages; they never upload, download or change anything.

## Workflow

1. **Dependency vulnerabilities — `usn vuln audit <path>`**
   - It reads `requirements.txt` (only `==` pins), `package-lock.json` and `Cargo.lock`, and matches the OSV version ranges from the threat-intel feed if one is already installed, plus permissions, SSH settings and, with `--check-ports`, exposed local AI/server ports.
   - Report each finding with its id (CVE, GHSA, RUSTSEC), package and version, severity and the fixed version from `remediation`. Without an installed feed only a small built-in list is checked; say so.
   - `usn db search-cve --path ~/.usulnyuk/intel/usulnyuk.db <query>` searches an installed feed by package, id or keyword.
2. **Malware and model scan — `usn sbk scan <dir>`**
   - Built-in YARA rules, webshells, miners, prompt-injection files and malicious pickle / PyTorch model files (including model files over 16 MiB, which are hashed and pickle-checked in a stream).
   - With an installed feed, add its hashes and rules: `usn sbk scan <dir> --db ~/.usulnyuk/intel/usulnyuk.db --yara-dir ~/.usulnyuk/intel/rules`.
3. **Downloaded or untrusted files**: `usn check <file-or-folder>` looks for disguised executables, risky delivery types and Mark-of-the-Web origin plus hashes and rules. Exit code 0 allow, 1 warn, 2 quarantine-level.
4. **Report only**: these checks never move, change or delete files. Report each detection and let the user decide what to do; never suggest deleting a detection outright. Quarantine and updates are described in the project README.

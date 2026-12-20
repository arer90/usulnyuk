---
name: sbk-scan-audit
description: Use when scanning files, downloads or project folders for malware, webshells, malicious AI model files (pickle / PyTorch) or vulnerable dependencies with Usulnyuk (usn), keeping its signed threat-intel feed up to date, or checking a Linux/macOS host for signs of compromise.
---

# SBK (Saebyeok / 새벽) — Scan, Dependency Audit and Threat Intel

All checks run locally in the `usn` binary. Reports describe files and packages; they never upload them.

## Workflow

1. **Keep the intel feed current** (run on the user's machine, daily is fine):
   `usn intel update` downloads the signed pack and verifies it against the publisher key built into `usn`, then checks its expiry and that it is newer than the last one applied. It writes `~/.usulnyuk/intel/usulnyuk.db` (malware hashes and OSV advisories for PyPI, npm and crates.io) and `~/.usulnyuk/intel/rules/`.
2. **Dependency vulnerabilities — `usn_vuln_audit`**
   - Call `usn_vuln_audit` with the project `path`. It reads `requirements.txt` (only `==` pins), `package-lock.json` and `Cargo.lock`, and matches the OSV version ranges from the applied feed, plus permissions, SSH settings and, with `check_ports`, exposed local AI/server ports.
   - Report each finding with its id (CVE, GHSA, RUSTSEC), package and version, severity and the fixed version from `remediation`. Without an applied feed only a small built-in list is checked; say so and suggest `usn intel update`.
   - `usn_db_search_cve` searches advisories by package, id or keyword (`db_path`: the feed DB above).
3. **Malware and model scan — `usn_sbk_scan`**
   - Call `usn_sbk_scan` with a directory `path`: built-in YARA rules, webshells, miners, prompt-injection files and malicious pickle / PyTorch model files (including model files over 16 MiB, which are hashed and pickle-checked in a stream).
   - To use the intel feed's hashes and rules, have the user run `usn sbk scan <dir> --db ~/.usulnyuk/intel/usulnyuk.db --yara-dir ~/.usulnyuk/intel/rules`.
4. **Downloaded or untrusted files**: `usn check <file-or-folder>` looks for disguised executables, risky delivery types and Mark-of-the-Web origin plus hashes and rules. Exit code 0 allow, 1 warn, 2 quarantine-level.
5. **Quarantine is reversible**: `usn sbk scan <dir> --quarantine <vault>` or `usn check --quarantine` move threats into an encrypted vault; `usn sbk list-quarantine --vault <vault>` lists them and `usn sbk rollback --vault <vault> --id <id>` restores one. Never suggest deleting a detection outright.
6. **Host compromise assessment (Linux / macOS)**: the `usn-ca` tool (built from source: `cargo install --path crates/usn-ca`) runs `usn-ca scan` over cron, systemd, LaunchAgents/Daemons, shell rc files and history, sudoers and accounts, and writes `report.json` and `report.md`; `usn-ca quarantine` / `restore` are reversible. It only reads unless told to quarantine.
7. **Servers**: `usn guard --watch <dir>` watches a folder in real time (canary traps, on-write scanning, ransomware freeze); `usn self-protect watchdog-unit` prints a systemd unit for it.

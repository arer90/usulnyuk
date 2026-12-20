# Changelog

All notable changes to Usulnyuk (`usn`) are recorded here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (while in 0.y.z, the minor version is raised for
each release). Goals and engine roles are in [VISION.md](VISION.md).

## [Unreleased]

### Security
- The hosted endpoint refuses tool arguments, query parameters and body fields that a tool or route
  does not declare, matching the `additionalProperties: false` schemas it publishes. Before this,
  extra fields were ignored but still accepted. Rejections do not echo the field names.

### Fixed
- The hosted endpoint's package lookup listed an advisory twice when the engine knew it from both
  its built-in list and the intel pack (for example CVE-2025-32434 for torch 2.5.1). Each
  advisory id is now reported once.

### Changed
- The hosted endpoint (`usulnyuk-usn-cli.vercel.app`, used by the Claude and ChatGPT connectors)
  is now a threat-intel lookup service instead of a demo on built-in samples. Its tools check a
  package version against the advisories in the signed intel pack (`usn_vuln_lookup`), search
  advisories (`usn_advisory_search`), validate a YARA rule (`usn_yara_validate`) and report the
  loaded pack (`usn_intel_status`). They take only public identifiers, reject anything else,
  store nothing, and no longer hand out install or setup commands. The server downloads and
  verifies the pack with `usn intel update` and refreshes it every 6 hours; Vercel builds now use
  the v0.4.0 binary.
- PRIVACY.md covers the hosted service: what it receives, that it stores nothing, and what the
  host processes. The ChatGPT connector's skills, description and GPT Builder sheet send only
  public identifiers.

### Added
- `scripts/check_directory_edition.py`: a pre-flight check for the Claude plugin directory
  edition that turns each finding the directory has raised (changed MCP server, command-like
  text, local-only claims next to a remote server, unknown tools) into a test, run in CI.
- CI runs the hosted endpoint's tests against a freshly built `usn`.

## [0.4.0] - 2026-12-21

### Added
- The repository is a Claude Code plugin marketplace: `/plugin marketplace add arer90/usulnyuk`
  then `/plugin install usulnyuk@usulnyuk` installs the full plugin (firewall hook, MCP server,
  skills). `build_plugin_zips.py --check` keeps the entry's source and version in step. The README
  has an install section per client.
- Releases attach `usulnyuk-mcp.mcpb`, one MCP bundle with the macOS, Linux and Windows binaries
  (the manifest picks the right one and runs `usn mcp serve --scope readonly`), and a
  `server.json` for the MCP Registry that points at it with its SHA-256. Before this, the registry
  entry still named the hand-made v0.1.1 bundle.
- `vuln audit` checks dependencies against the CVE advisories of the applied intel pack, not only
  the built-in list. Advisories can carry OSV version ranges (`osv:>=1.2.0,<1.4.3;=0.9.9`), compared
  as versions (3.1.10 is newer than 3.1.3; pre-releases sort before their release); PyPI names are
  normalized (PEP 503). Older packs with version prefixes still match.

### Security
- Dependencies moved to current major versions (rand 0.10, sysinfo 0.40, rusqlite 0.44,
  ed25519/x25519-dalek 3.0, fips203/204/205 0.5, aes-gcm and chacha20poly1305 0.11, argon2 0.6,
  walkdir 3.1, notify 9, toml 1.2). This picks up fixed releases of curve25519-dalek (5.1.0),
  fips204 (0.5.1) and libsqlite3-sys (0.41.0). ascon-aead stays at 0.4, because 0.5 drops
  Ascon128a and existing Tier-1 ciphertexts could no longer be opened. Intel packs signed by
  v0.3.0 still verify, and packs signed by this build verify on v0.3.0.
- The running-process audit reports `SBK-AUDIT-UNAVAILABLE` when the OS process list cannot be
  read, instead of an empty result that looked like a clean host.

### Removed
- `usn-ca` (portable compromise assessment) moved to the standalone Usulnyuk AV project, which
  builds a desktop antivirus on the same engine crates. This repository is the AI-agent side
  (agent firewall hooks, MCP server, plugins, threat intel); the README now says so.

### Changed
- Plugin skills and docs describe the current engine: firewall categories and hook coverage, a new
  `sbk-scan-audit` skill (scans, OSV dependency audit, `usn intel update`, `usn check`, reversible
  quarantine, `usn-ca`, `usn guard`), the supported YARA condition grammar, canary traps and the
  red-team follow-up. The root `skills/` is the Claude plugin's copy (CI fails on drift), the Gemini
  zip carries the universal skill as `GEMINI.md`, the demo server's `usn_local_setup` lists the
  current local commands, and manifest descriptions no longer claim a 3 MB binary (releases are
  3.6-5.3 MB).
- Plugin zips are no longer tracked in the repository: each release attaches
  `usulnyuk-claude-plugin.zip`, `usulnyuk-chatgpt-plugin.zip` and `usulnyuk-gemini-extension.zip`,
  built from `integrations/` by `scripts/build_plugin_zips.py` and covered by `SHA256SUMS.txt` and
  the build attestation. The committed Claude zip had predated the `Grep|Glob` hook matcher. All
  plugin manifests carry the usn version (0.3.0); CI fails when one differs from `Cargo.toml`.
- `intel update` without `--db` applies the pack to `$USN_HOME/intel/usulnyuk.db` and its rules to
  `$USN_HOME/intel/rules` (directory 0700), instead of `./usulnyuk.db` in the current directory.

### Security
- Agent firewall v5: an agent can no longer switch the firewall off in one allowed call. Writes,
  moves, deletes, in-place edits and redirects into agent hook configs, the `usn` binary or
  `~/.usulnyuk` ask, as does reading the decoy registry. Writes to shell rc files, `.git/hooks`,
  LaunchAgents, systemd user units and cron ask; written scripts are judged by their contents,
  and running a flagged one later asks again. Other MCP servers' command and path arguments get
  the same checks. Wrapper flags that take a value (`sudo -u`, `timeout -s`, `xargs -a`, ...),
  `su -c`, shell functions, heredocs, `git -c` commands and new credential stores are covered;
  public `~/.ssh` files and HTTPS `Authorization` headers no longer ask.

## [0.3.0] - 2026-12-20

### Security
- Model files over 16 MiB (model extension, ZIP or pickle header) are no longer skipped: they get
  a streamed BLAKE3 hash check and the pickle check, which reads only the pickle (ZIP central
  directory, ZIP64 included) under one 64 MiB budget per file. A 300 MB `.pt` with a malicious
  `data.pkl` is detected at 14 MB peak memory. Other large files are not read; text patterns and
  YARA skip all large files, and `ScanReport.content_skipped` counts them.
  ([#17](https://github.com/arer90/usulnyuk/pull/17))
- Small ZIP64 models whose local headers carry no sizes are now inspected.
  ([#17](https://github.com/arer90/usulnyuk/pull/17))
- A loopback dashboard without a token refuses requests whose `Host` or `Origin` is another
  site (DNS rebinding, cross-site requests).
  ([#17](https://github.com/arer90/usulnyuk/pull/17))
- The intel publisher key is built into `usn`; `intel update` no longer needs a key downloaded
  from the repository's `main` branch.
  ([#17](https://github.com/arer90/usulnyuk/pull/17))
- CI and release workflows pin every GitHub Action to a commit SHA; Dependabot proposes updates.
  ([#17](https://github.com/arer90/usulnyuk/pull/17))
- Agent firewall v3 closes bypasses that hid the program or target in a variable or alias
  (`R=rm; $R -rf ~`), downloaded a file and then ran it (`curl -o f … && bash f`), or used
  interpreter APIs (`shutil.rmtree`, `subprocess.run([...])`, `fs.rmSync`, `exec(urlopen(…))`).
  Hooks now ask (Codex: warn) instead of allowing a call they cannot read, and Antigravity's
  `view_file` / `write_to_file` / `replace_file_content` arguments are actually checked.
  ([#16](https://github.com/arer90/usulnyuk/pull/16))
- Pickle models are judged by the imports a load would run, not by byte substrings. An opcode
  walker covers protocols 0–5, memoized `STACK_GLOBAL`, dotted names, EXT opcodes and multi-pickle
  `torch.save` files. Pickles are found by content whatever the file is named; a pickle saved as
  `.safetensors`/`.json` is reported as `SBK-AI-MODEL-DISGUISED`, and ZIP entries over 64 MiB as
  `SBK-AI-MODEL-UNINSPECTED`. On the project's probe set, detections went from 11/37 to 37/37.
  ([#12](https://github.com/arer90/usulnyuk/pull/12))
- The scan cache is invalidated when the rules or threat hashes change, so a file cached as clean
  is rescanned against new rules. ([#11](https://github.com/arer90/usulnyuk/pull/11))
- Agent hooks for Codex and Antigravity, an HWN decoy tripwire that blocks agents touching decoys,
  and `usn self pin` / `usn self verify`. ([#10](https://github.com/arer90/usulnyuk/pull/10))

### Added
- `mcp` and `dashboard` Cargo features. The default build still has every command;
  `--no-default-features` gives a smaller build without MCP and the web UI.
  ([#13](https://github.com/arer90/usulnyuk/pull/13))
- Published intel publisher key and documented `usn intel update`.
  ([#9](https://github.com/arer90/usulnyuk/pull/9))
- `VISION.md` (goals, SBK/HWN roles, conflict rules), this changelog, and categorized release
  notes (`.github/release.yml`).

### Changed
- Byte search uses `memchr::memmem`. Scanning 300 x 1 MB files went from 6.06 s to 0.53 s
  (Apple silicon, release build) with identical detections.
  ([#14](https://github.com/arer90/usulnyuk/pull/14))
- Each file is read once per scan and per guard event, and the guard reads at most 16 MiB of a
  file. A 300 MB file in a watched folder no longer loads whole (peak RSS 426 MB → 103 MB).
  ([#14](https://github.com/arer90/usulnyuk/pull/14))
- Documentation states engine roles and performance as measured, not as "ultra-light".

### Fixed
- A byte search in the download check panicked on an empty needle.
  ([#14](https://github.com/arer90/usulnyuk/pull/14))
- `usn guard`, README and SECURITY.md no longer claim ransomware writers are frozen: file events
  carry no writer PID, so bursts are detected and logged, and the incident says "not frozen". The
  Linux fanotify module is not yet wired into `usn guard`.
  ([#14](https://github.com/arer90/usulnyuk/pull/14))

## [0.2.0] - 2026-12-19

### Added
- Download and untrusted-file checks before they run. ([#6](https://github.com/arer90/usulnyuk/pull/6))
- Signed integrity baseline to catch and undo tampered app files. ([#7](https://github.com/arer90/usulnyuk/pull/7))
- Intel pack rollback/expiry protection and `usn intel update`. ([#8](https://github.com/arer90/usulnyuk/pull/8))

### Changed
- Agent firewall rewritten as a shell-aware behavioral analyzer. ([#2](https://github.com/arer90/usulnyuk/pull/2))
- The local `usn` is the real engine; the public server is a demo. ([#5](https://github.com/arer90/usulnyuk/pull/5))
- PHP webshell test samples moved into encoded fixtures. ([#1](https://github.com/arer90/usulnyuk/pull/1))

### Security
- Bearer auth, rate limits and size caps on the public endpoint. ([#3](https://github.com/arer90/usulnyuk/pull/3))

## [0.1.1] - 2026-12-16

No release notes were written for this version; see the
[commit comparison](https://github.com/arer90/usulnyuk/compare/v0.1.0...v0.1.1).

## [0.1.0] - 2026-12-16

First public release.

[Unreleased]: https://github.com/arer90/usulnyuk/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/arer90/usulnyuk/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/arer90/usulnyuk/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/arer90/usulnyuk/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/arer90/usulnyuk/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/arer90/usulnyuk/releases/tag/v0.1.0

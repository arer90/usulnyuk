# Usulnyuk Vision

This document says what Usulnyuk (`usn`) is for, how its two engines divide the work, and the
rules that keep them from getting in each other's way. Code changes are judged against it.

## 1. Goals

1. **Security and hack prevention** on the machines people actually use: laptops, dev boxes,
   servers, and the AI agents running on them.
2. **Two engines with clear jobs.** Saebyeok (새벽, SBK) blocks and restores. Hwanghon (황혼, HWN)
   watches, deceives and tests. Section 2 defines the split.
3. **One answer for the user.** From the engines' results, `usn` reports whether the machine was
   compromised, what is weak, what can be restored, and a prioritized list of what to do next.
4. **Lightweight, in a relative sense.** `usn` aims to be light for what it does, not the smallest
   possible tool. Claims about size and speed are made with measured numbers and the conditions
   they were measured under (Section 5). Features are not removed to win a size number.
5. **Rust, built with the machine in mind.** Care for caches, memory and CPU; work at the network
   and kernel level where the OS allows it (fanotify, immutable flags, peer credentials).
6. **Respond to AI-driven attacks.** Attacks generated and run by AI agents arrive in volume.
   `usn` aims to catch them where they start: the agent's own tool calls, poisoned models, and
   secrets an agent should not read.
7. **A small contribution to servers and heavy AI training/development.** Stay out of the way of
   training and peak load (governor), and add safety where those environments are exposed:
   model checkpoints, pickles, exposed services.
8. **Open source with integrity.** Anyone may read, fork and build the code. What must not be
   possible is passing off an altered build as the official one, or tampering with an installed
   copy unnoticed (Section 6).

## 2. Engine roles

The rule of thumb: **SBK acts, HWN informs.** SBK is the only engine that changes, moves or
restores the user's files. HWN observes, deceives and verifies, and hands its findings to SBK.

### Saebyeok (새벽, SBK): block and restore

| Area | What it does | Current code |
|---|---|---|
| Antivirus | Signature, YARA, pickle/model, download-origin checks; quarantine into an encrypted vault | `usn-sbk` (`SbkScanner`, `QuarantineVault`, `download`, `pickle`) |
| Agent firewall | Judge each AI agent tool call before it runs (allow / ask / deny) | `usn-sbk::agent_firewall`, `usn-cli::hook` |
| Integrity | Signed baseline of installed apps; contain tampered files and restore originals | `usn-sbk::integrity` |
| Recovery | Snapshots, rollback, off-site/air-gap export, error-correcting self-heal of files | `usn-backup`, `usn-storage` |

"Firewall" here means the agent/action firewall. `usn` has no network packet filter today and
should not build one: the OS already has pf and nftables. If network policy is added, SBK should
generate and check OS firewall rules rather than filter packets itself.

### Hwanghon (황혼, HWN): watch, deceive, test

| Area | What it does | Current code |
|---|---|---|
| Weakness audit | Find exposed services, risky configs, known-vulnerable versions | `usn-vuln` (today a separate top-level command) |
| Behavior detection | Ransomware-like write patterns (entropy), suspicious running processes | `usn-hwn::RansomwareDetector`, `usn-sbk::audit_running_processes` (to move) |
| Deception | Decoy files and honey tokens, cloaked secrets, anti-AI decoy surfaces, masking broker | `usn-hwn` (traps, `CloakedVault`, `broker`) |
| Reversible containment | Freeze a process (SIGSTOP) and hand the decision to SBK | `usn-hwn::freeze_process` / `resume_process` |
| Verification | Red-team / purple-team drills that test that SBK and HWN still work | `usn-hwn::redteam` |
| Report | Combine findings into the user-facing "compromised? weak? restorable? do next" report | not yet built |

### Shared core (both engines use it, neither owns it)

`usn-crypto`, `usn-db`, `usn-intel` (signed rule/hash packs), `usn-governor` (workload-aware
throttling), `usn-privacy`, `usn-lowlevel`, `usn-selfprotect` (protects `usn` itself).
`usn-guard` is the real-time loop that runs the engines: it asks HWN what is happening and asks
SBK to act. `usn-mcp` and `usn-dashboard` are front ends.

## 3. Rules that prevent conflicts

1. **One owner per action.** Only SBK quarantines, deletes, restores or rewrites user files. HWN
   writes only its own decoys and state. This rules out two engines handling the same file at once.
2. **Escalation ladder, one step at a time:** observe (HWN) → freeze (HWN, reversible) →
   quarantine (SBK) → restore (SBK). Every step is logged with the engine that took it.
3. **Dependencies point one way.** Core ← SBK, core ← HWN. SBK and HWN do not depend on each
   other; the guard loop and the CLI combine them. The one exception is the drill harness, which
   tests everything and may depend on everything.
4. **Shared signals live in core.** Data both engines read or write, such as the decoy/tripwire
   registry, belongs in the core, not in either engine.
5. **One pass over the disk.** A single file walk and the shared scan cache feed both engines.
   No engine walks the same tree again for its own purpose.
6. **The governor decides when heavy work runs.** Scans, drills and audits yield to games,
   training jobs and server peaks.

## 4. What is light and fast, and where

- **Hook path** (runs on every agent tool call): no database, no rule-pack load, no network.
  Measured ~5 ms and ~8 MB peak RSS per call on an Apple-silicon Mac.
- **Lazy loading:** YARA rules, the database and the intel pack load only for commands that use
  them.
- **One binary by default** with every command. `--no-default-features` builds a smaller binary
  without MCP and the web UI, for those who want it; it saved 3.3% in size, so it stays optional.

## 5. How performance is claimed

- Numbers come with the machine, the build, and what was loaded (number of rules and hashes).
- Comparisons with other tools use the same rules and hash counts on the same machine.
- CI keeps budgets for binary size and hook latency so regressions are visible.

## 6. Integrity of an open-source security tool

Forks cannot be prevented. What `usn` does is make the official build verifiable and an
installed copy tamper-evident.

| Measure | Status |
|---|---|
| Hybrid Ed25519 + ML-DSA-65 signed intel packs | done |
| Build provenance (SLSA attestation) for releases | done |
| `usn self pin` / `self verify` on the installed binary | done |
| Name protection (TRADEMARK.md) | done |
| Code signing of release binaries (macOS notarization, Windows Authenticode) | to do |
| Pinned public keys, not fetched from a branch URL | to do |
| GitHub Actions pinned by commit SHA | to do |
| Protected `main`, signed commits | to do |

## 7. Order of work

1. Close the agent-firewall bypasses (variable indirection, interpreter one-liners,
   download-then-run) and fail safe on unrecognized hook input.
2. Supply-chain integrity: the "to do" rows in Section 6.
3. Engine split, compatible first: move the tripwire registry into the core; offer
   `usn hwn audit` and `usn sbk restore` as the new homes of `usn vuln` and backup/restore while
   keeping the old commands as aliases.
4. The combined report (Goal 3).
5. Privilege separation for the Linux root guard mode: keep the root part to fanotify, freeze and
   file moves; parse untrusted files in an unprivileged process.

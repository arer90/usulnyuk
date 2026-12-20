---
name: hwn-deception
description: Use when demonstrating or designing Usulnyuk's HWN (Hwanghon / 황혼) deception: cloaked original-value masking, watermarked decoys for hijacked AI agents, and ransomware canary traps.
---

# HWN (Hwanghon / 황혼) — Masking, Decoys and Canary Traps

HWN is the deception half of Usulnyuk: a hijacked agent gets traceable decoys instead of real values, and ransomware trips canary files before it reaches real data.

## Workflow

1. **Show cloaked masking with `usn_hwn_cloak_demo`**: a trusted caller gets the real sample value, a prompt-injected agent gets a watermarked decoy. Decoys never work on real services, and handing one out is logged, so a leak can be traced.
2. **Check traps with `usn_hwn_verify_traps`** (`dir`): reports canaries and honey-tokens that were changed, encrypted or removed.
3. **Deploy traps locally** (the plugin connection is read-only, so this is a command for the user): `usn hwn deploy-traps <dir>` places randomized canaries and watermarked honey-tokens; `usn guard --watch <dir>` watches them in real time and, in `freeze` mode, stops the process that touches them. Traps are reused across restarts, and the agent firewall asks before any agent reads the decoy registry.
4. **Explain the strategy**: masking prevents silent theft even from a compromised AI session; watermarks give fast attribution; canaries catch mass encryption early.

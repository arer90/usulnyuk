---
name: hwn-deception
description: Use when explaining Usulnyuk's HWN (Hwanghon / 황혼) cloaked original-value masking, where hijacked agents receive watermarked decoys instead of real secrets, or explaining its ransomware canary traps.
---

# HWN (Hwanghon / 황혼) — Deception Masking

1. Explain cloaked masking: a trusted caller receives the real value and a hijacked agent receives a watermarked decoy. `usn hwn cloak-demo` shows it locally.
2. Explain that decoys never work on real services and that every decoy hand-out is logged, so it raises an alert instead of misleading the owner.
3. For the user's own machine: `usn hwn deploy-traps <dir>` places ransomware canaries and honey-tokens, and `usn guard --watch <dir>` watches them in real time and freezes a process that touches them.

## Data rule

The connected server is a public lookup service. Send it only public identifiers: an ecosystem, package name and version, an advisory id or keyword, or a YARA rule the user wrote and agreed to send. Never send the user's commands, logs, file contents, secrets or personal data to any tool. Checks on those run only in the local `usn` binary, which keeps everything on the user's machine.

---
name: hwn-deception
description: Use when demonstrating Usulnyuk's HWN (Hwanghon / 황혼) cloaked original-value masking, where hijacked agents receive watermarked decoys instead of real secrets.
---

# HWN (Hwanghon / 황혼) — Deception Masking Demo

1. Call `usn_hwn_cloak_demo` to show a trusted caller receiving the real sample value and a hijacked agent receiving a watermarked decoy.
2. Explain that decoys never work on real services and that every decoy hand-out is logged, so it raises an alert instead of misleading the owner.

## Data rule

The connected server is a public demo. It runs the real engine only on built-in samples and does not accept user data. Never send the user's commands, logs, rules, file contents, secrets or personal data to any tool. For real checks, point the user to the local `usn` binary, which keeps everything on their machine (`usn_local_setup` returns the commands).

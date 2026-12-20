---
name: hwn-deception
description: Use when explaining or designing Usulnyuk's HWN (Hwanghon / 황혼) deception: cloaked original-value masking, watermarked decoys for hijacked AI agents, and ransomware canary files.
---

# HWN (Hwanghon / 황혼) — Masking, Decoys and Canaries

This skill is a design guide. It runs nothing and creates no files.

## Workflow

1. **Cloaked masking**: a trusted caller gets the real value; an untrusted or prompt-injected agent gets a realistic decoy instead of an error, so an attacker cannot tell it was stopped.
2. **Watermarked decoys**: each decoy carries a unique mark and never works on a real service. Logging which caller received which decoy lets a later leak be traced to its source.
3. **Canary files**: randomized decoy files placed among real data. Any change, encryption or removal of a canary is an early sign of mass encryption, before real files are reached.
4. **Design advice**: keep decoys plausible, keep the decoy registry readable only by the defender, and decide in advance what a tripped canary should do (alert, or stop the process that touched it).

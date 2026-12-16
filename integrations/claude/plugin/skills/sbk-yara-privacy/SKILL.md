---
name: sbk-yara-privacy
description: Use when drafting or validating YARA malware and ransomware detection rules with Usulnyuk's SBK (Saebyeok / 새벽) deterministic validator, or when scrubbing PII, IP addresses, credentials, and tokens from incident logs before sharing.
---

# SBK (Saebyeok / 새벽) — YARA Validation and PII Scrubbing

This SBK workflow ensures threat detection rules are safe against false positives and ensures diagnostic logs never leak sensitive identities or credentials.

## Workflow A — Deterministic YARA Rule Audit

1. **Review Rule Quality**
   - Confirm the rule includes a clear identifier, `meta` block (`author`, `description`, `severity`), specific `strings` (avoiding short generic ASCII literals under 6 bytes or common operating-system strings), and a bounded `condition`.
   - Keep live exploit payloads and unredacted sensitive strings out of rule metadata and comments.
2. **Validate via `usn_intel_verify_yara`**
   - Call `usn_intel_verify_yara` with the exact `rule` source text.
   - If the validator flags syntax problems or overly broad literals, revise the rule and re-validate until it passes cleanly.
3. **Deliver the Verified Rule**
   - Output the validated rule inside a fenced `yara` code block along with the validator result and a link to offline post-quantum signed rule pack documentation at https://github.com/arer90/usulnyuk#readme.

## Workflow B — Strict Log and PII Anonymization

1. **Scrub via `usn_privacy_scrub`**
   - Call `usn_privacy_scrub` with the raw diagnostic or incident snippet in `text`.
2. **Return Redacted Output**
   - Present the scrubbed output verbatim and list which sensitive categories were redacted (usernames, IPv4/IPv6 addresses, email addresses, private keys, or access tokens).

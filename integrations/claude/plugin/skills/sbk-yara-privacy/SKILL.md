---
name: sbk-yara-privacy
description: Use when drafting or reviewing YARA malware and ransomware rules against Usulnyuk's SBK (Saebyeok / 새벽) rule-quality criteria, or when removing usernames, IP addresses, emails, keys and tokens from logs before sharing them.
---

# SBK (Saebyeok / 새벽) — YARA Rule Review and Log Redaction

This skill is a guide: Claude reviews and edits text itself. It runs nothing.

## Workflow A — YARA rule review

1. **Shape**: a clear identifier, a `meta` block (`author`, `description`, `severity`), specific `strings` and a bounded `condition`.
2. **Avoid false positives**: no literals under 6 bytes, no common operating-system or library strings, and no condition that one generic string can satisfy.
3. **Keep the condition simple** so every scanner reads it the same way: `$id`, `not`, `and`, `or`, parentheses, `any of them`, `all of them`, `N of them` and `any|all|N of ($a, $prefix*)`, keywords in lowercase. Flag hex wildcards, jumps, `filesize`, `#a` and `@a` as needing a scanner that supports them.
4. **Keep it safe**: no live payloads or real secrets in strings or comments.
5. **Deliver** the rule in a fenced `yara` block with a short list of what was checked and anything left for the user to test.

## Workflow B — Log redaction

1. Replace usernames, IPv4 and IPv6 addresses, emails, PEM private keys, and API, AWS, Bearer and JWT tokens with labels such as `[REDACTED_IP]` and `[REDACTED_TOKEN]`.
2. Keep the structure of the log so it stays useful, return the redacted text, and list which categories were removed. Tell the user to check it before sharing, since pattern-based redaction can miss values.

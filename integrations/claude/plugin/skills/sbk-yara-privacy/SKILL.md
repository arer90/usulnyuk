---
name: sbk-yara-privacy
description: Use when drafting or validating YARA malware and ransomware rules with Usulnyuk's SBK (Saebyeok / 새벽) deterministic validator, or when scrubbing usernames, IP addresses, emails, keys and tokens from logs before sharing them.
---

# SBK (Saebyeok / 새벽) — YARA Validation and Privacy Scrubbing

## Workflow A — YARA rule audit

1. **Write a well-scoped rule**: a clear identifier, a `meta` block (`author`, `description`, `severity`), specific `strings` (no short generic literals under 6 bytes or common OS strings) and a bounded `condition`. Keep live payloads and real secrets out of the rule.
2. **Stay inside the supported condition grammar**: `$id`, `not`, `and`, `or`, parentheses, `any of them`, `all of them`, `N of them`, and `any|all|N of ($a, $prefix*)`, keywords in lowercase. The validator rejects rules that use other syntax (hex wildcards `??`, jumps, `filesize`, `#a`, `@a`, ...), and scanners skip them, rather than loosening the condition.
3. **Validate with `usn intel verify-rule <file.yar>`**: save the full rule to a file first. It checks syntax, over-broad literals and hits on a benign corpus. Revise and re-run until it is accepted.
4. **Deliver** the accepted rule in a fenced `yara` block with the validator result. Rules can ship in a signed `.usnpack` (`usn intel export-pack`).

## Workflow B — Log and PII scrubbing

1. Run `usn privacy scrub --mode strict` on the raw text (strict mode: usernames, IPv4/IPv6, emails, PEM keys, API/AWS/Bearer/JWT tokens). It runs locally and sends nothing. Pass the text with a quoted heredoc so the shell never expands it:

```bash
usn privacy scrub --mode strict "$(cat <<'USN_EOF'
<raw text>
USN_EOF
)"
```

2. Return the scrubbed output verbatim and list which categories were redacted.

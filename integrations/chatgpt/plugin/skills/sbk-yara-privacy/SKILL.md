---
name: sbk-yara-privacy
description: Use when the user asks how Usulnyuk validates YARA rules or scrubs personal data, or wants to do either on their own content locally.
---

# SBK — YARA Validation and Privacy Scrubbing

1. Call `usn_demo_yara_validation` to show how a well-scoped rule is accepted and an over-broad rule is rejected.
2. Explain the supported condition grammar: `$id`, `not`, `and`, `or`, parentheses, `any|all|N of them` and `any|all|N of ($a, $prefix*)`. Rules using other syntax (hex wildcards, `filesize`, `#a`, `@a`) are rejected rather than loosened.
3. For the user's own rules or logs, do not send them to any tool. Give the local commands: `usn intel verify-rule <file.yar>` and `usn privacy scrub --mode strict "<text>"`.

## Data rule

The connected server is a public demo. It runs the real engine only on built-in samples and does not accept user data. Never send the user's commands, logs, rules, file contents, secrets or personal data to any tool. For real checks, point the user to the local `usn` binary, which keeps everything on their machine (`usn_local_setup` returns the commands).

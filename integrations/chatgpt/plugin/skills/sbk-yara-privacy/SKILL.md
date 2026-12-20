---
name: sbk-yara-privacy
description: Use when the user asks how Usulnyuk validates YARA rules or scrubs personal data, or wants to do either on their own content locally.
---

# SBK — YARA Validation and Privacy Scrubbing

1. To validate a YARA rule, ask the user before sending it, then call `usn_yara_validate` with the rule text. Rules must not contain secrets, personal data or live payloads. A well-scoped rule is accepted and an over-broad rule is rejected.
2. Explain the supported condition grammar: `$id`, `not`, `and`, `or`, parentheses, `any|all|N of them` and `any|all|N of ($a, $prefix*)`. Rules using other syntax (hex wildcards, `filesize`, `#a`, `@a`) are rejected rather than loosened.
3. Never send logs to any tool. For scrubbing, and for rules the user prefers to keep private, give the local commands: `usn privacy scrub --mode strict "<text>"` and `usn intel verify-rule <file.yar>`.

## Data rule

The connected server is a public lookup service. Send it only public identifiers: an ecosystem, package name and version, an advisory id or keyword, or a YARA rule the user wrote and agreed to send. Never send the user's commands, logs, file contents, secrets or personal data to any tool. Checks on those run only in the local `usn` binary, which keeps everything on the user's machine.

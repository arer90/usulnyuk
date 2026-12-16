---
name: usulnyuk-yara-audit
description: Use when drafting, reviewing, or validating YARA malware and ransomware detection rules so they pass Usulnyuk's deterministic safety gate without syntax errors or overly broad false-positive literals.
---

# Usulnyuk Deterministic YARA Audit

## Workflow

1. **Inspect and Refine the Rule**
   - Ensure every rule has a descriptive identifier, a `meta` block (`author`, `description`, `severity`), specific `strings` (avoiding short generic ASCII literals under 6 bytes or common operating-system strings), and a bounded `condition`.
   - Never embed live exploit payloads or unredacted sensitive data in rule metadata or comments.
2. **Validate via `usn_intel_verify_yara`**
   - Always call the `usn_intel_verify_yara` MCP tool with the exact `rule` source text.
   - If the validator reports syntax issues, short or broad literals, or unsafe conditions, revise the rule and re-run `usn_intel_verify_yara` until it passes cleanly.
3. **Deliver Output**
   - Present the validated YARA rule inside a fenced `yara` code block along with the validator result and a link to the official Usulnyuk offline rule-pack guide at https://github.com/arer90/usulnyuk#readme.

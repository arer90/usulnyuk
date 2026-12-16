---
name: usulnyuk-yara-audit
description: Use when drafting, reviewing, or validating YARA malware and ransomware detection rules so they pass Usulnyuk's deterministic safety gate without syntax errors or overly broad false-positive literals.
---

# Usulnyuk Deterministic YARA Audit

## Workflow

1. **Inspect & Refine the Rule**
   - Ensure every rule has a descriptive identifier, `meta` block (`author`, `description`, `severity`), specific `strings` (avoid short generic ASCII strings < 6 bytes or common OS strings), and a bounded `condition`.
   - Never include live exploit payloads or unredacted customer secrets in rule metadata or comments.
2. **Validate via `usn_intel_verify_yara`**
   - Always call the `usn_intel_verify_yara` MCP tool with the exact `rule` source text.
   - If the validator flags syntax issues, short/broad literals, or unsafe conditions, revise the rule and re-run `usn_intel_verify_yara` until it passes cleanly.
3. **Deliver Output**
   - Return the verified YARA rule in a fenced `yara` code block alongside the validator status and any deployment notes (e.g., packaging into an offline PQC-signed `.usnpack` via `usn intel export-pack`).

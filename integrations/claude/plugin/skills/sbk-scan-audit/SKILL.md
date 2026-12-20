---
name: sbk-scan-audit
description: Use when reviewing a project folder, download or dependency list for malware signs, webshells, risky AI model files (pickle / PyTorch) or outdated and vulnerable dependencies, following Usulnyuk's SBK (Saebyeok / 새벽) review criteria.
---

# SBK (Saebyeok / 새벽) — Project and File Review

This skill is a review guide: Claude reads files the user points to and reports what it finds. It installs nothing and changes no files. Package lookups use the plugin's Usulnyuk server, which receives only the ecosystem, package name and version, or an advisory id or keyword.

## Workflow

1. **Dependencies**
   - Read `requirements.txt`, `package-lock.json`, `Cargo.lock` or similar. Note unpinned or loosely pinned packages, packages far behind current releases, and names that look like typosquats of popular packages.
   - Before looking up packages from a project's dependency file, tell the user which names and versions will be sent to the Usulnyuk server and ask for agreement. Then, for each pinned package in PyPI, npm or crates.io, call `usn_vuln_lookup` once with its ecosystem, package name and version. It returns the matching advisories from Usulnyuk's signed threat-intel pack, with severity and the fixed version. Send only those three values, never file contents.
   - To look up an advisory id (CVE, GHSA or RUSTSEC), a package or a keyword, call `usn_advisory_search`. `usn_intel_status` shows which pack version is loaded.
   - No match means the pack has no advisory for that version, not that the package is safe. Say so, and suggest checking OSV (osv.dev) for anything important.
2. **Webshells and droppers**: web scripts that pass request input to code evaluation or process-launch functions, long encoded blobs decoded at runtime, and files hidden in upload or cache folders.
3. **AI model files**: `.pkl`, `.pt`, `.pth`, `.bin` and `.ckpt` files can run code when loaded with pickle. Prefer `safetensors`, load with `weights_only=True`, and treat a model file whose extension does not match its contents as suspicious.
4. **Received files**: a program disguised with a document extension, double extensions, script or shortcut files, and archives that hold them.
5. **Report only**: list each finding with file, reason and severity, and let the user decide. Never suggest deleting a file outright; suggest moving it aside first.

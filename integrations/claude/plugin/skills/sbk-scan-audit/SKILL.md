---
name: sbk-scan-audit
description: Use when reviewing a project folder, download or dependency list for malware signs, webshells, risky AI model files (pickle / PyTorch) or outdated and vulnerable dependencies, following Usulnyuk's SBK (Saebyeok / 새벽) review criteria.
---

# SBK (Saebyeok / 새벽) — Project and File Review

This skill is a review guide: Claude reads files the user points to and reports what it finds. It runs nothing, installs nothing and changes no files.

## Workflow

1. **Dependencies**
   - Read `requirements.txt`, `package-lock.json`, `Cargo.lock` or similar. Note unpinned or loosely pinned packages, packages far behind current releases, and names that look like typosquats of popular packages.
   - Advisory ids are CVE, GHSA or RUSTSEC. Only cite an advisory you can confirm from a source the user can open; otherwise say the version should be checked against OSV (osv.dev).
2. **Webshells and droppers**: server-side scripts that pass request input to `eval`, `assert`, `system`, `exec` or `child_process`, long base64 or hex blobs decoded at runtime, and files hidden in upload or cache folders.
3. **AI model files**: `.pkl`, `.pt`, `.pth`, `.bin` and `.ckpt` files can run code when loaded with pickle. Prefer `safetensors`, load with `weights_only=True`, and treat a model file whose extension does not match its contents as suspicious.
4. **Downloads**: an executable disguised with a document extension, double extensions (`invoice.pdf.exe`), script files (`.js`, `.vbs`, `.lnk`, `.hta`) and archives that hold them.
5. **Report only**: list each finding with file, reason and severity, and let the user decide. Never suggest deleting a file outright; suggest moving it aside first.

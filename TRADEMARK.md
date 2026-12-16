# Trademark & Anti-Impersonation Policy — Usulnyuk (`usn`)

To protect users from trojanized forks and fake security binaries:

1. **Official Releases Only**: Official `Usulnyuk` / `usn` binaries are published **exclusively** via GitHub Releases at `https://github.com/arer90/usulnyuk/releases` with `SHA256SUMS.txt` and GitHub SLSA Build Provenance Attestations.
2. **Verify Before Running**:
   ```bash
   sha256sum -c SHA256SUMS.txt
   gh attestation verify usn-* --owner arer90
   ```
3. **Modified Forks Must Rebrand**: You may fork or modify the source under the repository's license, **but modified or unofficial builds MUST NOT use the name "Usulnyuk", "어슬녘", or claim to be official `usn` releases.**
4. **No Malicious Use**: Usulnyuk is strictly a defensive security tool. Official maintainers do not endorse or support unauthorized offensive use.

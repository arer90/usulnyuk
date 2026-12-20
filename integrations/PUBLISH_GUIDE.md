# Official Publishing Guide (Gemini · Claude · ChatGPT)

All manifests and metadata in this public repository (`arer90/usulnyuk`) are pre-configured for official publication across all three ecosystems.

---

## 1. Gemini (Gemini CLI Official Gallery & Antigravity)
- **Status**: Automatic daily indexing — **no manual form required**.
- **Already configured**:
  - Public GitHub repo (`arer90/usulnyuk`)
  - Topic `gemini-cli-extension`
  - Root `gemini-extension.json`
- **Direct 1-line install for users**:
  ```bash
  gemini extensions install https://github.com/arer90/usulnyuk
  ```

---

## 2. Claude (Official MCP Registry & Claude Connectors)

### A. Official MCP Registry (`registry.modelcontextprotocol.io` — Claude Code · Desktop · Cursor · Hermes)
1. Install `mcp-publisher` (`brew install mcp-publisher` or from `modelcontextprotocol/registry`).
2. Each release attaches `usulnyuk-mcp.mcpb` (macOS, Linux and Windows binaries in one bundle)
   and a `server.json` whose package points at that bundle with its SHA-256. The root `server.json`
   only holds the name, title and description that release copy is made from.
3. Download the release's `server.json`, authenticate with your GitHub account and publish it
   (`io.github.arer90/usulnyuk`):
   ```bash
   gh release download vX.Y.Z --repo arer90/usulnyuk --pattern server.json --dir publish
   cd publish
   mcp-publisher login github
   mcp-publisher publish
   ```

### B. Claude Commercial Connectors Directory (`claude.ai/directory`)
- Requires a hosted public HTTPS endpoint with OAuth 2.1 (PKCE) + test account.
- All 18 MCP tools already include required `annotations` (`title`, `readOnlyHint`, `destructiveHint`, `openWorldHint`).
- Privacy Policy URL: `https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md`
- Documentation URL: `https://github.com/arer90/usulnyuk`

---

## 3. ChatGPT (Public GPT Store & OpenAI Apps)

For **Public GPT Store** publishing, **never** expose host filesystem scanning (`usn dashboard` default). Use the hardened stateless `--public-demo` container (`deploy/Dockerfile.public-api`), which blocks all host FS/DB routes (`403 Forbidden`) and runs in a ~5 MB `FROM scratch` non-root container:

1. **Deploy Free-Tier Public HTTPS API** (e.g., Google Cloud Run — 2M free req/mo, automatic HTTPS):
   ```bash
   cp deploy/Dockerfile.public-api Dockerfile
   gcloud run deploy usulnyuk-public-api --source . --region asia-northeast3 --allow-unauthenticated
   # -> Copy the printed https://usulnyuk-public-api-xxxx.a.run.app URL
   ```
   *(Or connect `arer90/usulnyuk` to Render.com / Fly.io pointing at `deploy/Dockerfile.public-api`.)*
2. Open **https://chatgpt.com/gpts/editor → Configure**:
   - **Name**: `Usulnyuk (usn) — AI & Server Security Copilot`
   - **Description**: `Ultra-light Rust security copilot: checks AI agent commands for hacking/exfiltration, validates YARA rules (0 false positives), scrubs PII/API keys, and runs 12-scenario MITRE + OWASP AI drills.`
   - **Privacy Policy**: `https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md`
   - **Actions → Import from URL**: `https://<YOUR-CLOUD-RUN-URL>/openapi.json` (or `integrations/chatgpt/openapi_public_gpt.json` with your URL)
   - **Authentication**: `None` (stateless public tools; zero user data stored)
3. Click **Create → Everyone (GPT Store)**!

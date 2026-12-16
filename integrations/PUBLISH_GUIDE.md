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
2. Authenticate with your GitHub account and publish root `server.json` (`io.github.arer90/usulnyuk`):
   ```bash
   mcp-publisher login github
   mcp-publisher publish
   ```

### B. Claude Commercial Connectors Directory (`claude.ai/directory`)
- Requires a hosted public HTTPS endpoint with OAuth 2.1 (PKCE) + test account.
- All 18 MCP tools already include required `annotations` (`title`, `readOnlyHint`, `destructiveHint`, `openWorldHint`).
- Privacy Policy URL: `https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md`
- Documentation URL: `https://github.com/arer90/usulnyuk`

---

## 3. ChatGPT (Custom GPT Store & OpenAI Apps)
1. Open ChatGPT → **Explore GPTs → Create → Configure**.
2. **Name**: `Usulnyuk (usn) — AI & Server Security Copilot`
3. **Privacy Policy URL**: `https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md`
4. **Actions → Import from URL**:
   ```text
   https://raw.githubusercontent.com/arer90/usulnyuk/main/integrations/chatgpt/openapi_actions.json
   ```
5. Replace `servers[0].url` with your HTTPS tunnel URL (Cloudflare Tunnel / Tailscale Funnel / Cloud Run) running `usn dashboard --privacy strict`, set **Authentication = Bearer**, and publish (either **Only me** or **Public GPT Store**).

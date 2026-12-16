import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const USN_BIN = process.env.USN_BIN || join(__dirname, "bin", "usn");
const MAX_BODY_BYTES = 128 * 1024;

function runUsn(args) {
  if (!existsSync(USN_BIN)) {
    throw new Error(`usn binary not found at ${USN_BIN}`);
  }
  return execFileSync(USN_BIN, args, {
    encoding: "utf8",
    timeout: 8000,
    maxBuffer: 1024 * 1024,
  });
}

function sendJson(res, status, obj) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.end(JSON.stringify(obj));
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string" && req.body.length > 0) {
    try {
      return JSON.parse(req.body);
    } catch {
      return {};
    }
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error("Payload too large");
    }
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    return {};
  }
}

function openapiSchema(serverUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: "Usulnyuk (usn) — Public AI & Server Security Copilot",
      version: "0.1.1",
      termsOfService: "https://github.com/arer90/usulnyuk/blob/main/TRADEMARK.md",
      description:
        "Zero-telemetry, stateless Rust security API for ChatGPT Public GPT Store & AI Agents: AI Agent Firewall, deterministic YARA rule validator, strict PII/secret scrubber, HWN original-masking demo, and 12-scenario MITRE ATT&CK + OWASP Agentic AI Red-Team benchmark. Privacy Policy: https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md",
    },
    servers: [{ url: serverUrl }],
    paths: {
      "/api/v1/sbk/agent-guard": {
        post: {
          operationId: "evaluateAgentAction",
          summary: "Evaluate an AI agent tool/command for secret exfiltration, prompt injection, or destructive RCE",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    tool: { type: "string" },
                    action: { type: "string" },
                  },
                  required: ["tool", "action"],
                },
              },
            },
          },
          responses: { "200": { description: "Firewall verdict" } },
        },
      },
      "/api/v1/intel/verify-yara": {
        post: {
          operationId: "validateAiProposedYara",
          summary: "Deterministically validate a YARA rule against syntax errors, over-broad strings, and benign false positives",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { rule: { type: "string" } },
                  required: ["rule"],
                },
              },
            },
          },
          responses: { "200": { description: "YARA validation report" } },
        },
      },
      "/api/v1/privacy/scrub": {
        post: {
          operationId: "scrubSensitivePii",
          summary: "Anonymize usernames, IPv4/IPv6, emails, PEM private keys, and API tokens",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { text: { type: "string" } },
                  required: ["text"],
                },
              },
            },
          },
          responses: { "200": { description: "Anonymized output" } },
        },
      },
      "/api/v1/hwn/cloak-demo": {
        get: {
          operationId: "demoHwnOriginalMasking",
          summary: "Demonstrate HWN Cloaked Original Value Masking (trusted vs hijacked AI agent)",
          responses: { "200": { description: "Cloaking comparison" } },
        },
      },
      "/api/v1/hwn/redteam": {
        post: {
          operationId: "runHwnPurpleTeamDrill",
          summary: "Run isolated 12-scenario MITRE ATT&CK + OWASP Agentic AI Red-Team benchmark",
          requestBody: {
            required: false,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    category: {
                      type: "string",
                      enum: ["all", "mitre", "owasp-ai", "resilience"],
                    },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Purple-Team scorecard" } },
        },
      },
    },
  };
}

export default async function handler(req, res) {
  const urlObj = new URL(req.url || "/", "https://localhost");
  const path = urlObj.pathname;
  const method = (req.method || "GET").toUpperCase();
  const host = req.headers?.["x-forwarded-host"] || req.headers?.host || "localhost";
  const proto = req.headers?.["x-forwarded-proto"] || (String(host).startsWith("localhost") ? "http" : "https");
  const serverUrl = process.env.USN_PUBLIC_URL || `${proto}://${host}`;

  // Strictly block any host-local filesystem/DB/MCP routes in public stateless mode
  if (
    ["/mcp", "/api/v1/status", "/api/v1/sbk/scan", "/api/v1/incidents", "/api/v1/events/stream", "/api/v1/triage/packet"].includes(
      path
    )
  ) {
    return sendJson(res, 403, {
      error: "Host-local route disabled in stateless public API mode. Install local `usn` for filesystem scanning.",
    });
  }

  try {
    if (method === "GET" && (path === "/" || path === "/health")) {
      return sendJson(res, 200, {
        status: "ok",
        service: "usulnyuk-public-api",
        runtime: "serverless-stateless",
        openapi: `${serverUrl}/openapi.json`,
        privacy_policy: "https://github.com/arer90/usulnyuk/blob/main/PRIVACY.md",
        repo: "https://github.com/arer90/usulnyuk",
      });
    }

    if (method === "GET" && path === "/openapi.json") {
      return sendJson(res, 200, openapiSchema(serverUrl));
    }

    if (method === "GET" && path === "/.well-known/openai-apps-challenge") {
      const tok = (process.env.OPENAI_APPS_VERIFICATION_TOKEN || "").trim();
      if (!tok) return sendJson(res, 404, { error: "verification token not configured" });
      res.statusCode = 200;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      return res.end(tok);
    }

    if (method === "POST" && path === "/api/v1/sbk/agent-guard") {
      const body = await readJsonBody(req);
      const tool = String(body.tool || "shell");
      const action = String(body.action || "");
      const out = runUsn(["sbk", "agent-guard", "--tool", tool, "--action", action]);
      return sendJson(res, 200, JSON.parse(out));
    }

    if (method === "POST" && path === "/api/v1/intel/verify-yara") {
      const body = await readJsonBody(req);
      const rule = String(body.rule || "");
      const tmp = `/tmp/usn_rule_${randomBytes(8).toString("hex")}.yar`;
      writeFileSync(tmp, rule, "utf8");
      try {
        const out = runUsn(["intel", "verify-rule", tmp]);
        return sendJson(res, 200, JSON.parse(out));
      } catch (err) {
        // `verify-rule` exits non-zero when rule is rejected while still printing JSON report to stdout
        if (err && err.stdout) {
          try {
            return sendJson(res, 200, JSON.parse(String(err.stdout)));
          } catch {}
        }
        return sendJson(res, 400, { accepted: false, error: "Invalid YARA rule" });
      } finally {
        try {
          unlinkSync(tmp);
        } catch {}
      }
    }

    if (method === "POST" && path === "/api/v1/privacy/scrub") {
      const body = await readJsonBody(req);
      const text = String(body.text || "");
      const out = runUsn(["privacy", "scrub", "--mode", "strict", text]);
      return sendJson(res, 200, { mode: "strict-anonymous", scrubbed: out.trimEnd() });
    }

    if (method === "GET" && path === "/api/v1/hwn/cloak-demo") {
      const out = runUsn(["hwn", "cloak-demo"]);
      return sendJson(res, 200, JSON.parse(out));
    }

    if (method === "POST" && path === "/api/v1/hwn/redteam") {
      const body = await readJsonBody(req);
      const allowed = new Set(["all", "mitre", "owasp-ai", "resilience"]);
      const cat = allowed.has(body.category) ? body.category : "all";
      const out = runUsn(["hwn", "redteam", "run", "--category", cat, "--json"]);
      return sendJson(res, 200, JSON.parse(out));
    }

    return sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    return sendJson(res, 500, { error: err?.message || "Internal error" });
  }
}

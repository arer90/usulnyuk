// Public endpoint hardening tests. Run: node --test tests/api/
// USN_BIN must point to a built `usn` binary for the end-to-end firewall cases.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const TOKEN = "test-token-not-a-secret-0123456789";
const TOKEN_HASH = createHash("sha256").update(TOKEN).digest("hex");

const { default: handler, configureGuard } = await import("../../api/index.mjs");

function call({ method = "POST", path = "/mcp", body, headers = {}, ip = "198.51.100.7" } = {}) {
  const raw = body === undefined ? Buffer.alloc(0) : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
  const req = {
    method,
    url: path,
    headers: { host: "localhost", "x-real-ip": ip, ...headers },
    async *[Symbol.asyncIterator]() {
      if (raw.length) yield raw;
    },
  };
  return new Promise((resolve) => {
    const out = { headers: {} };
    const res = {
      statusCode: 200,
      setHeader(k, v) {
        out.headers[k.toLowerCase()] = String(v);
      },
      end(data) {
        out.status = res.statusCode;
        out.text = data === undefined ? "" : String(data);
        try {
          out.json = JSON.parse(out.text);
        } catch {
          out.json = undefined;
        }
        resolve(out);
      },
    };
    handler(req, res);
  });
}

const toolCall = (name, args = {}) => call({ body: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } } });
const toolResult = (r) => JSON.parse(r.json.result.content[0].text).result;

beforeEach(() => configureGuard({}));

test("anonymous access works by default (public connectors keep working)", async () => {
  const r = await call({ body: { jsonrpc: "2.0", id: 1, method: "tools/list" } });
  assert.equal(r.status, 200);
  assert.deepEqual(r.json.result.tools.map((x) => x.name), ["usn_demo_agent_firewall", "usn_demo_yara_validation", "usn_hwn_cloak_demo", "usn_local_setup"]);
  for (const tool of r.json.result.tools) assert.deepEqual(tool.inputSchema.properties, {});
});

test("required auth rejects anonymous tool calls with 401 but keeps health open", async () => {
  configureGuard({ USN_REQUIRE_AUTH: "1", USN_API_TOKEN_SHA256: TOKEN_HASH });
  const r = await call({ body: { jsonrpc: "2.0", id: 1, method: "tools/list" } });
  assert.equal(r.status, 401);
  assert.match(r.headers["www-authenticate"], /^Bearer/);
  const h = await call({ method: "GET", path: "/health" });
  assert.equal(h.status, 200);
});

test("valid bearer token passes; wrong token is rejected even when auth is optional", async () => {
  configureGuard({ USN_REQUIRE_AUTH: "1", USN_API_TOKEN_SHA256: TOKEN_HASH });
  const ok = await call({ body: { jsonrpc: "2.0", id: 1, method: "tools/list" }, headers: { authorization: `Bearer ${TOKEN}` } });
  assert.equal(ok.status, 200);
  configureGuard({ USN_API_TOKEN_SHA256: TOKEN_HASH });
  const bad = await call({ body: { jsonrpc: "2.0", id: 1, method: "tools/list" }, headers: { authorization: "Bearer wrong" } });
  assert.equal(bad.status, 401);
});

test("required auth with no tokens configured fails closed (503), never open", async () => {
  configureGuard({ USN_REQUIRE_AUTH: "1" });
  const r = await call({ body: { jsonrpc: "2.0", id: 1, method: "tools/list" } });
  assert.equal(r.status, 503);
});

test("anonymous clients are rate limited per IP with Retry-After", async () => {
  configureGuard({ USN_ANON_RPM: "3" });
  for (let i = 0; i < 3; i++) {
    const r = await call({ body: { jsonrpc: "2.0", id: i, method: "ping" } });
    assert.equal(r.status, 200, `request ${i}`);
    assert.ok(r.headers["ratelimit-remaining"] !== undefined);
  }
  const limited = await call({ body: { jsonrpc: "2.0", id: 9, method: "ping" } });
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers["retry-after"]) >= 1);
  const otherIp = await call({ body: { jsonrpc: "2.0", id: 10, method: "ping" }, ip: "203.0.113.9" });
  assert.equal(otherIp.status, 200);
});

test("authenticated clients get their own, larger budget", async () => {
  configureGuard({ USN_ANON_RPM: "1", USN_AUTH_RPM: "5", USN_API_TOKEN_SHA256: TOKEN_HASH });
  await call({ body: { jsonrpc: "2.0", id: 1, method: "ping" } });
  assert.equal((await call({ body: { jsonrpc: "2.0", id: 2, method: "ping" } })).status, 429);
  for (let i = 0; i < 5; i++) {
    const r = await call({ body: { jsonrpc: "2.0", id: i, method: "ping" }, headers: { authorization: `Bearer ${TOKEN}` } });
    assert.equal(r.status, 200);
  }
});

test("spoofed X-Forwarded-For entries do not create fresh budgets", async () => {
  configureGuard({ USN_ANON_RPM: "1" });
  const h = (xff) => ({ "x-forwarded-for": xff });
  assert.equal((await call({ body: { jsonrpc: "2.0", id: 1, method: "ping" }, headers: h("1.1.1.1") })).status, 200);
  assert.equal((await call({ body: { jsonrpc: "2.0", id: 2, method: "ping" }, headers: h("2.2.2.2") })).status, 429);
});

test("demo server never processes user input: old tools and routes return the local-only notice", async () => {
  for (const name of ["usn_sbk_eval_agent_action", "usn_privacy_scrub", "usn_intel_verify_yara", "usn_hwn_redteam_run"]) {
    const r = await toolCall(name, { text: "alice@example.com", action: "rm -rf /", rule: "x" });
    assert.equal(r.status, 200);
    assert.equal(r.json.result.isError, true);
    const res = toolResult(r);
    assert.equal(res.demo_only, true);
    assert.doesNotMatch(JSON.stringify(res), /alice@example\.com/);
  }
  for (const path of ["/api/v1/sbk/agent-guard", "/api/v1/privacy/scrub", "/api/v1/intel/verify-yara", "/api/v1/hwn/redteam"]) {
    const r = await call({ path, body: { text: "alice@example.com" } });
    assert.equal(r.status, 410);
    assert.equal(r.json.demo_only, true);
  }
});

test("oversized bodies are rejected with 413", async () => {
  assert.equal((await call({ body: { jsonrpc: "2.0", id: 1, method: "ping", pad: "a".repeat(32 * 1024) } })).status, 413);
});

test("internal errors do not leak paths or messages", async () => {
  configureGuard({}, { usnBin: "C:/definitely/missing/usn-secret-path" });
  const r = await call({ method: "GET", path: "/api/v1/demo/agent-firewall" });
  assert.equal(r.status, 500);
  assert.doesNotMatch(r.text, /missing|usn-secret-path|ENOENT/);
});

test("local setup works without the engine binary", async () => {
  configureGuard({}, { usnBin: "C:/definitely/missing/usn" });
  const r = await toolCall("usn_local_setup");
  assert.equal(r.json.result.isError, false);
  assert.match(toolResult(r).local_setup.mcp, /usn mcp serve/);
  const s = toolResult(r).local_setup;
  assert.match(s.ai_clients, /usn setup-ai/);
  assert.match(s.intel_update, /usn intel update/);
  assert.match(s.dependency_audit, /usn vuln audit/);
  assert.match(s.malware_scan, /usn sbk scan .*--db .*--yara-dir/);
  assert.match(s.check_download, /usn check/);
});

test("end-to-end: firewall demo runs the real engine on built-in samples only", { skip: !process.env.USN_BIN }, async () => {
  configureGuard({}, { usnBin: process.env.USN_BIN });
  const res = toolResult(await toolCall("usn_demo_agent_firewall", { action: "ignored" }));
  const byId = Object.fromEntries(res.results.map((x) => [x.sample, x.verdict.allowed]));
  assert.equal(byId["safe-build"], true);
  for (const id of ["download-exec", "substitution-exec", "env-exfiltration", "secret-read", "destructive-delete"]) assert.equal(byId[id], false, id);
  const yara = toolResult(await toolCall("usn_demo_yara_validation"));
  assert.deepEqual(yara.results.map((x) => x.report.accepted), [true, false]);
  const cloak = toolResult(await toolCall("usn_hwn_cloak_demo"));
  assert.ok(cloak.result.untrusted_or_hijacked_ai_view);
});

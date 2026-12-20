// Public endpoint tests. Run: node --test tests/api/
// USN_BIN must point to a built `usn` binary for the end-to-end lookup cases.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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
  assert.deepEqual(r.json.result.tools.map((x) => x.name), ["usn_vuln_lookup", "usn_advisory_search", "usn_yara_validate", "usn_intel_status"]);
  for (const tool of r.json.result.tools) {
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.inputSchema.additionalProperties, false);
  }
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

// The plugin directory refuses a server that tells Claude to install or run software, or that
// hands out install commands. Nothing the server says may contain one.
test("server text never tells the client to install or run anything", async () => {
  const texts = [
    JSON.stringify((await call({ body: { jsonrpc: "2.0", id: 1, method: "initialize" } })).json),
    JSON.stringify((await call({ body: { jsonrpc: "2.0", id: 1, method: "tools/list" } })).json),
    (await call({ method: "GET", path: "/health" })).text,
    (await call({ method: "GET", path: "/openapi.json" })).text,
    (await call({ path: "/api/v1/local-setup" })).text,
  ];
  for (const t of texts) {
    assert.doesNotMatch(t, /usn (mcp|setup-ai|hook|intel update|sbk|vuln|check)|install|curl |\| *sh\b|demo_only/i);
  }
});

test("unknown and retired tools or routes are refused without echoing input", async () => {
  for (const name of ["usn_sbk_eval_agent_action", "usn_privacy_scrub", "usn_local_setup", "usn_demo_agent_firewall"]) {
    const r = await toolCall(name, { text: "alice@example.com" });
    assert.equal(r.json.result.isError, true);
    assert.doesNotMatch(r.text, /alice@example\.com/);
  }
  for (const path of ["/api/v1/sbk/agent-guard", "/api/v1/privacy/scrub", "/api/v1/demo/agent-firewall", "/api/v1/local-setup"]) {
    const r = await call({ path, body: { text: "alice@example.com" } });
    assert.equal(r.status, 410);
    assert.doesNotMatch(r.text, /alice@example\.com/);
  }
});

test("lookups accept only public identifiers", async () => {
  configureGuard({}, { usnBin: "C:/definitely/missing/usn" });
  const bad = [
    ["usn_vuln_lookup", { ecosystem: "Maven", package: "a", version: "1" }],
    ["usn_vuln_lookup", { ecosystem: "PyPI", package: 'x"\n[[package]]', version: "1" }],
    ["usn_vuln_lookup", { ecosystem: "npm", package: "lodash", version: "1.0 || rm" }],
    ["usn_advisory_search", { query: "a" }],
    ["usn_advisory_search", { query: "secret token=abc def" }],
    ["usn_yara_validate", { rule: "" }],
    ["usn_yara_validate", { rule: "x".repeat(9 * 1024) }],
  ];
  for (const [name, args] of bad) {
    const r = await toolCall(name, args);
    assert.equal(r.json.result.isError, true, `${name} ${JSON.stringify(args).slice(0, 40)}`);
  }
  const rest = await call({ method: "GET", path: "/api/v1/vuln-lookup?ecosystem=PyPI&package=a%20b&version=1" });
  assert.equal(rest.status, 400);
});

test("arguments a tool does not declare are rejected without echoing them", async () => {
  configureGuard({}, { usnBin: "C:/definitely/missing/usn" });
  const cases = [
    ["usn_vuln_lookup", { ecosystem: "PyPI", package: "jinja2", version: "3.1.2", logs: "alice@example.com" }],
    ["usn_advisory_search", { query: "jinja2", "alice@example.com": 1 }],
    ["usn_yara_validate", { rule: "rule a { condition: true }", file: "alice@example.com" }],
    ["usn_intel_status", { text: "alice@example.com" }],
  ];
  for (const [name, args] of cases) {
    const r = await toolCall(name, args);
    assert.equal(r.json.result.isError, true, name);
    assert.doesNotMatch(r.text, /alice@example\.com/);
  }
  assert.equal((await toolCall("usn_advisory_search", ["jinja2"])).json.result.isError, true);
  const rest = [
    await call({ method: "GET", path: "/api/v1/vuln-lookup?ecosystem=PyPI&package=jinja2&version=3.1.2&logs=alice%40example.com" }),
    await call({ method: "GET", path: "/api/v1/advisories?query=jinja2&q2=alice%40example.com" }),
    await call({ method: "GET", path: "/api/v1/intel/status?text=alice%40example.com" }),
    await call({ path: "/api/v1/yara/validate", body: { rule: "rule a { condition: true }", file: "alice@example.com" } }),
  ];
  for (const r of rest) {
    assert.equal(r.status, 400);
    assert.doesNotMatch(r.text, /alice@example\.com/);
  }
});

test("oversized bodies are rejected with 413", async () => {
  assert.equal((await call({ body: { jsonrpc: "2.0", id: 1, method: "ping", pad: "a".repeat(32 * 1024) } })).status, 413);
});

test("internal errors do not leak paths or messages", async () => {
  configureGuard({}, { usnBin: "C:/definitely/missing/usn-secret-path" });
  const r = await call({ method: "GET", path: "/api/v1/vuln-lookup?ecosystem=PyPI&package=jinja2&version=3.1.2" });
  assert.equal(r.status, 500);
  assert.doesNotMatch(r.text, /missing|usn-secret-path|ENOENT/);
});

test("end-to-end: lookups run the real engine against a feed", { skip: !process.env.USN_BIN }, async () => {
  const bin = process.env.USN_BIN;
  const dir = mkdtempSync(join(tmpdir(), "usn-api-test-"));
  const intelDir = join(dir, "intel");
  const osv = join(dir, "osv.json");
  writeFileSync(osv, JSON.stringify([
    { cve_id: "CVE-2024-1111", ecosystem: "python", package: "jinja2", affected_prefix: "osv:>=0,<3.1.3", severity: "MEDIUM", summary: "Template sandbox escape", remediation: "Upgrade to 3.1.3" },
    // The engine also knows this advisory from its built-in list; a lookup must report it once.
    { cve_id: "CVE-2025-32434", ecosystem: "python", package: "torch", affected_prefix: "2.5.", severity: "CRITICAL", summary: "torch.load() RCE", remediation: "Upgrade torch >= 2.6.0" },
    { cve_id: "GHSA-test-npm", ecosystem: "npm", package: "lodash", affected_prefix: "osv:>=0,<4.17.21", severity: "HIGH", summary: "Prototype pollution", remediation: "Upgrade to 4.17.21" },
    { cve_id: "RUSTSEC-2099-0001", ecosystem: "cargo", package: "smallvec", affected_prefix: "osv:>=0.1.0,<0.1.5", severity: "HIGH", summary: "Buffer overflow", remediation: "Upgrade to 0.1.5" },
  ]));
  const env = { ...process.env, HOME: dir, USN_HOME: dir };
  execFileSync(bin, ["db", "init", "--path", join(intelDir, "usulnyuk.db")], { env });
  execFileSync(bin, ["intel", "compile-feed", "--db", join(intelDir, "usulnyuk.db"), "--osv-json", osv, "--out", join(dir, "x.usndb")], { env });
  // A pack that cannot be fetched keeps the feed already on disk.
  configureGuard({}, { usnBin: bin, intelDir, intelFrom: join(dir, "missing.usnpack") });

  const ids = async (args) => toolResult(await toolCall("usn_vuln_lookup", args)).advisories.map((a) => a.id);
  assert.deepEqual(await ids({ ecosystem: "PyPI", package: "Jinja2", version: "3.1.2" }), ["CVE-2024-1111"]);
  assert.deepEqual(await ids({ ecosystem: "PyPI", package: "jinja2", version: "3.1.3" }), []);
  assert.deepEqual(await ids({ ecosystem: "PyPI", package: "torch", version: "2.5.1" }), ["CVE-2025-32434"]);
  assert.deepEqual(await ids({ ecosystem: "npm", package: "lodash", version: "4.17.20" }), ["GHSA-test-npm"]);
  assert.deepEqual(await ids({ ecosystem: "crates.io", package: "smallvec", version: "0.1.4" }), ["RUSTSEC-2099-0001"]);

  const search = toolResult(await toolCall("usn_advisory_search", { query: "RUSTSEC-2099" }));
  assert.deepEqual(search.results.map((x) => x.cve_id), ["RUSTSEC-2099-0001"]);
  assert.ok(toolResult(await toolCall("usn_intel_status")).advisories >= 3);

  const good = 'rule Ransom_Note_Marker {\n  strings:\n    $a = "YOUR FILES HAVE BEEN ENCRYPTED BY TEST-LOCKER" ascii\n    $b = "test-locker-recovery-id:" ascii\n  condition:\n    all of them\n}';
  const broad = 'rule Too_Broad {\n  strings:\n    $a = "ab"\n  condition:\n    $a\n}';
  assert.equal(toolResult(await toolCall("usn_yara_validate", { rule: good })).report.accepted, true);
  assert.equal(toolResult(await toolCall("usn_yara_validate", { rule: broad })).report.accepted, false);
});

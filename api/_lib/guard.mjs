// Access control for the public stateless endpoint: optional bearer-token auth,
// per-client rate limits, and a stricter budget for expensive tools.
//
// Env (all optional):
//   USN_API_TOKEN_SHA256  comma-separated hex SHA-256 hashes of accepted bearer tokens
//                         (store hashes, never raw tokens)
//   USN_REQUIRE_AUTH=1    reject anonymous calls; with no tokens configured this fails closed
//   USN_ANON_RPM          anonymous requests per minute per IP        (default 30)
//   USN_AUTH_RPM          authenticated requests per minute per token  (default 300)
//   USN_HEAVY_RPM         red-team drill runs per minute per client    (default 3)
//
// Limits are kept in memory, so they apply per warm serverless instance (best effort).
// A hard global cap needs an edge rule (Vercel WAF rate limiting) in front of this.
import { createHash, timingSafeEqual } from "node:crypto";

const WINDOW_MS = 60_000;
const MAX_TRACKED = 10_000;

function num(v, dflt) {
  const n = Number.parseInt(String(v ?? ""), 10);
  return Number.isFinite(n) && n >= 0 ? n : dflt;
}

export function createGuard(env = {}, now = () => Date.now()) {
  const tokenHashes = String(env.USN_API_TOKEN_SHA256 || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => /^[0-9a-f]{64}$/.test(s))
    .map((h) => Buffer.from(h, "hex"));
  const requireAuth = env.USN_REQUIRE_AUTH === "1";
  const limits = {
    anon: num(env.USN_ANON_RPM, 30),
    auth: num(env.USN_AUTH_RPM, 300),
    heavy: num(env.USN_HEAVY_RPM, 3),
  };
  const buckets = new Map();

  function matchToken(raw) {
    const digest = createHash("sha256").update(raw).digest();
    let ok = false;
    for (const h of tokenHashes) ok = timingSafeEqual(digest, h) || ok;
    return ok ? digest.toString("hex").slice(0, 16) : null;
  }

  // Sliding one-minute token bucket. Returns { ok, limit, remaining, retryAfter }.
  function take(key, limit) {
    const t = now();
    let b = buckets.get(key);
    if (!b) {
      if (buckets.size >= MAX_TRACKED) {
        for (const [k, v] of buckets) if (t - v.ts >= WINDOW_MS) buckets.delete(k);
        if (buckets.size >= MAX_TRACKED) buckets.delete(buckets.keys().next().value);
      }
      b = { tokens: limit, ts: t };
      buckets.set(key, b);
    } else {
      b.tokens = Math.min(limit, b.tokens + ((t - b.ts) * limit) / WINDOW_MS);
      b.ts = t;
    }
    if (b.tokens >= 1) {
      b.tokens -= 1;
      return { ok: true, limit, remaining: Math.floor(b.tokens), retryAfter: 0 };
    }
    const retryAfter = limit > 0 ? Math.max(1, Math.ceil(((1 - b.tokens) * WINDOW_MS) / limit / 1000)) : 60;
    return { ok: false, limit, remaining: 0, retryAfter };
  }

  // Vercel sets x-real-ip to the connecting client; never trust client-supplied XFF entries first.
  function clientIp(headers) {
    const real = headers["x-real-ip"];
    if (real) return String(real).trim();
    const xff = String(headers["x-forwarded-for"] || "");
    const parts = xff.split(",").map((s) => s.trim()).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : "unknown";
  }

  /**
   * Decide whether a request may proceed.
   * @returns {{ ok: true, key: string, headers: object } | { ok: false, status: number, error: string, headers: object }}
   */
  function check(headers) {
    const auth = String(headers.authorization || "");
    let client = null;
    // With no tokens configured, Authorization headers are ignored (anonymous public mode).
    if (auth && tokenHashes.length) {
      const m = /^Bearer\s+(.+)$/i.exec(auth);
      client = m ? matchToken(m[1].trim()) : null;
      if (!client) {
        return { ok: false, status: 401, error: "Invalid bearer token", headers: { "WWW-Authenticate": 'Bearer realm="usulnyuk"' } };
      }
    } else if (requireAuth) {
      if (!tokenHashes.length) {
        return { ok: false, status: 503, error: "Authentication required but not configured", headers: {} };
      }
      return { ok: false, status: 401, error: "Bearer token required", headers: { "WWW-Authenticate": 'Bearer realm="usulnyuk"' } };
    }
    const key = client ? `t:${client}` : `ip:${clientIp(headers)}`;
    const r = take(key, client ? limits.auth : limits.anon);
    const rlHeaders = { "RateLimit-Limit": r.limit, "RateLimit-Remaining": r.remaining };
    if (!r.ok) {
      return { ok: false, status: 429, error: "Rate limit exceeded", headers: { ...rlHeaders, "Retry-After": r.retryAfter } };
    }
    return { ok: true, key, headers: rlHeaders };
  }

  /** Extra budget for expensive tools, keyed by the client from `check`. */
  function checkHeavy(key) {
    const h = take(`heavy:${key}`, limits.heavy);
    if (h.ok) return { ok: true, headers: {} };
    return { ok: false, status: 429, error: "Rate limit exceeded for heavy tool", headers: { "Retry-After": h.retryAfter } };
  }

  return { check, checkHeavy };
}

import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const VERSION = "v0.4.0";
const URL = `https://github.com/arer90/usulnyuk/releases/download/${VERSION}/usn-linux-x86_64-musl`;
const EXPECTED_SHA256 = "32b57eb18d2cfc5fee2b7e8d50edc636d54433cbc724b9ea8dd205f88fd73e73";

const res = await fetch(URL, { redirect: "follow" });
if (!res.ok) {
  throw new Error(`Failed to download ${URL}: HTTP ${res.status}`);
}
const buf = Buffer.from(await res.arrayBuffer());
const actual = createHash("sha256").update(buf).digest("hex");
if (actual !== EXPECTED_SHA256) {
  throw new Error(`SHA-256 mismatch: expected=${EXPECTED_SHA256} actual=${actual}`);
}

const outDir = join("api", "bin");
mkdirSync(outDir, { recursive: true });
const outFile = join(outDir, "usn");
writeFileSync(outFile, buf);
chmodSync(outFile, 0o755);
console.log(`Verified official usn ${VERSION} static Linux binary (${buf.length} bytes, sha256=${actual})`);

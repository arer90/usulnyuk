import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const VERSION = "v0.1.1";
const URL = `https://github.com/arer90/usulnyuk/releases/download/${VERSION}/usn-linux-x86_64-musl`;
const EXPECTED_SHA256 = "aeb941b9760590eb755459e90f4ca841a535cd134734e44ba4d86e28c64db2e8";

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

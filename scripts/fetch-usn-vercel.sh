#!/usr/bin/env bash
set -euo pipefail

# Download & SHA-256 verify the official static Linux x86_64 musl `usn` binary for Vercel Serverless Functions.
VERSION="v0.1.1"
URL="https://github.com/arer90/usulnyuk/releases/download/${VERSION}/usn-linux-x86_64-musl"
EXPECTED_SHA256="aeb941b9760590eb755459e90f4ca841a535cd134734e44ba4d86e28c64db2e8"

mkdir -p api/bin
curl -fsSL "$URL" -o api/bin/usn
ACTUAL_SHA256=$(sha256sum api/bin/usn | awk '{print $1}')
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  echo "SHA-256 mismatch! expected=$EXPECTED_SHA256 actual=$ACTUAL_SHA256" >&2
  rm -f api/bin/usn
  exit 1
fi
chmod +x api/bin/usn
echo "Verified official usn ${VERSION} static Linux binary (${ACTUAL_SHA256})"

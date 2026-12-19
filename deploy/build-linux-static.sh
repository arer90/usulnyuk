#!/usr/bin/env bash
set -euo pipefail

# Build a 100% static zero-dependency Linux server binary (`usn`) via musl.
# Supports native musl toolchain OR Docker BuildKit fallback from macOS/Windows.

ARCH="${1:-x86_64}" # x86_64 or aarch64
TARGET="${ARCH}-unknown-linux-musl"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist/${TARGET}"
mkdir -p "${DIST_DIR}"

echo "[Usulnyuk] Building static Linux binary for ${TARGET}..."

if command -v docker >/dev/null 2>&1; then
  docker build -f "${ROOT_DIR}/deploy/Dockerfile.musl" \
    --build-arg "TARGET_ARCH=${ARCH}" \
    --output "type=local,dest=${DIST_DIR}" \
    "${ROOT_DIR}"
else
  rustup target add "${TARGET}"
  RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release --target "${TARGET}" --bin usn --features full
  cp "${ROOT_DIR}/target/${TARGET}/release/usn" "${DIST_DIR}/usn"
fi

chmod +x "${DIST_DIR}/usn"
ls -lh "${DIST_DIR}/usn"
echo "[Usulnyuk] Static Linux binary ready: ${DIST_DIR}/usn"

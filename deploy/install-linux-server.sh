#!/usr/bin/env bash
set -euo pipefail

# Hardened Linux Server Installer for Usulnyuk (`usn`)
# 1. Installs single static binary -> /usr/local/bin/usn
# 2. Initializes embedded WAL SQLite DB -> /var/lib/usulnyuk/usulnyuk.db (0 external DB servers!)
# 3. Seals PQC Golden Anchor + OS WORM lock for self-protection & self-healing
# 4. Registers hardened systemd watchdog running `usn guard` (CPUQuota=10%, MemoryMax=80M, Restart=always)

BIN_SRC="${1:-./usn}"
INSTALL_BIN="/usr/local/bin/usn"
STATE_DIR="/var/lib/usulnyuk"
ANCHOR_DIR="${STATE_DIR}/golden_anchor"
WATCH_DIR="${2:-/var/www}"

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "Usage: sudo $0 <path-to-static-usn-binary> [watch_dir]"
  exit 1
fi

install -m 0755 "${BIN_SRC}" "${INSTALL_BIN}"
mkdir -p "${STATE_DIR}" "${ANCHOR_DIR}" "${WATCH_DIR}"
chmod 0700 "${STATE_DIR}"

echo "[1/4] Initializing embedded SQLite threat/CVE/incident DB..."
"${INSTALL_BIN}" db init --path "${STATE_DIR}/usulnyuk.db"

echo "[2/4] Sealing PQC Golden Anchor (Ed25519 + ML-DSA-65 + Reed-Solomon + WORM)..."
"${INSTALL_BIN}" sp anchor-seal --target "${INSTALL_BIN}" --anchor-dir "${ANCHOR_DIR}"
"${INSTALL_BIN}" sp lock "${INSTALL_BIN}" || true

echo "[3/4] Installing hardened systemd anti-kill watchdog..."
"${INSTALL_BIN}" sp watchdog-unit --bin-path "${INSTALL_BIN}" --watch-dir "${WATCH_DIR}" --state-dir "${STATE_DIR}" \
  > /etc/systemd/system/usulnyuk-guard.service

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now usulnyuk-guard.service
fi

echo "[4/4] Done! Verify status via: ${INSTALL_BIN} sp status && ${INSTALL_BIN} db stats --path ${STATE_DIR}/usulnyuk.db"

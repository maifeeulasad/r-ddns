#!/usr/bin/env bash
# vm-install-dns.sh — point the VM's system DNS at a locally running
# ddns-resolver, only after the deadman switch is armed.
# Author: Maifee Ul Asad <maifeeulasad@gmail.com>
#
# Prerequisites:
#   1. ddns-resolver already running on 127.0.0.1:53 with --upstream set
#      (e.g. --upstream 1.1.1.1:53). The --upstream flag is REQUIRED for
#      this script to agree to proceed.
#   2. ./vm-safety.sh arm 15   (or whatever minute count you want)
#
# What it does:
#   - Stops systemd-resolved (if present).
#   - Replaces /etc/resolv.conf with a two-line file pointing at 127.0.0.1.
#   - Verifies resolution of one on-chain name AND one off-chain name.
#     If either fails, it calls `vm-safety.sh revert-now` and exits 1.
set -euo pipefail

need_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "re-run with sudo" >&2
    exit 1
  fi
}

VERIFY_ONCHAIN="${VERIFY_ONCHAIN:-r-ddns.local}"
VERIFY_OFFCHAIN="${VERIFY_OFFCHAIN:-example.com}"
BACKUP_DIR="/root/.ddns-backup"
SAFETY="$(dirname "$0")/vm-safety.sh"

main() {
  need_root

  if [[ ! -f "$BACKUP_DIR/resolv.conf" ]]; then
    echo "safety backup not found. Run: sudo $SAFETY arm 15" >&2
    exit 1
  fi

  # Confirm ddns-resolver is listening on :53.
  if ! ss -lun | awk '{print $5}' | grep -qE '(^|:)53$'; then
    echo "nothing listening on udp :53. Start ddns-resolver first." >&2
    exit 1
  fi

  echo "preflight: on-chain name '$VERIFY_ONCHAIN' via 127.0.0.1"
  if ! dig +time=2 +tries=1 +short @127.0.0.1 "$VERIFY_ONCHAIN" >/dev/null; then
    echo "on-chain preflight failed — refusing to install" >&2
    exit 1
  fi

  echo "preflight: off-chain name '$VERIFY_OFFCHAIN' via 127.0.0.1 (uses --upstream)"
  if ! dig +time=3 +tries=1 +short @127.0.0.1 "$VERIFY_OFFCHAIN" >/dev/null; then
    echo "off-chain preflight failed — ddns-resolver likely missing --upstream." >&2
    echo "refusing to install (this is the exact failure mode that locked you out before)." >&2
    exit 1
  fi

  echo "stopping systemd-resolved"
  systemctl stop systemd-resolved || true

  if [[ -L /etc/resolv.conf ]]; then
    rm -f /etc/resolv.conf
  fi
  cat > /etc/resolv.conf <<EOF
# installed by r-ddns vm-install-dns.sh — will be auto-reverted
# via the deadman timer; see $BACKUP_DIR/revert.sh
nameserver 127.0.0.1
options timeout:2 attempts:1
EOF

  echo "post-install sanity checks"
  if ! getent hosts "$VERIFY_OFFCHAIN" >/dev/null; then
    echo "post-install off-chain lookup failed; reverting NOW" >&2
    bash "$SAFETY" revert-now
    exit 1
  fi
  if ! getent hosts "$VERIFY_ONCHAIN" >/dev/null; then
    echo "post-install on-chain lookup failed; reverting NOW" >&2
    bash "$SAFETY" revert-now
    exit 1
  fi
  echo "r-ddns is now the system resolver. Deadman timer will revert automatically."
  echo "cancel the timer with: sudo $SAFETY cancel"
  echo "revert manually with:  sudo $SAFETY revert-now"
}

main "$@"

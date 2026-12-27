#!/usr/bin/env bash
# make-genesis.sh — build a one-admin devnet genesis.json from a keygen output.
# Author: Maifee Ul Asad <maifeeulasad@gmail.com>
#
# Usage:
#   ddns keygen > admin.json
#   ./make-genesis.sh admin.json r-ddns-vm > genesis.json
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <keygen-json> [chain_id]" >&2
  exit 2
fi

KEY_JSON="$1"
CHAIN_ID="${2:-r-ddns-devnet}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

PUB="$(jq -r .pubkey_hex "$KEY_JSON")"
TS="$(date +%s%3N)"

jq -n \
  --arg chain_id "$CHAIN_ID" \
  --argjson ts "$TS" \
  --arg pub "$PUB" \
  '{
     chain_id: $chain_id,
     timestamp_ms: $ts,
     admins: [$pub],
     authorities: [$pub]
   }'

#!/usr/bin/env bash
#
# demo.sh — run the whole pipeline locally: HTTPS test server + attacker
# simulator + the monitor.
#
# Usage:  sudo ./demo.sh <interface>      (use 'lo' for localhost traffic)
#
# Note: monitoring localhost traffic attaches XDP to 'lo', which needs generic
# XDP support on your kernel. Ctrl+C stops everything.

set -euo pipefail

IFACE="${1:?usage: $0 <interface>   (e.g. lo)}"
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$DIR")"

echo "[*] Building ..."
make -C "$DIR" >/dev/null

echo "[*] Starting HTTPS test server (127.0.0.1:8443) ..."
( cd "$ROOT/HTTPS_SERVER" && python3 https_server.py ) &
SRV=$!

echo "[*] Starting attacker simulator ..."
( cd "$DIR" && python3 simulate_malicious.py ) &
SIM=$!

trap 'kill "$SRV" "$SIM" 2>/dev/null || true' EXIT

sleep 1
echo "[*] Starting monitor on $IFACE — Ctrl+C to stop"
echo
"$DIR/user_tls_mon" "$IFACE" "$DIR/ja3me.json"

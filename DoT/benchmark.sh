#!/usr/bin/env bash
#
# benchmark.sh — measure TLS-handshake throughput and the monitor's CPU cost.
#
# Usage:  sudo ./benchmark.sh <interface> [num_connections] [host] [port]
#         (start the HTTPS test server first — see ../HTTPS_SERVER/)
#
# Reports application-level handshakes/sec and the CPU time the monitor consumed
# during the run. Re-run with the monitor stopped to get a baseline to compare.
#
# Requires: python3, bc.

set -euo pipefail

IFACE="${1:?usage: $0 <interface> [num_connections] [host] [port]}"
CONNS="${2:-5000}"
HOST="${3:-127.0.0.1}"
PORT="${4:-8443}"
DIR="$(cd "$(dirname "$0")" && pwd)"

command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }
command -v bc      >/dev/null || { echo "bc required" >&2; exit 1; }

echo "[*] Building ..."
make -C "$DIR" >/dev/null

echo "[*] Starting monitor on $IFACE ..."
"$DIR/user_tls_mon" "$IFACE" "$DIR/ja3me.json" >/tmp/tlsmon_bench.log 2>&1 &
MON_PID=$!
sleep 2
if ! kill -0 "$MON_PID" 2>/dev/null; then
    echo "[!] Monitor failed to start; see /tmp/tlsmon_bench.log" >&2
    exit 1
fi

read_cpu() { awk '{print $14+$15}' "/proc/$1/stat"; }   # utime + stime (jiffies)
HZ=$(getconf CLK_TCK)
CPU_BEFORE=$(read_cpu "$MON_PID")

echo "[*] Generating $CONNS TLS handshakes to $HOST:$PORT ..."
START=$(date +%s.%N)
python3 - "$HOST" "$PORT" "$CONNS" <<'PY'
import socket, ssl, sys
host, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ok = 0
for _ in range(n):
    try:
        s = socket.create_connection((host, port), timeout=5)
        ss = ctx.wrap_socket(s, server_hostname="localhost")
        ss.close()
        ok += 1
    except Exception:
        pass
print(f"completed {ok}/{n} handshakes", file=sys.stderr)
PY
END=$(date +%s.%N)

CPU_AFTER=$(read_cpu "$MON_PID")
kill "$MON_PID" 2>/dev/null || true

ELAPSED=$(echo "$END - $START" | bc -l)
RATE=$(echo "scale=1; $CONNS / $ELAPSED" | bc -l)
CPU_SECS=$(echo "scale=3; ($CPU_AFTER - $CPU_BEFORE) / $HZ" | bc -l)
CPU_PCT=$(echo "scale=2; $CPU_SECS * 100 / $ELAPSED" | bc -l)

echo
echo "===== RESULTS ====="
printf "Handshakes:        %s\n"            "$CONNS"
printf "Elapsed:           %.2f s\n"        "$ELAPSED"
printf "Throughput:        %s handshakes/s\n" "$RATE"
printf "Monitor CPU time:  %s s\n"          "$CPU_SECS"
printf "Monitor CPU load:  %s %% of one core (during run)\n" "$CPU_PCT"
echo "Tip: re-run with the monitor detached for a baseline throughput comparison."

#!/usr/bin/env bash
#
# update_feeds.sh — refresh local threat-intel feeds used by the monitor.
#
#   domain_blocklist.txt  malicious domains, matched against the ClientHello SNI
#   ja3_fingerprints.csv  abuse.ch SSLBL JA3 digests (reference / future import)
#
# Run periodically, e.g. from cron:
#   */30 * * * * /path/to/update_feeds.sh >/dev/null 2>&1
#
# The running monitor hot-reloads domain_blocklist.txt within ~30s of a change.

set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
DOMAINS="$DIR/domain_blocklist.txt"
JA3="$DIR/ja3_fingerprints.csv"

URLHAUS_HOSTS="https://urlhaus.abuse.ch/downloads/hostfile/"
SSLBL_JA3="https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"

echo "[*] Fetching malicious domains from URLhaus ..."
if curl -fsSL "$URLHAUS_HOSTS" -o /tmp/urlhaus_hosts.txt; then
    # hostfile lines look like "127.0.0.1 evil.example.com"; keep the domain.
    awk '/^127\.0\.0\.1/ {print $2}' /tmp/urlhaus_hosts.txt \
        | grep -v '^localhost$' | sort -u > "$DOMAINS.tmp"
    mv "$DOMAINS.tmp" "$DOMAINS"
    echo "[*] Wrote $(wc -l < "$DOMAINS") domains to $DOMAINS"
else
    echo "[!] URLhaus fetch failed; keeping existing $DOMAINS" >&2
fi

echo "[*] Fetching JA3 fingerprints from abuse.ch SSLBL ..."
if curl -fsSL "$SSLBL_JA3" -o "$JA3.tmp"; then
    mv "$JA3.tmp" "$JA3"
    echo "[*] Wrote $JA3"
else
    echo "[!] SSLBL JA3 fetch failed" >&2
fi

echo "[*] Done."

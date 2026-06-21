# eBPF-Based DoT & Malicious TLS Detection

A passive, inline TLS threat detector built on eBPF/XDP. It enforces
DNS-over-TLS (drops plaintext DNS in-kernel) and identifies malicious TLS
**without decrypting traffic**, by fusing several signals from the cleartext
ClientHello and connection metadata:

- **JA3 fingerprinting** of the real ClientHello, matched against a known-bad DB
- **SNI domain reputation** against a hot-reloaded threat-intel blocklist
- **Beaconing detection** from connection timing (C2 "call home" patterns)
- **Per-IP reputation** with strike history

A weighted **risk score** turns these into an `ALLOW`/`ALERT`/`BLOCK` verdict;
on `BLOCK`, the XDP program drops every packet from the offending source inline,
at the driver. Prometheus metrics are exported for observability.

> Origin: started as a simple lab project (a hardcoded JA3 demo) and is being
> grown into the multi-signal detector described above — see the branch notes.

## Architecture

```
                  ┌──────── eBPF / XDP (kernel, data plane) ────────┐
  packets ──────▶ │ drop plaintext DNS │ blocklist → XDP_DROP │     │
                  │ capture ClientHello bytes ──────────────────────┤
                  └───────────────┬─────────────────────▲───────────┘
                       perf buffer │                     │ block IP (map)
                  ┌───────────────▼─────────────────────┴───────────┐
  userspace       │ parse JA3 + SNI · domain reputation · beaconing  │
  (control plane) │ → risk score → verdict → alert / inline block    │
                  │ → Prometheus metrics file                        │
                  └──────────────────────────────────────────────────┘
```

## Disclaimer
**The provided binaries / output files may NOT work on your system.**  
**Please recompile everything yourself using the commands provided.**

## Building

A `Makefile` is provided in `DoT/`:

```bash
cd DoT
make            # build the eBPF object (tls_mon.o) + userspace monitor (user_tls_mon)
make test       # build & run all unit tests (ja3/sni/beacon/score/reputation/metrics)
make clean
```

Run it (use your real interface; `lo` for localhost traffic):

```bash
sudo ./user_tls_mon <interface> ja3me.json
```

### Quick demo

Runs the test HTTPS server, the attacker simulator, and the monitor together:

```bash
cd DoT
sudo ./demo.sh lo
```

**Seeing a detection.** Because JA3 is now computed from the *real* ClientHello,
the demo client's fingerprint must be in `ja3me.json` for a JA3 match to fire
(the bundled DB is real-world malware JA3s, which your local client won't
match). To trigger a `BLOCK`:

1. Start the monitor; note the `[DEBUG] Computed JA3` line and the MD5 digest it
   prints for your client.
2. Add that digest as an entry in `ja3me.json` (so `ja3_known_bad` fires → 60).
3. Uncomment `localhost` in `domain_blocklist.txt` (so `sni_bad_rep` fires →
   +30). Combined score 90 ⇒ `BLOCK`, and the source IP is dropped inline.

This is by design — the detector reflects real traffic rather than a hardcoded
trigger.

### Benchmark

Measures handshake throughput and the monitor's CPU cost (start the test server
first):

```bash
cd DoT
sudo ./benchmark.sh <interface> 5000
```

### Threat feeds

`update_feeds.sh` refreshes the domain blocklist (and JA3 feed) from live threat
intel; cron it to stay current:

```bash
*/30 * * * * /path/to/DoT/update_feeds.sh >/dev/null 2>&1
```

## Changes on branch `feature/real-ja3-parsing`

This branch replaces the previously **hardcoded** JA3 string with a real
fingerprint computed from the captured TLS ClientHello:

- **`ja3.c` / `ja3.h`** — a defensive ClientHello parser that walks the record,
  cipher suites, and extensions to build the JA3 string
  (`Version,Ciphers,Extensions,Curves,PointFormats`), stripping GREASE values
  per RFC 8701. Every read is bounds-checked against the captured length.
- **`user_tls_mon.c`** — the TLS branch now calls `ja3_from_client_hello()`
  instead of emitting a fixed string; the existing MD5 + `ja3me.json` lookup is
  unchanged and now receives a real fingerprint.
- **`tls_mon.c`** — capture window raised `128 -> 512` bytes so a full
  ClientHello reaches userspace. *This enlarges the verified copy loop — confirm
  the program still loads under the verifier on your kernel.*
- **Inline IP blocking + reputation** — a new `blocklist` LRU-hash map keyed by
  source IP. On a malicious JA3, userspace records a strike (`flag_malicious_ip`)
  and, once over `STRIKE_THRESHOLD`, marks the IP blocked; the XDP program then
  drops every packet from that IP at the driver. This turns the tool from a
  passive monitor into an inline enforcer and remembers repeat offenders.
  *Kernel change — not yet verifier-tested on-target.*
- **SNI extraction** — `sni_from_client_hello()` pulls the plaintext
  `server_name` (extension 0x0000) from the same ClientHello, so an alert names
  the destination host, not just its IP. SNI is unencrypted even under TLS 1.3
  (absent ECH), so this needs no decryption.
- **Beaconing detection** — `beacon.c` tracks per-IP connection timestamps and
  flags low-jitter periodic patterns (a classic C2 "call home" signature) from
  timing metadata alone — no fingerprint or decryption. A behavioral signal
  independent of the JA3 match.
- **Domain reputation** — `reputation.c` loads a domain blocklist
  (`domain_blocklist.txt`) and checks the SNI against it (exact + subdomain,
  case-insensitive). The file is hot-reloaded (~30s) and refreshed from live
  threat intel (URLhaus / abuse.ch SSLBL) by `update_feeds.sh`. This makes the
  `sni_bad_rep` scoring signal real.
- **Risk scoring** — `score.c` fuses the signals (known-bad JA3, SNI reputation,
  beaconing, prior strikes) into a 0–100 score and an `ALLOW`/`ALERT`/`BLOCK`
  verdict. No single signal blocks on its own — e.g. a bad JA3 alone alerts, but
  JA3 + beaconing (or JA3 + bad SNI) blocks. The verdict (not a lone JA3 match)
  now drives the alert and the inline block.
- **Observability** — `metrics.c` exports Prometheus counters
  (`tlsmon_handshakes_total`, `tlsmon_alerts_total`, `tlsmon_blocks_total`,
  `tlsmon_beaconing_total`) by atomically writing `tls_mon_metrics.prom` every
  ~5s, scraped via the node_exporter textfile collector — no embedded HTTP
  server. See `prometheus.example.yml` for the scrape + Grafana hints.
- **Unit tests** (`make test`) — `test_ja3` (known ClientHello incl. GREASE +
  SNI, plus truncation fuzz), `test_beacon` (regular/jittered/irregular/few),
  `test_score` (weight + threshold matrix), `test_reputation` (exact/subdomain/
  case + no-false-positive), `test_metrics` (exposition rendering). All pure
  userspace, no eBPF needed.

> Status: the parser is unit-tested in userspace, but the full eBPF build has
> **not yet been run on-target** — verify `make` and a live capture on Linux
> before merging.

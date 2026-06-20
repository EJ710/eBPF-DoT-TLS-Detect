/*
 * metrics.c — Prometheus exposition counters for the TLS monitor.
 */

#include "metrics.h"

#include <stdio.h>
#include <string.h>

static unsigned long long c_handshakes;
static unsigned long long c_alerts;
static unsigned long long c_blocks;
static unsigned long long c_beaconing;

void metrics_inc_handshakes(void) { c_handshakes++; }
void metrics_inc_alerts(void)     { c_alerts++; }
void metrics_inc_blocks(void)     { c_blocks++; }
void metrics_inc_beaconing(void)  { c_beaconing++; }

size_t metrics_render(char *buf, size_t cap)
{
    int n = snprintf(buf, cap,
        "# HELP tlsmon_handshakes_total TLS ClientHellos inspected\n"
        "# TYPE tlsmon_handshakes_total counter\n"
        "tlsmon_handshakes_total %llu\n"
        "# HELP tlsmon_alerts_total Connections scored ALERT or BLOCK\n"
        "# TYPE tlsmon_alerts_total counter\n"
        "tlsmon_alerts_total %llu\n"
        "# HELP tlsmon_blocks_total Source IPs blocked inline\n"
        "# TYPE tlsmon_blocks_total counter\n"
        "tlsmon_blocks_total %llu\n"
        "# HELP tlsmon_beaconing_total Beaconing patterns detected\n"
        "# TYPE tlsmon_beaconing_total counter\n"
        "tlsmon_beaconing_total %llu\n",
        c_handshakes, c_alerts, c_blocks, c_beaconing);

    if (n < 0)
        return 0;
    return (size_t)n < cap ? (size_t)n : cap - 1;
}

int metrics_write(const char *path)
{
    char buf[1024];
    char tmp[1024];

    metrics_render(buf, sizeof(buf));

    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f)
        return -1;
    fputs(buf, f);
    fclose(f);

    /* Atomic replace so a scrape never sees a half-written file. */
    if (rename(tmp, path) != 0)
        return -1;
    return 0;
}

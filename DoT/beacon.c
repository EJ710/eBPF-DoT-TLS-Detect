/*
 * beacon.c — per-IP beaconing detection from connection timing.
 *
 * For each source IP we keep a sliding window of recent connection timestamps.
 * If enough connections arrive at a near-constant interval (low coefficient of
 * variation), we flag the IP as a likely beacon. This is a deliberately simple,
 * explainable heuristic — not an FFT/autocorrelation engine — and it only
 * catches *regular* beacons.
 */

#include "beacon.h"

#include <math.h>
#include <string.h>

#define BEACON_MIN_SAMPLES  4     /* need this many connections to judge       */
#define BEACON_WINDOW       8     /* sliding window of recent timestamps       */
#define BEACON_MAX_CV       0.15  /* max interval coeff. of variation to flag  */
#define BEACON_MIN_INTERVAL 1.0   /* ignore sub-second bursts (not a beacon)   */
#define BEACON_SLOTS        1024  /* max distinct IPs tracked                  */

int beacon_is_periodic(const double *t, int n)
{
    if (n < BEACON_MIN_SAMPLES)
        return 0;

    int m = n - 1;                /* number of inter-arrival intervals */
    double sum = 0.0;
    for (int i = 1; i < n; i++)
        sum += t[i] - t[i - 1];
    double mean = sum / m;
    if (mean < BEACON_MIN_INTERVAL)
        return 0;

    double var = 0.0;
    for (int i = 1; i < n; i++) {
        double d = (t[i] - t[i - 1]) - mean;
        var += d * d;
    }
    var /= m;

    double cv = sqrt(var) / mean;
    return cv < BEACON_MAX_CV;
}

struct beacon_entry {
    uint32_t ip;
    int      used;
    int      count;
    double   ts[BEACON_WINDOW];
};

static struct beacon_entry table[BEACON_SLOTS];

/* Open-addressed lookup/insert; returns NULL only if the table is full. */
static struct beacon_entry *slot_for(uint32_t ip)
{
    uint32_t h = ip % BEACON_SLOTS;
    for (int i = 0; i < BEACON_SLOTS; i++) {
        struct beacon_entry *e = &table[(h + i) % BEACON_SLOTS];
        if (!e->used) {
            e->used = 1;
            e->ip = ip;
            e->count = 0;
            return e;
        }
        if (e->ip == ip)
            return e;
    }
    return NULL;
}

int beacon_record(uint32_t ip, double now)
{
    struct beacon_entry *e = slot_for(ip);
    if (!e)
        return 0;

    if (e->count < BEACON_WINDOW) {
        e->ts[e->count++] = now;
    } else {
        memmove(e->ts, e->ts + 1, (BEACON_WINDOW - 1) * sizeof(double));
        e->ts[BEACON_WINDOW - 1] = now;
    }

    return beacon_is_periodic(e->ts, e->count);
}

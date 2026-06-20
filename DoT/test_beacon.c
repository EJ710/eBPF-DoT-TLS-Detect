/*
 * test_beacon.c — unit test for the beaconing detector.
 *
 * Build & run:  cc -Wall -Wextra beacon.c test_beacon.c -o test_beacon -lm && ./test_beacon
 */

#include "beacon.h"

#include <stdio.h>

static int check(const char *name, int got, int want)
{
    int ok = (got == want);
    printf("  %-28s got=%d want=%d  %s\n", name, got, want, ok ? "ok" : "FAIL");
    return ok;
}

int main(void)
{
    int ok = 1;

    /* Perfectly regular 60s beacon -> periodic. */
    double regular[] = {0, 60, 120, 180, 240, 300};
    ok &= check("regular 60s beacon", beacon_is_periodic(regular, 6), 1);

    /* Small jitter around 60s -> still periodic (within CV threshold). */
    double jittered[] = {0, 59, 121, 180, 242, 299};
    ok &= check("low-jitter beacon", beacon_is_periodic(jittered, 6), 1);

    /* Irregular human-like browsing -> not periodic. */
    double irregular[] = {0, 3, 90, 95, 400, 410};
    ok &= check("irregular traffic", beacon_is_periodic(irregular, 6), 0);

    /* Too few samples -> never flagged. */
    double few[] = {0, 60, 120};
    ok &= check("too few samples", beacon_is_periodic(few, 3), 0);

    /* Sub-second burst -> not a beacon. */
    double burst[] = {0, 0.1, 0.2, 0.3, 0.4};
    ok &= check("sub-second burst", beacon_is_periodic(burst, 5), 0);

    /* Stateful tracker: feed a regular beacon for one IP. */
    uint32_t ip = 0x0100007f; /* 127.0.0.1 */
    int flagged = 0;
    for (int i = 0; i < 6; i++)
        flagged = beacon_record(ip, i * 30.0);
    ok &= check("tracker flags beacon", flagged, 1);

    printf("%s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

/*
 * test_metrics.c — unit test for the Prometheus metrics rendering.
 *
 * Build & run:  cc -Wall -Wextra metrics.c test_metrics.c -o test_metrics && ./test_metrics
 */

#include "metrics.h"

#include <stdio.h>
#include <string.h>

static int ok = 1;

static void want_substr(const char *hay, const char *needle)
{
    int pass = strstr(hay, needle) != NULL;
    if (!pass)
        ok = 0;
    printf("  contains \"%s\"  %s\n", needle, pass ? "ok" : "FAIL");
}

int main(void)
{
    metrics_inc_handshakes();
    metrics_inc_handshakes();
    metrics_inc_handshakes();   /* 3 */
    metrics_inc_alerts();
    metrics_inc_alerts();       /* 2 */
    metrics_inc_blocks();       /* 1 */
    /* beaconing left at 0 */

    char buf[1024];
    size_t n = metrics_render(buf, sizeof(buf));
    printf("rendered %zu bytes:\n%s\n", n, buf);

    want_substr(buf, "tlsmon_handshakes_total 3");
    want_substr(buf, "tlsmon_alerts_total 2");
    want_substr(buf, "tlsmon_blocks_total 1");
    want_substr(buf, "tlsmon_beaconing_total 0");
    want_substr(buf, "# TYPE tlsmon_handshakes_total counter");

    printf("%s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

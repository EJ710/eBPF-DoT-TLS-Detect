/*
 * test_score.c — unit test for the risk scoring / verdict logic.
 *
 * Build & run:  cc -Wall -Wextra score.c test_score.c -o test_score && ./test_score
 */

#include "score.h"

#include <stdio.h>

static int ok = 1;

static void expect(const char *name, struct signals s, int want_score, enum verdict want_v)
{
    int got = score_compute(&s);
    enum verdict v = score_verdict(got);
    int pass = (got == want_score) && (v == want_v);
    if (!pass)
        ok = 0;
    printf("  %-26s score=%3d(want %3d) verdict=%-5s(want %-5s) %s\n",
           name, got, want_score, verdict_name(v), verdict_name(want_v),
           pass ? "ok" : "FAIL");
}

int main(void)
{
    /* nothing -> allow */
    expect("clean",            (struct signals){0,0,0,0},        0,  VERDICT_ALLOW);
    /* JA3 alone -> alert (needs corroboration to block) */
    expect("ja3 only",         (struct signals){1,0,0,0},        60, VERDICT_ALERT);
    /* JA3 + beaconing -> block */
    expect("ja3 + beacon",     (struct signals){1,0,1,0},        85, VERDICT_BLOCK);
    /* JA3 + bad SNI -> block */
    expect("ja3 + sni",        (struct signals){1,1,0,0},        90, VERDICT_BLOCK);
    /* beaconing alone -> allow */
    expect("beacon only",      (struct signals){0,0,1,0},        25, VERDICT_ALLOW);
    /* beaconing + 2 strikes -> alert */
    expect("beacon + 2 strike",(struct signals){0,0,1,2},        45, VERDICT_ALERT);
    /* strikes are capped so history alone never blocks */
    expect("10 strikes capped", (struct signals){0,0,0,10},      30, VERDICT_ALLOW);
    /* JA3 + many strikes -> block, clamped to 100 */
    expect("ja3 + 10 strikes", (struct signals){1,0,0,10},       90, VERDICT_BLOCK);

    printf("%s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

/*
 * test_reputation.c — unit test for the domain blocklist loader/matcher.
 *
 * Writes a temporary blocklist, loads it, and checks exact / subdomain /
 * case-insensitive matching plus the no-match case.
 *
 * Build & run:  cc -Wall -Wextra reputation.c test_reputation.c -o test_reputation && ./test_reputation
 */

#include "reputation.h"

#include <stdio.h>
#include <stdlib.h>

static int ok = 1;

static void check(const char *name, int got, int want)
{
    int pass = (got == want);
    if (!pass)
        ok = 0;
    printf("  %-30s got=%d want=%d  %s\n", name, got, want, pass ? "ok" : "FAIL");
}

int main(void)
{
    const char *path = "/tmp/test_blocklist.txt";
    FILE *f = fopen(path, "w");
    if (!f) {
        printf("FAIL: cannot write temp file\n");
        return 1;
    }
    fputs("# malicious domains\n"
          "evil.com\n"
          "Bad-C2.NET\n"
          "\n"
          "   spaced.org   \n", f);
    fclose(f);

    int n = reputation_load(path);
    check("loaded 3 domains", n, 3);
    check("exact match", domain_is_blocked("evil.com"), 1);
    check("subdomain match", domain_is_blocked("c2.evil.com"), 1);
    check("deep subdomain", domain_is_blocked("a.b.evil.com"), 1);
    check("case-insensitive", domain_is_blocked("BAD-C2.net"), 1);
    check("trimmed entry", domain_is_blocked("spaced.org"), 1);
    check("benign domain", domain_is_blocked("example.com"), 0);
    check("substring is not match", domain_is_blocked("notevil.com"), 0);
    check("empty host", domain_is_blocked(""), 0);

    reputation_free();
    remove(path);

    printf("%s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

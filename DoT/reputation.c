/*
 * reputation.c — domain blocklist loaded from a feed file, matched against SNI.
 */

#include "reputation.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char  **domains = NULL;
static size_t  domain_count = 0;
static time_t  loaded_mtime = 0;

static void lowercase(char *s)
{
    for (; *s; s++)
        *s = (char)tolower((unsigned char)*s);
}

void reputation_free(void)
{
    for (size_t i = 0; i < domain_count; i++)
        free(domains[i]);
    free(domains);
    domains = NULL;
    domain_count = 0;
}

int reputation_load(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;

    reputation_free();

    char line[256];
    size_t cap = 0;
    while (fgets(line, sizeof(line), f)) {
        /* trim trailing whitespace/newline */
        size_t n = strlen(line);
        while (n > 0 && isspace((unsigned char)line[n - 1]))
            line[--n] = '\0';
        /* trim leading whitespace */
        char *p = line;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p == '\0' || *p == '#')
            continue;

        if (domain_count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            char **nd = realloc(domains, ncap * sizeof(*domains));
            if (!nd) {
                fclose(f);
                return -1;
            }
            domains = nd;
            cap = ncap;
        }
        char *dup = strdup(p);
        if (!dup) {
            fclose(f);
            return -1;
        }
        lowercase(dup);
        domains[domain_count++] = dup;
    }
    fclose(f);

    struct stat st;
    if (stat(path, &st) == 0)
        loaded_mtime = st.st_mtime;

    return (int)domain_count;
}

int reputation_refresh(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return -1;
    if (st.st_mtime == loaded_mtime)
        return 0;
    return reputation_load(path) < 0 ? -1 : 1;
}

int domain_is_blocked(const char *host)
{
    if (!host || !*host || domain_count == 0)
        return 0;

    char h[256];
    snprintf(h, sizeof(h), "%s", host);
    lowercase(h);
    size_t hlen = strlen(h);

    for (size_t i = 0; i < domain_count; i++) {
        const char *d = domains[i];
        size_t dlen = strlen(d);
        if (hlen == dlen && strcmp(h, d) == 0)
            return 1;                       /* exact match */
        if (hlen > dlen + 1 &&
            h[hlen - dlen - 1] == '.' &&
            strcmp(h + hlen - dlen, d) == 0)
            return 1;                       /* subdomain of a listed domain */
    }
    return 0;
}

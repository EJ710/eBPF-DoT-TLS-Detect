#ifndef REPUTATION_H
#define REPUTATION_H

/*
 * Domain reputation: a blocklist of malicious domains checked against the SNI
 * pulled from the ClientHello. The list is loaded from a plain-text file (one
 * domain per line, '#' comments) that an external feed updater refreshes — see
 * update_feeds.sh — and is hot-reloaded when the file changes.
 */

/*
 * Load the blocklist from `path` (one domain per line; blank lines and lines
 * starting with '#' are ignored). Replaces any previously loaded list.
 * Returns the number of domains loaded, or -1 on error (e.g. missing file).
 */
int reputation_load(const char *path);

/*
 * Reload `path` only if its mtime changed since the last load. Returns 1 if
 * reloaded, 0 if unchanged, -1 on error.
 */
int reputation_refresh(const char *path);

/*
 * Return 1 if `host` is blocked: an exact match, or a subdomain of a listed
 * domain (listing "evil.com" also blocks "c2.evil.com"). Case-insensitive.
 */
int domain_is_blocked(const char *host);

/* Release all loaded entries. */
void reputation_free(void);

#endif /* REPUTATION_H */

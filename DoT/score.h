#ifndef SCORE_H
#define SCORE_H

/*
 * Risk scoring: fuse the independent detection signals into a single 0..100
 * score and an action. No single signal is trusted on its own — a known-bad
 * JA3, a beaconing pattern, and prior strikes each contribute weight, so a
 * confident verdict needs corroboration. This is what separates the tool from
 * a one-shot "JA3 matched -> block" check.
 */

struct signals {
    int ja3_known_bad;   /* JA3 matched the malicious fingerprint DB         */
    int sni_bad_rep;     /* SNI host matched a domain blocklist (feed: TODO) */
    int beaconing;       /* regular beaconing pattern detected               */
    int prior_strikes;   /* times this source IP was already flagged         */
};

enum verdict { VERDICT_ALLOW = 0, VERDICT_ALERT, VERDICT_BLOCK };

/* Fuse signals into a 0..100 risk score. */
int score_compute(const struct signals *s);

/* Map a risk score to an action. */
enum verdict score_verdict(int score);

/* Human-readable verdict name. */
const char *verdict_name(enum verdict v);

#endif /* SCORE_H */

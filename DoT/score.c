/*
 * score.c — weighted fusion of detection signals into a risk score + verdict.
 */

#include "score.h"

/* Per-signal weights (points out of 100). */
#define W_JA3        60   /* known-malicious JA3 fingerprint           */
#define W_SNI        30   /* SNI host on a domain blocklist            */
#define W_BEACON     25   /* regular beaconing pattern                 */
#define W_STRIKE     10   /* per prior strike ...                      */
#define W_STRIKE_MAX 30   /* ... capped, so history alone can't block  */

/* Verdict thresholds. */
#define T_BLOCK 70
#define T_ALERT 40

int score_compute(const struct signals *s)
{
    int score = 0;

    if (s->ja3_known_bad)
        score += W_JA3;
    if (s->sni_bad_rep)
        score += W_SNI;
    if (s->beaconing)
        score += W_BEACON;

    int strike_pts = s->prior_strikes * W_STRIKE;
    if (strike_pts > W_STRIKE_MAX)
        strike_pts = W_STRIKE_MAX;
    score += strike_pts;

    if (score > 100)
        score = 100;
    return score;
}

enum verdict score_verdict(int score)
{
    if (score >= T_BLOCK)
        return VERDICT_BLOCK;
    if (score >= T_ALERT)
        return VERDICT_ALERT;
    return VERDICT_ALLOW;
}

const char *verdict_name(enum verdict v)
{
    switch (v) {
    case VERDICT_BLOCK: return "BLOCK";
    case VERDICT_ALERT: return "ALERT";
    default:            return "ALLOW";
    }
}

#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>

/*
 * Lightweight Prometheus metrics. The monitor periodically writes an exposition
 * file (e.g. tls_mon_metrics.prom) that the node_exporter textfile collector
 * scrapes — no embedded HTTP server needed. Counters are process-local and
 * updated from the single-threaded perf-buffer callback.
 */

void metrics_inc_handshakes(void);  /* a ClientHello was parsed   */
void metrics_inc_alerts(void);      /* verdict ALERT or BLOCK     */
void metrics_inc_blocks(void);      /* a source IP was blocked    */
void metrics_inc_beaconing(void);   /* a beaconing pattern fired  */

/* Render Prometheus exposition text into `buf` (NUL-terminated); returns len. */
size_t metrics_render(char *buf, size_t cap);

/* Render and atomically write to `path`. Returns 0 on success, -1 on error. */
int metrics_write(const char *path);

#endif /* METRICS_H */

#ifndef BEACON_H
#define BEACON_H

#include <stdint.h>

/*
 * Behavioral beaconing detection.
 *
 * C2 implants typically "call home" on a roughly fixed interval. This module
 * watches per-source-IP connection timestamps and flags low-jitter periodic
 * patterns — entirely from timing metadata, so no decryption or fingerprint is
 * needed. It detects *regular* beacons (low inter-arrival variance); heavily
 * jittered beacons are out of scope for this simple coefficient-of-variation
 * approach.
 */

/*
 * Pure test seam: given `n` ascending connection timestamps (seconds), return 1
 * if they form a regular beaconing pattern, else 0.
 */
int beacon_is_periodic(const double *timestamps, int n);

/*
 * Stateful tracker: record a connection from `ip` (network byte order) at time
 * `now` (seconds), and return 1 if that IP now looks like it is beaconing.
 */
int beacon_record(uint32_t ip, double now);

#endif /* BEACON_H */

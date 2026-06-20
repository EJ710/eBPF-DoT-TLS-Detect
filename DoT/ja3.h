#ifndef JA3_H
#define JA3_H

#include <stdint.h>

/*
 * Parse a TLS ClientHello and build its JA3 string.
 *
 * `buf` must point at the start of the TLS record header (the 0x16 byte).
 * `len` is the number of valid bytes available in `buf` (may be a truncated
 * capture — the parser is defensive and never reads past `len`).
 *
 * Returns a malloc'd JA3 string of the form
 *     SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats
 * (decimal values, '-'-separated within a field, GREASE values omitted),
 * or NULL if the buffer is not a parseable ClientHello.
 *
 * The caller owns the returned string and must free() it.
 */
char *ja3_from_client_hello(const uint8_t *buf, uint32_t len);

#endif /* JA3_H */

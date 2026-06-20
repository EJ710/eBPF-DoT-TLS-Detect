/*
 * test_ja3.c — standalone unit test for the JA3 parser.
 *
 * Builds a known ClientHello (with GREASE values that must be stripped) and
 * checks the parser produces the expected JA3 string. Also fuzzes every
 * truncation length to confirm the parser never reads out of bounds.
 *
 * Build & run:  cc -Wall -Wextra ja3.c test_ja3.c -o test_ja3 && ./test_ja3
 */

#include "ja3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    uint8_t hello[] = {
        /* TLS record header: handshake, TLS1.0, len=0x47 */
        0x16, 0x03, 0x01, 0x00, 0x47,
        /* Handshake header: ClientHello, len=0x43 */
        0x01, 0x00, 0x00, 0x43,
        /* client_version = TLS 1.2 (771) */
        0x03, 0x03,
        /* random (32 bytes) */
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        /* session_id length = 0 */
        0x00,
        /* cipher_suites: len=6 -> GREASE(0a0a), 4865(1301), 4866(1302) */
        0x00, 0x06,
        0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02,
        /* compression methods: len=1 -> null */
        0x01, 0x00,
        /* extensions: total len = 0x14 (20) */
        0x00, 0x14,
        /* ext GREASE (0a0a), len 0 -> must be stripped */
        0x0a, 0x0a, 0x00, 0x00,
        /* ext supported_groups (000a): list 29(001d), 23(0017) */
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17,
        /* ext ec_point_formats (000b): format 0 */
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
    };

    const char *expected = "771,4865-4866,10-11,29-23,0";

    char *ja3 = ja3_from_client_hello(hello, sizeof(hello));
    if (!ja3) {
        printf("FAIL: parser returned NULL\n");
        return 1;
    }

    printf("got:      %s\n", ja3);
    printf("expected: %s\n", expected);
    int ok = (strcmp(ja3, expected) == 0);
    printf("%s\n", ok ? "PASS" : "FAIL");
    free(ja3);

    /* Truncation safety: feed every prefix length; must not crash. */
    for (uint32_t l = 0; l <= sizeof(hello); l++)
        free(ja3_from_client_hello(hello, l));
    printf("truncation fuzz (0..%zu bytes): no crash\n", sizeof(hello));

    return ok ? 0 : 1;
}

/*
 * test_ja3.c — standalone unit test for the JA3 + SNI parsers.
 *
 * Builds a known ClientHello (with GREASE values that must be stripped and an
 * SNI extension) and checks the parsers produce the expected JA3 string and
 * host name. Also fuzzes every truncation length to confirm the parsers never
 * read out of bounds.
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
        /* TLS record header: handshake, TLS1.0, len=0x5b */
        0x16, 0x03, 0x01, 0x00, 0x5b,
        /* Handshake header: ClientHello, len=0x57 */
        0x01, 0x00, 0x00, 0x57,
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
        /* extensions: total len = 0x28 (40) */
        0x00, 0x28,
        /* ext GREASE (0a0a), len 0 -> must be stripped */
        0x0a, 0x0a, 0x00, 0x00,
        /* ext server_name (0000): host_name "example.com" */
        0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x00, 0x0b,
        0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        /* ext supported_groups (000a): list 29(001d), 23(0017) */
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17,
        /* ext ec_point_formats (000b): format 0 */
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
    };

    const char *expected_ja3 = "771,4865-4866,0-10-11,29-23,0";
    const char *expected_sni = "example.com";
    int ok = 1;

    char *ja3 = ja3_from_client_hello(hello, sizeof(hello));
    printf("JA3 got:      %s\n", ja3 ? ja3 : "(null)");
    printf("JA3 expected: %s\n", expected_ja3);
    if (!ja3 || strcmp(ja3, expected_ja3) != 0)
        ok = 0;
    free(ja3);

    char *sni = sni_from_client_hello(hello, sizeof(hello));
    printf("SNI got:      %s\n", sni ? sni : "(null)");
    printf("SNI expected: %s\n", expected_sni);
    if (!sni || strcmp(sni, expected_sni) != 0)
        ok = 0;
    free(sni);

    printf("%s\n", ok ? "PASS" : "FAIL");

    /* Truncation safety: feed every prefix length; must not crash. */
    for (uint32_t l = 0; l <= sizeof(hello); l++) {
        free(ja3_from_client_hello(hello, l));
        free(sni_from_client_hello(hello, l));
    }
    printf("truncation fuzz (0..%zu bytes): no crash\n", sizeof(hello));

    return ok ? 0 : 1;
}

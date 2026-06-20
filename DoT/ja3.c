/*
 * ja3.c — real JA3 fingerprint extraction from a TLS ClientHello.
 *
 * Replaces the previous hardcoded JA3 string. This parser walks the actual
 * ClientHello structure (RFC 8446 / 5246 layout) and emits a JA3 string per
 * the spec at https://github.com/salesforce/ja3:
 *
 *     SSLVersion,Cipher,SSLExtension,EllipticCurve,EllipticCurvePointFormat
 *
 * GREASE values (RFC 8701) are excluded, exactly as the JA3 spec requires.
 * Every read is bounds-checked against `len`, so a malformed or truncated
 * capture yields NULL or a best-effort string rather than an over-read.
 */

#include "ja3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * GREASE values (RFC 8701) are of the form 0x{N}A{N}A where the high and low
 * bytes are identical and the low nibble of each is 0xA: 0x0a0a, 0x1a1a, ...
 * 0xfafa. They must be stripped from every JA3 field.
 */
static int is_grease(uint16_t v)
{
    return ((v & 0x0f0f) == 0x0a0a) && (((v >> 8) & 0xff) == (v & 0xff));
}

/* Append a decimal uint16 to a bounded buffer, '-'-prefixed unless first. */
static void append_num(char *dst, size_t cap, size_t *pos, int *first, uint16_t val)
{
    int n;

    if (*pos >= cap)
        return;
    n = snprintf(dst + *pos, cap - *pos, *first ? "%u" : "-%u", val);
    if (n > 0 && (size_t)n < cap - *pos) {
        *pos += (size_t)n;
        *first = 0;
    }
}

char *ja3_from_client_hello(const uint8_t *buf, uint32_t len)
{
    uint32_t off = 0;
    size_t pos = 0;
    int first;

    /* ---- TLS record header (5 bytes) ---- */
    if (len < 5 || buf[0] != 0x16)          /* content_type == handshake */
        return NULL;
    off = 5;                                /* skip type(1) ver(2) len(2) */

    /* ---- Handshake header (4 bytes) ---- */
    if (off + 4 > len || buf[off] != 0x01)  /* handshake_type == ClientHello */
        return NULL;
    off += 4;                               /* skip type(1) len(3) */

    /* ---- client_version (JA3 field 1) ---- */
    if (off + 2 > len)
        return NULL;
    uint16_t client_version = (uint16_t)((buf[off] << 8) | buf[off + 1]);
    off += 2;

    /* ---- random (32 bytes) ---- */
    if (off + 32 > len)
        return NULL;
    off += 32;

    /* ---- session_id ---- */
    if (off + 1 > len)
        return NULL;
    uint8_t sid_len = buf[off];
    off += 1 + sid_len;
    if (off > len)
        return NULL;

    /* ---- cipher suites (JA3 field 2) ---- */
    if (off + 2 > len)
        return NULL;
    uint16_t cs_len = (uint16_t)((buf[off] << 8) | buf[off + 1]);
    off += 2;
    uint32_t cs_end = off + cs_len;
    if (cs_end > len)
        return NULL;

    const size_t cap = 4096;
    char *ja3 = malloc(cap);
    if (!ja3)
        return NULL;

    /* field 1 */
    pos += (size_t)snprintf(ja3, cap, "%u,", client_version);

    /* field 2: ciphers */
    first = 1;
    for (uint32_t p = off; p + 2 <= cs_end; p += 2) {
        uint16_t cs = (uint16_t)((buf[p] << 8) | buf[p + 1]);
        if (!is_grease(cs))
            append_num(ja3, cap, &pos, &first, cs);
    }
    off = cs_end;
    if (pos < cap)
        ja3[pos++] = ',';

    /* ---- compression methods ---- */
    if (off + 1 > len)
        goto no_extensions;
    uint8_t comp_len = buf[off];
    off += 1 + comp_len;

    /* ---- extensions ---- */
    if (off + 2 > len)
        goto no_extensions;
    uint16_t ext_total = (uint16_t)((buf[off] << 8) | buf[off + 1]);
    off += 2;
    uint32_t ext_end = off + ext_total;
    if (ext_end > len)
        ext_end = len;                      /* tolerate a truncated capture */

    /* field 3: extension types, while collecting fields 4 & 5 */
    char curves[1024];  size_t cpos = 0; int cfirst = 1;
    char points[256];   size_t ppos = 0; int pfirst = 1;
    first = 1;
    while (off + 4 <= ext_end) {
        uint16_t etype = (uint16_t)((buf[off] << 8) | buf[off + 1]);
        uint16_t elen  = (uint16_t)((buf[off + 2] << 8) | buf[off + 3]);
        off += 4;
        if (off + elen > ext_end)
            break;                          /* malformed/truncated extension */

        if (!is_grease(etype))
            append_num(ja3, cap, &pos, &first, etype);

        if (etype == 0x000a && elen >= 2) {            /* supported_groups */
            uint16_t list_len = (uint16_t)((buf[off] << 8) | buf[off + 1]);
            uint32_t gend = off + 2 + list_len;
            if (gend > off + elen)
                gend = off + elen;
            for (uint32_t gp = off + 2; gp + 2 <= gend; gp += 2) {
                uint16_t g = (uint16_t)((buf[gp] << 8) | buf[gp + 1]);
                if (!is_grease(g))
                    append_num(curves, sizeof(curves), &cpos, &cfirst, g);
            }
        } else if (etype == 0x000b && elen >= 1) {     /* ec_point_formats */
            uint8_t list_len = buf[off];
            uint32_t pend = off + 1 + list_len;
            if (pend > off + elen)
                pend = off + elen;
            for (uint32_t pp = off + 1; pp < pend; pp += 1)
                append_num(points, sizeof(points), &ppos, &pfirst, buf[pp]);
        }

        off += elen;
    }
    curves[cpos] = '\0';
    points[ppos] = '\0';

    /* fields 3->4->5 separators and values */
    if (pos < cap)
        ja3[pos++] = ',';
    pos += (size_t)snprintf(ja3 + pos, cap - pos, "%s,%s", curves, points);
    ja3[pos < cap ? pos : cap - 1] = '\0';
    return ja3;

no_extensions:
    /* No extensions: fields 3, 4, 5 are empty. */
    if (pos + 2 < cap) {
        ja3[pos++] = ',';
        ja3[pos++] = ',';
    }
    ja3[pos < cap ? pos : cap - 1] = '\0';
    return ja3;
}

/*
 * Skip the fixed ClientHello prologue (record + handshake headers, version,
 * random, session_id, cipher suites, compression methods) and return the
 * offset/end of the extensions block. Returns 0 on success, -1 otherwise.
 */
static int find_extensions(const uint8_t *buf, uint32_t len,
                           uint32_t *ext_off, uint32_t *ext_end)
{
    uint32_t off = 0;

    if (len < 5 || buf[0] != 0x16)
        return -1;
    off = 5;
    if (off + 4 > len || buf[off] != 0x01)
        return -1;
    off += 4;
    off += 2;                       /* client_version */
    off += 32;                      /* random */
    if (off + 1 > len)
        return -1;
    off += 1 + buf[off];            /* session_id */
    if (off + 2 > len)
        return -1;
    off += 2 + ((buf[off] << 8) | buf[off + 1]);   /* cipher suites */
    if (off + 1 > len)
        return -1;
    off += 1 + buf[off];            /* compression methods */
    if (off + 2 > len)
        return -1;
    uint32_t total = (buf[off] << 8) | buf[off + 1];
    off += 2;
    uint32_t end = off + total;
    if (end > len)
        end = len;                  /* tolerate truncation */
    *ext_off = off;
    *ext_end = end;
    return 0;
}

char *sni_from_client_hello(const uint8_t *buf, uint32_t len)
{
    uint32_t off, ext_end;

    if (find_extensions(buf, len, &off, &ext_end) < 0)
        return NULL;

    while (off + 4 <= ext_end) {
        uint16_t etype = (uint16_t)((buf[off] << 8) | buf[off + 1]);
        uint16_t elen  = (uint16_t)((buf[off + 2] << 8) | buf[off + 3]);
        off += 4;
        if (off + elen > ext_end)
            return NULL;

        if (etype == 0x0000) {                       /* server_name */
            uint32_t p = off;
            if (p + 2 > off + elen)
                return NULL;
            p += 2;                                  /* server_name_list length */
            if (p + 3 > off + elen)
                return NULL;
            uint8_t name_type = buf[p];              /* 0 == host_name */
            uint16_t name_len = (uint16_t)((buf[p + 1] << 8) | buf[p + 2]);
            p += 3;
            if (name_type != 0 || p + name_len > off + elen)
                return NULL;
            char *sni = malloc((size_t)name_len + 1);
            if (!sni)
                return NULL;
            memcpy(sni, buf + p, name_len);
            sni[name_len] = '\0';
            return sni;
        }

        off += elen;
    }
    return NULL;
}

/* lici: line-by-line C port of the embedded C source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The upstream is one main() for an LPC2148 board with UART input; its three loops are copied here (lici_for_LPC2148.c). */
static const unsigned char s_e[16] = {3,0xf,0xe,1,0,0xa,5,8,0xc,4,0xb,2,9,7,6,0xd};
static const unsigned char s_d[16] = {4,3,0xb,0,9,6,0xe,0xd,7,0xc,5,0xa,8,0xf,2,1};
typedef struct { uint64_t p[31]; } shim_ctx;
static uint32_t sub(const unsigned char *s, uint32_t c) { uint32_t i, z = 0; for (i = 0; i < 32; i += 4) z |= (uint32_t)s[(c >> (28 - i)) & 0xf] << (28 - i); return z; }
static uint32_t rd32(const unsigned char *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
static void wr32(unsigned char *b, uint32_t v) { b[0] = (unsigned char)(v >> 24); b[1] = (unsigned char)(v >> 16); b[2] = (unsigned char)(v >> 8); b[3] = (unsigned char)v; }
static void setup(shim_ctx *c, const unsigned char *key) {
    uint64_t k[2], temp; unsigned m, i1, r;
    k[0] = (uint64_t)rd32(key + 8) << 32 | rd32(key + 12); k[1] = (uint64_t)rd32(key) << 32 | rd32(key + 4);
    for (r = 0; r < 31; r++) {
        temp = k[1];
        k[1] = (temp << 13) | (k[0] >> (64 - 13));
        k[0] = (k[0] << 13) | (temp >> (64 - 13));
        m = 0;
        for (i1 = 0; i1 < 2; i1++) m |= ((unsigned)s_e[(k[1] >> (i1 * 4)) & 0xF] << (i1 * 4)) & 0xff;
        k[1] &= 0xffffffffffffff00ULL; k[1] |= m & 0xFF;
        temp = ((k[1] & 0xF800000000000000ULL) >> (64 - 5)) ^ (0x1f & r);
        k[1] &= 0x07FFFFFFFFFFFFFFULL; k[1] |= temp << (64 - 5);
        c->p[r] = k[1];
    }
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    uint32_t d0 = rd32(in), d1 = rd32(in + 4), t; int j;
    for (j = 0; j < 31; j++) {
        d0 = sub(s_e, d0);
        d1 = d1 ^ d0 ^ (uint32_t)c->p[j]; d1 = (d1 << 3) | (d1 >> 29);
        d0 = d1 ^ d0 ^ (uint32_t)(c->p[j] >> 32); d0 = (d0 >> 7) | (d0 << 25);
        t = d1; d1 = d0; d0 = t;
    }
    wr32(out, d0); wr32(out + 4, d1);
}
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    uint32_t d0 = rd32(in), d1 = rd32(in + 4), t; int j;
    for (j = 30; j >= 0; j--) {
        t = d0; d0 = d1; d1 = t;
        d0 = (d0 << 7) | (d0 >> 25); d0 = d1 ^ d0 ^ (uint32_t)(c->p[j] >> 32);
        d1 = (d1 >> 3) | (d1 << 29); d1 = d0 ^ d1 ^ (uint32_t)c->p[j];
        d0 = sub(s_d, d0);
    }
    wr32(out, d0); wr32(out + 4, d1);
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 16) return NULL;
    c = (shim_ctx *)calloc(1, sizeof(shim_ctx));
    if (c == NULL) return NULL;
    setup(c, key);
    return c;
}

int shim_enc(const void *c, const unsigned char *in, unsigned char *out) {
    enc((const shim_ctx *)c, in, out);
    return 0;
}

int shim_dec(const void *c, const unsigned char *in, unsigned char *out) {
    dec((const shim_ctx *)c, in, out);
    return 0;
}

void shim_free(void *c) {
    if (c != NULL) {
        wipe(c, sizeof(shim_ctx));
        free(c);
    }
}

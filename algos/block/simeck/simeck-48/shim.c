/* NextSSL adapter for simeck-48 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "simeck48.h"

typedef struct { uint32_t k[4], rk[36]; } shim_ctx;
static uint32_t rd(const unsigned char *b) { return (uint32_t)b[0] << 16 | (uint32_t)b[1] << 8 | b[2]; }
static void wr(unsigned char *b, uint32_t v) { b[0] = (unsigned char)(v >> 16); b[1] = (unsigned char)(v >> 8); b[2] = (unsigned char)v; }
/* the round keys are kept for decryption; same loop as the upstream, with its ROUND48 macro */
static void setup(shim_ctx *c, const unsigned char *k) {
    uint32_t t, keys[4], constant = 0xFFFFFC, sequence = 0x9A42BB1F; int i;
    for (i = 0; i < 4; i++) keys[i] = c->k[i] = rd(k + 9 - 3 * i);
    for (i = 0; i < 36; i++) {
        c->rk[i] = keys[0];
        constant &= 0xFFFFFC; constant |= sequence & 1; sequence >>= 1;
        ROUND48(constant, keys[1], keys[0], t);
        t = keys[1]; keys[1] = keys[2]; keys[2] = keys[3]; keys[3] = t;
    }
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { uint32_t p[2], q[2]; p[1] = rd(in); p[0] = rd(in + 3); simeck_48_96(c->k, p, q); wr(out, q[1]); wr(out + 3, q[0]); }
/* Feistel: the inverse is the same round with the halves exchanged and the round keys in reverse order */
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { uint32_t l = rd(in + 3), r = rd(in), t; int i; for (i = 35; i >= 0; i--) ROUND48(c->rk[i], l, r, t); wr(out, r); wr(out + 3, l); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 12) return NULL;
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

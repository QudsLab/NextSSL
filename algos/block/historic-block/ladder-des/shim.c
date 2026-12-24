/* NextSSL adapter for ladder-des (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "des/des.h"
extern uint32_t sx_tab[8][256];
static uint32_t ld(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void st(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
typedef struct { uint32_t ks[4][32]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *key) { int i; for (i = 0; i < 4; i++) { uint32_t k[2]; k[0] = ld(key + 8 * i); k[1] = ld(key + 8 * i + 4); des_ky(k, c->ks[i]); } }
static void f(const shim_ctx *c, int i, uint32_t *l, const uint32_t *r) { uint32_t in[2], o[2]; in[0] = r[0]; in[1] = r[1]; des_ec(in, o, (void *)c->ks[i]); l[0] ^= o[0]; l[1] ^= o[1]; }
static void go4(const shim_ctx *c, const unsigned char *in, unsigned char *out, int d) {
    uint32_t w[4]; int i, j;
    for (i = 0; i < 4; i++) w[i] = ld(in + 4 * i);
    for (i = 0; i < 4; i++) { j = d ? 3 - i : i; f(c, j, w + (j % 2 ? 2 : 0), w + (j % 2 ? 0 : 2)); }
    for (i = 0; i < 4; i++) st(out + 4 * i, w[i]);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { go4(c, in, out, 0); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { go4(c, in, out, 1); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 32) return NULL;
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

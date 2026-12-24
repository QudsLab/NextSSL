/* NextSSL adapter for g-des (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "des/des.h"
extern uint32_t sx_tab[8][256];
static uint32_t ld(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void st(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
typedef struct { uint32_t ks[32]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *key) { uint32_t k[2]; k[0] = ld(key); k[1] = ld(key + 4); des_ky(k, c->ks); }
/* DES f of a 32-bit part in the usual (big-endian) bit order; the round macro works on parts with the bits reversed and rotated by one */
static uint32_t rev(uint32_t x) { uint32_t r = 0; int i; for (i = 0; i < 32; i++) r |= (x >> i & 1) << (31 - i); return r; }
static uint32_t F(const shim_ctx *c, int i, uint32_t x) { uint32_t y = 0, l0, l1; const uint32_t *key = c->ks; x = rev(x); x = rotl(x, 1); round(y, x, 2 * i); return rev(rotr(y, 1)); }
static uint32_t be(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void se(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    uint32_t b[8], t, r; int i, j;
    for (i = 0; i < 8; i++) b[i] = be(in + 4 * i);
    for (i = 0; i < 16; i++) { r = b[7]; t = F(c, i, r); for (j = 7; j > 0; j--) b[j] = b[j - 1] ^ t; b[0] = r; }
    for (i = 0; i < 8; i++) se(out + 4 * i, b[i]);
}
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    uint32_t b[8], t, r; int i, j;
    for (i = 0; i < 8; i++) b[i] = be(in + 4 * i);
    for (i = 15; i >= 0; i--) { r = b[0]; t = F(c, i, r); for (j = 0; j < 7; j++) b[j] = b[j + 1] ^ t; b[7] = r; }
    for (i = 0; i < 8; i++) se(out + 4 * i, b[i]);
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 8) return NULL;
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

/* NextSSL adapter for piccolo-64-128 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main upstream_benchmark_main /* renamed, never called */
#include "piccolo128.c"
#undef main

typedef struct { u16 wk[4], rk[2 * NBROUND]; } shim_ctx;
static void get(const unsigned char *b, int n, u16 *s) { int i; for (i = 0; i < n; i++) s[n - 1 - i] = (u16)(b[2 * i] << 8 | b[2 * i + 1]); }
static void setup(shim_ctx *c, const unsigned char *k) { u16 m[8]; int i; for (i = 0; i < 8; i++) m[i] = (u16)(k[2 * i] << 8 | k[2 * i + 1]); wKS_128(m, c->wk); rKS_128(m, c->rk); }
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) {
    u16 s[4]; int i; shim_ctx t = *c;
    get(in, 4, s);
    if (e) Gr(s, t.wk, t.rk); else Gr_1(s, t.wk, t.rk);
    for (i = 0; i < 4; i++) { out[2 * i] = (unsigned char)(s[3 - i] >> 8); out[2 * i + 1] = (unsigned char)s[3 - i]; }
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 0); }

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

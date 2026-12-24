/* NextSSL adapter for qarma-v2 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qarmav2.c" /* finds compat/qarmav2.h, r = 9 */
static uint64_t rd64(const unsigned char *b) { uint64_t v = 0; int i; for (i = 0; i < 8; i++) v = v << 8 | b[i]; return v; }
static void wr64(unsigned char *b, uint64_t v) { int i; for (i = 7; i >= 0; i--) { b[i] = (unsigned char)v; v >>= 8; } }

typedef struct { uint64_t k[2], t[2]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) { c->k[0] = rd64(k); c->k[1] = rd64(k + 8); c->t[0] = rd64(k + 16); c->t[1] = rd64(k + 24); }
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) {
    shim_ctx w = *c; uint64_t p = rd64(in), q = 0; /* the upstream updates key and tweak in place */
    if (e) QARMAV264_encrypt(&p, w.k, w.t, &q); else QARMAV264_decrypt(&p, w.k, w.t, &q);
    wr64(out, q);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 0); }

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

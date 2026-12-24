/* NextSSL adapter for warp (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main upstream_demo_main /* renamed, never called */
#define enc enc_rounds
#include "warp.c"
#undef enc
#undef main

typedef struct { int k[32]; } shim_ctx;
static void get(const unsigned char *b, int *s) { int i; for (i = 0; i < 16; i++) { s[2 * i] = b[i] >> 4; s[2 * i + 1] = b[i] & 15; } }
static void put(const int *s, unsigned char *b) { int i; for (i = 0; i < 16; i++) b[i] = (unsigned char)(s[2 * i] << 4 | s[2 * i + 1]); }
static void setup(shim_ctx *c, const unsigned char *k) { get(k, c->k); }
/* round r without the permutation; an involution (Feistel) */
static void half(int *s, const int *k, int r) { int t[16], j; for (j = 0; j < 16; j++) t[j] = s[2 * j]; sboxkey(t, (int *)k, r); for (j = 0; j < 16; j++) s[2 * j + 1] ^= t[j]; s[1] ^= RC0[r]; s[3] ^= RC1[r]; }
/* this copy of the reference code ends with a permutation after round R; the cipher is 40 such rounds and a last one without it */
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { int m[32], s[32]; get(in, m); enc_rounds(m, s, (int *)c->k, 40); half(s, c->k, 40); put(s, out); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { int s[32], t[32], r, j; get(in, s); half(s, c->k, 40); for (r = 39; r >= 0; r--) { for (j = 0; j < 32; j++) t[j] = s[perm[j]]; memcpy(s, t, sizeof s); half(s, c->k, r); } put(s, out); }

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

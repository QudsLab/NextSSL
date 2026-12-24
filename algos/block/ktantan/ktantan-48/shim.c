/* NextSSL adapter for ktantan-48 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main upstream_benchmark_main /* renamed, never called */
#include "ktantan48.c"
#undef main

#define NB 6
typedef struct { u64 key[80]; } shim_ctx;
/* one instance of the 64-way bitslice: every bit is 0 or 1 in slice 0; bit i of the big-endian number is element i */
static void get(const unsigned char *b, int n, u64 *v) { int i; for (i = 0; i < 8 * n; i++) v[i] = (b[n - 1 - i / 8] >> (i % 8)) & 1; }
static void put(const u64 *v, int n, unsigned char *b) { int i; memset(b, 0, n); for (i = 0; i < 8 * n; i++) b[n - 1 - i / 8] |= (unsigned char)((v[i] & 1) << (i % 8)); }
static void setup(shim_ctx *c, const unsigned char *k) { get(k, 10, c->key); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { u64 p[64], q[64]; get(in, NB, p); ktantan48_encrypt(p, q, c->key, 254); put(q, NB, out); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { u64 p[64], q[64]; get(in, NB, p); ktantan48_decrypt(p, q, c->key, 254); put(q, NB, out); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 10) return NULL;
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

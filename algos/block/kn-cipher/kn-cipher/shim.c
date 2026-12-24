/* NextSSL adapter for kn-cipher (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main upstream_demo_main /* renamed, never called */
#define key_t kn_key_t          /* POSIX <sys/types.h> has its own key_t */
#include "main.c"
#undef main

typedef struct { kn_key_t e[6], d[6]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) { int i; for (i = 0; i < 6; i++) { memcpy(c->e[i].data, k + 4 * i, 4); memcpy(c->d[5 - i].data, k + 4 * i, 4); } }
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) { unsigned char p[8], q[8]; memcpy(p, in, 8); encrypt(p, q, (kn_key_t *)(e ? c->e : c->d)); memcpy(out, q, 8); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 0); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 24) return NULL;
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

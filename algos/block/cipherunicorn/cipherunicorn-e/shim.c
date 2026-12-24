/* NextSSL adapter for cipherunicorn-e (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unicorn_e.h"
static uint32_t be(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void se(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }
typedef struct { unicorn_ek ek; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *key) { uint m[4]; int i; for (i = 0; i < 4; i++) m[i] = be(key + 4 * i); UnicornScheduler(&c->ek, m); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { uint p[2], o[2]; p[0] = be(in); p[1] = be(in + 4); UnicornEncode(&c->ek, p, o); se(out, o[0]); se(out + 4, o[1]); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { uint p[2], o[2]; p[0] = be(in); p[1] = be(in + 4); UnicornDecode(&c->ek, p, o); se(out, o[0]); se(out + 4, o[1]); }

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

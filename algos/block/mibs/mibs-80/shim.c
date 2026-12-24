/* NextSSL adapter for mibs-80 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main upstream_benchmark_main /* renamed, never called */
#include "mibs80.c"
#undef main

typedef struct { u8 k0[10], kr[10]; } shim_ctx;
/* the upstream updates the key in place: Encrypt starts from the key, Decrypt from the last round key */
static void setup(shim_ctx *c, const unsigned char *k) { u8 t[8] = {0}, o[8] = {0}; int i; (void)o; for (i = 0; i < 10; i++) c->k0[i] = k[9 - i]; memcpy(c->kr, c->k0, 10); Encrypt(t, c->kr); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { u8 k[10]; memcpy(k, c->k0, 10); { u8 s[8]; int i; for (i = 0; i < 8; i++) s[i] = in[7 - i]; Encrypt(s, k); for (i = 0; i < 8; i++) out[i] = s[(3 - i) & 7]; } }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { u8 k[10]; memcpy(k, c->kr, 10); { u8 s[8]; int i; for (i = 0; i < 8; i++) s[(3 - i) & 7] = in[i]; Decrypt(s, k); for (i = 0; i < 8; i++) out[i] = s[7 - i]; } }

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

/* NextSSL adapter for sc2000 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define __stdcall
#define __export
#include "sc2000.c"
static uint32_t rd32(const unsigned char *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
static void wr32(unsigned char *b, uint32_t v) { b[0] = (unsigned char)(v >> 24); b[1] = (unsigned char)(v >> 16); b[2] = (unsigned char)(v >> 8); b[3] = (unsigned char)v; }

typedef struct { u32 ek[64]; } shim_ctx;
/* 128-bit key: ukey[4..7] = ukey[0..3], 56 round keys */
static void setup(shim_ctx *c, const unsigned char *k) { u32 u[8]; int i; for (i = 0; i < 4; i++) u[i] = u[i + 4] = rd32(k + 4 * i); sc2000_setup(u, c->ek); }
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) { u32 b[4]; int i; for (i = 0; i < 4; i++) b[i] = rd32(in + 4 * i); if (e) sc2000_crypt(b, c->ek); else sc2000_decrypt(b, c->ek); for (i = 0; i < 4; i++) wr32(out + 4 * i, b[i]); }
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

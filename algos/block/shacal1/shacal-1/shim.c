/* NextSSL adapter for shacal-1 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shacal1_enc.h"
static uint32_t rd32(const unsigned char *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
static void wr32(unsigned char *b, uint32_t v) { b[0] = (unsigned char)(v >> 24); b[1] = (unsigned char)(v >> 16); b[2] = (unsigned char)(v >> 8); b[3] = (unsigned char)v; }

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
typedef struct { unsigned char k[64]; uint32_t w[80]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) {
    int t; memcpy(c->k, k, 64);
    for (t = 0; t < 16; t++) c->w[t] = rd32(k + 4 * t);
    for (; t < 80; t++) c->w[t] = ROL(c->w[t - 3] ^ c->w[t - 8] ^ c->w[t - 14] ^ c->w[t - 16], 1);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { uint32_t b[5], k[16]; memcpy(b, in, 20); memcpy(k, c->k, 64); shacal1_enc(b, k, 512); memcpy(out, b, 20); }
/* The upstream has encryption only: this is its 80 steps (sha1_nextBlock) undone one by one. */
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    static const uint32_t K[4] = {0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6};
    uint32_t s[5], b, e, f; int t, i;
    for (i = 0; i < 5; i++) s[i] = rd32(in + 4 * i);
    for (t = 79; t >= 0; t--) {
        b = ROL(s[2], 2);
        f = t < 20 ? (b & s[3]) ^ (~b & s[4]) : t >= 40 && t < 60 ? (b & s[3]) ^ (b & s[4]) ^ (s[3] & s[4]) : b ^ s[3] ^ s[4];
        e = s[0] - ROL(s[1], 5) - f - K[t / 20] - c->w[t];
        s[0] = s[1]; s[1] = b; s[2] = s[3]; s[3] = s[4]; s[4] = e;
    }
    for (i = 0; i < 5; i++) wr32(out + 4 * i, s[i]);
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 64) return NULL;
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

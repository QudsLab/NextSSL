/* NextSSL adapter for led-128 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main upstream_benchmark_main /* renamed, never called */
#include "LED128.c"
#undef main

typedef struct { u8 k[32]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) { int i; for (i = 0; i < 16; i++) { c->k[2 * i] = k[i] >> 4; c->k[2 * i + 1] = k[i] & 15; } }
static void addks(u8 s[4][4]) { s[0][0] ^= LED >> 4; s[1][0] ^= LED >> 4; s[2][0] ^= LED & 15; s[3][0] ^= LED & 15; }
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) {
    u8 s[4][4], k[32]; int i;
    memcpy(k, c->k, 32);
    for (i = 0; i < 8; i++) { s[i / 2][2 * (i % 2)] = in[i] >> 4; s[i / 2][2 * (i % 2) + 1] = in[i] & 15; }
    /* LEDRound of the upstream, step by step, with the key-size constants of the 2012 revision of LED (addks) */
    if (e) {
        AddKey(s, k, 0);
        for (i = 0; i < RN; i++) { addks(s); AddConstants(s, i); SubCell(s); ShiftRow(s); MixColumn(s); if (i % 4 == 3) AddKey(s, k, i / 4 + 1); }
    } else {
        for (i = RN - 1; i >= 0; i--) { if (i % 4 == 3) AddKey(s, k, i / 4 + 1); invMixColumn(s); invShiftRow(s); invSubCell(s); AddConstants(s, i); addks(s); }
        AddKey(s, k, 0);
    }
    for (i = 0; i < 8; i++) out[i] = (unsigned char)(s[i / 2][2 * (i % 2)] << 4 | s[i / 2][2 * (i % 2) + 1]);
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

/* NextSSL adapter for mcrypton (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main upstream_benchmark_main /* renamed, never called */
#include "mCrypton128.c"
#undef main

typedef struct { u16 ek[NBROUND + 1][KSIZE >> 4], dk[NBROUND + 1][KSIZE >> 4]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) { u16 m[8]; int i; for (i = 0; i < 8; i++) m[i] = (u16)(k[2 * i] << 8 | k[2 * i + 1]); EncryptKeySchedule(m, c->ek); DecryptKeySchedule(m, c->dk); }
static void run(const u16 rk[NBROUND + 1][KSIZE >> 4], const unsigned char *in, unsigned char *out, int e) {
    u8 s[4][4]; u16 k[NBROUND + 1][KSIZE >> 4]; int i;
    memcpy(k, rk, sizeof k);
    for (i = 0; i < 8; i++) { s[i / 2][2 * (i % 2)] = in[i] >> 4; s[i / 2][2 * (i % 2) + 1] = in[i] & 15; }
    if (e) Encrypt(s, k); else Decrypt(s, k);
    for (i = 0; i < 8; i++) out[i] = (unsigned char)(s[i / 2][2 * (i % 2)] << 4 | s[i / 2][2 * (i % 2) + 1]);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c->ek, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c->dk, in, out, 0); }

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

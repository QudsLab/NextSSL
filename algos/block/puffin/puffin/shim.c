/* puffin: line-by-line C port of the Rust source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t P[64] = {12, 1, 59, 49, 50, 26, 9, 35, 24, 6, 31, 60, 0, 48, 46, 18, 33, 52, 15, 21, 56, 19, 47, 40, 8, 51, 5, 30, 61, 29, 27, 10, 36, 16, 57, 7, 32, 43, 45, 58, 23, 54, 62, 37, 55, 38, 14, 22, 13, 3, 4, 25, 17, 53, 41, 44, 20, 34, 39, 2, 11, 28, 42, 63};
static const uint8_t KP[128] = {22, 121, 126, 110, 79, 81, 116, 55, 113, 21, 29, 20, 56, 76, 41, 112, 45, 109, 95, 87, 94, 44, 68, 8, 115, 69, 6, 75, 83, 5, 54, 70, 23, 61, 106, 103, 85, 124, 111, 52, 119, 32, 100, 17, 15, 34, 128, 91, 58, 99, 120, 67, 31, 98, 53, 71, 92, 25, 38, 93, 65, 2, 37, 28, 24, 82, 88, 14, 96, 118, 1, 9, 125, 27, 127, 18, 4, 10, 102, 7, 35, 105, 48, 63, 30, 77, 72, 50, 108, 73, 12, 19, 107, 11, 26, 84, 47, 97, 117, 49, 46, 33, 16, 42, 39, 57, 114, 62, 123, 101, 80, 13, 51, 122, 64, 89, 43, 60, 40, 3, 86, 90, 59, 74, 78, 104, 36, 66};
static const uint8_t KS[64] = {3, 123, 15, 58, 89, 36, 98, 52, 57, 63, 100, 70, 46, 71, 94, 51, 83, 14, 4, 22, 32, 114, 84, 101, 12, 23, 31, 65, 41, 96, 120, 50, 45, 54, 112, 122, 29, 81, 30, 121, 97, 55, 26, 64, 24, 117, 19, 9, 111, 18, 44, 86, 16, 95, 42, 72, 2, 91, 118, 124, 38, 48, 43, 39};
/* P is the bit permutation of data/puffin.perm (bit i goes to bit P[i]); it is its own inverse */
static const uint8_t SB[16] = {0xd, 0x7, 0x3, 0x2, 0x9, 0xa, 0xc, 0x1, 0xf, 0x4, 0x5, 0xe, 0x6, 0x0, 0xb, 0x8};
typedef struct { uint64_t rk[33]; } shim_ctx;
static uint64_t rdb(const unsigned char *p) { uint64_t v = 0; int i; for (i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }
static uint64_t lin(uint64_t x) { uint64_t o = 0; int i; for (i = 0; i < 64; i++) o |= (x >> i & 1) << P[i]; return o; }
static uint64_t sub(uint64_t x) { uint64_t o = 0; int j; for (j = 0; j < 16; j++) o |= (uint64_t)SB[x >> (4 * j) & 15] << (4 * j); return o; }
static void setup(shim_ctx *c, const unsigned char *key) {
    uint64_t k[2], t[2]; int r, i;
    k[0] = rdb(key); k[1] = rdb(key + 8);
    for (r = 0; r < 33; r++) {
        t[0] = t[1] = 0;
        for (i = 0; i < 128; i++) t[(KP[i] - 1) / 64] ^= (k[i / 64] >> (i % 64) & 1) << ((KP[i] - 1) % 64);
        k[0] = t[0] ^ 0x17; k[1] = t[1]; /* the condition r != 2 || r != 5 || ... of the upstream is always true */
        c->rk[r] = 0;
        for (i = 0; i < 64; i++) c->rk[r] ^= (k[(KS[i] - 1) / 64] >> ((KS[i] - 1) % 64) & 1) << i;
    }
}
static void out8(unsigned char *o, uint64_t x) { int i; for (i = 7; i >= 0; i--) { o[i] = (unsigned char)x; x >>= 8; } }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { uint64_t x = rdb(in); int r; for (r = 0; r < 33; r++) x = lin(sub(x)) ^ c->rk[r]; out8(out, x); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { uint64_t x = rdb(in); int r; for (r = 32; r >= 0; r--) x = sub(lin(x ^ c->rk[r])); out8(out, x); }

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

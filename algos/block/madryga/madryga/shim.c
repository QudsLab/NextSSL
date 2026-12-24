/* madryga: line-by-line C port of the JavaScript source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint8_t rk[64]; } shim_ctx;
static uint64_t rdb(const unsigned char *p) { uint64_t v = 0; int i; for (i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }
static void out8(unsigned char *o, uint64_t x) { int i; for (i = 7; i >= 0; i--) { o[i] = (unsigned char)x; x >>= 8; } }
static uint64_t rotl(uint64_t x, int n) { n &= 63; return n ? x << n | x >> (64 - n) : x; }
static uint64_t rotr(uint64_t x, int n) { return rotl(x, 64 - (n & 63)); }
static uint64_t frame(uint64_t w, unsigned n) { n &= 15; return n ? (w << n | w >> (16 - n)) & 0xffff : w; }
/* only the low byte of each round key is used */
static void setup(shim_ctx *c, const unsigned char *key) { uint64_t k = rdb(key); int i; for (i = 0; i < 64; i++) { k = rotr(k, 3) ^ 0x0f1e2d3c4b5a6978ull; c->rk[i] = (uint8_t)k; } }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    uint64_t t = rdb(in), w; int i, j; unsigned r;
    for (i = 0; i < 8; i++) for (j = 0; j < 8; j++) {
        w = rotl(t, 8 * j) & 0xffff;
        r = (unsigned)(t >> (56 - 8 * j)) & 7;
        t ^= (uint64_t)c->rk[8 * i + j] << (56 - 8 * j);
        t = (t & rotr(0xffffffffffff0000ull, 8 * j)) | rotl(frame(w, r), 64 - 8 * j);
    }
    out8(out, t);
}
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    uint64_t t = rdb(in), w; int i, j; unsigned r;
    for (i = 7; i >= 0; i--) for (j = 7; j >= 0; j--) {
        w = rotl(t, 8 * j) & 0xffff;
        t ^= (uint64_t)c->rk[8 * i + j] << (56 - 8 * j);
        r = (unsigned)(t >> (56 - 8 * j)) & 7;
        t = (t & rotr(0xffffffffffff0000ull, 8 * j)) | rotl(frame(w, 16 - r), 64 - 8 * j);
    }
    out8(out, t);
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 8) return NULL;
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

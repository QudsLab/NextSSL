/* khufu-and-khafre: line-by-line C port of the K&R C source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OCTETS 2
typedef struct { uint32_t SBoxes[OCTETS][256], AuxKeys[4]; } shim_ctx;
typedef struct { uint32_t state64[16]; int nleft; } gen;
#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
static const unsigned char ROTN[8] = {16, 16, 8, 8, 16, 16, 24, 24};
static void khufu(const shim_ctx *c, uint32_t *d) {
    uint32_t v[2]; int octet, r;
    v[0] = d[0] ^ c->AuxKeys[0]; v[1] = d[1] ^ c->AuxKeys[1];
    for (octet = OCTETS - 1; octet >= 0; --octet) for (r = 0; r < 8; r++) { v[~r & 1] ^= c->SBoxes[octet][v[r & 1] & 0xff]; v[r & 1] = ROTR(v[r & 1], ROTN[r]); }
    d[0] = v[0] ^ c->AuxKeys[2]; d[1] = v[1] ^ c->AuxKeys[3];
}
static void khufuinv(const shim_ctx *c, uint32_t *d) {
    uint32_t v[2]; int octet, r;
    v[0] = d[0] ^ c->AuxKeys[2]; v[1] = d[1] ^ c->AuxKeys[3];
    for (octet = 0; octet < OCTETS; ++octet) for (r = 7; r >= 0; r--) { v[r & 1] = ROTL(v[r & 1], ROTN[r]); v[~r & 1] ^= c->SBoxes[octet][v[r & 1] & 0xff]; }
    d[0] = v[0] ^ c->AuxKeys[0]; d[1] = v[1] ^ c->AuxKeys[1];
}
static uint32_t getrand(shim_ctx *c, gen *g, uint32_t i) {
    if (g->nleft == 0) { for (i = 0; i < 16; i += 2) khufu(c, &g->state64[i]); g->nleft = 16; } /* the upstream reuses i as its loop counter */
    return g->state64[--g->nleft] % (256 - i) + i;
}
static uint32_t rdle(const unsigned char *b) { return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24; }
static void wrle(unsigned char *b, uint32_t v) { b[0] = (unsigned char)v; b[1] = (unsigned char)(v >> 8); b[2] = (unsigned char)(v >> 16); b[3] = (unsigned char)(v >> 24); }
static void setup(shim_ctx *c, const unsigned char *k) {
    uint32_t n, m, m1, m2, ini[256], *S; gen g; int i, octet, column;
    for (i = 0; i < 16; i++) g.state64[i] = rdle(k + 4 * (i % 2)); /* diffuse() */
    g.nleft = 0;
    /* srandom(5); 256 times random(): the additive generator of the BSD and GNU C libraries */
    { int32_t x = 5; int64_t y; uint32_t ring[31]; int j;
      for (j = 0; j < 31; j++) { ring[j] = (uint32_t)x; y = 16807 * (int64_t)x % 2147483647; x = (int32_t)(y < 0 ? y + 2147483647 : y); }
      /* r[n] = r[n-3] + r[n-31]; the first 310 outputs are dropped */
      for (j = 0; j < 310 + 256; j++) { n = ring[(j + 28) % 31] + ring[j % 31]; ring[j % 31] = n; if (j >= 310) ini[j - 310] = n >> 1; } }
    memset(c, 0, sizeof *c);
    for (octet = OCTETS - 1; octet >= 0; --octet) {
        S = c->SBoxes[octet]; memcpy(S, ini, sizeof ini);
        for (column = 0; column < 4; ++column) { m = 0xffu << (8 * column); for (i = 0; i < 256; i++) { n = getrand(c, &g, (uint32_t)i); m1 = S[i] & m; m2 = S[n] & m; S[i] = (S[i] & ~m) | m2; if ((int)n != i) S[n] = (S[n] & ~m) | m1; } }
    }
    for (i = 0; i < 4; i++) c->AuxKeys[i] = rdle(k + 4 * (i % 2));
}
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) { uint32_t d[2]; d[0] = rdle(in); d[1] = rdle(in + 4); if (e) khufu(c, d); else khufuinv(c, d); wrle(out, d[0]); wrle(out + 4, d[1]); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 0); }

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

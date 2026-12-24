/* hummingbird-2: line-by-line C port of the Python source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

static const uint8_t S[4][16] = {{7, 12, 14, 9, 2, 1, 5, 15, 11, 6, 13, 0, 4, 8, 10, 3}, {4, 10, 1, 6, 8, 15, 7, 12, 3, 0, 14, 13, 5, 9, 11, 2}, {2, 15, 12, 1, 5, 6, 10, 13, 14, 8, 3, 4, 0, 11, 9, 7}, {15, 4, 5, 8, 9, 7, 2, 1, 10, 3, 0, 14, 6, 12, 13, 11}};
#define csl(x, s) ((uint16_t)((uint16_t)(x) << (s) | (uint16_t)(x) >> (16 - (s))))
typedef struct { uint16_t key[8], R[8]; } hb2;
static uint16_t f(uint16_t x) {
    uint16_t y = (uint16_t)(S[0][x >> 12] << 12 | S[1][x >> 8 & 15] << 8 | S[2][x >> 4 & 15] << 4 | S[3][x & 15]);
    return y ^ csl(y, 6) ^ csl(y, 10);
}
/* inverse of f (the upstream has the forward direction only): L(y) = y ^ (y <<< 6) ^ (y <<< 10) is linear and L^-1 is found by squaring, L^16 = 1 */
static uint16_t fi(uint16_t x) {
    uint16_t y; unsigned i, j, n;
    for (i = 0; i < 15; i++) x = x ^ csl(x, 6) ^ csl(x, 10);
    for (i = 0, y = 0; i < 4; i++) { n = x >> (12 - 4 * i) & 15; for (j = 0; j < 16; j++) y |= (uint16_t)((((S[i][j] ^ n) - 1u) >> 31) * j) << (12 - 4 * i); }
    return y;
}
static uint16_t WD(uint16_t x, const uint16_t *k, const uint16_t *r) { int i; for (i = 0; i < 4; i++) x = f((uint16_t)(x ^ k[i] ^ (r ? r[i] : 0))); return x; }
static uint16_t WDi(uint16_t x, const uint16_t *k, const uint16_t *r) { int i; for (i = 3; i >= 0; i--) x = fi(x) ^ k[i] ^ (r ? r[i] : 0); return x; }
static void init(hb2 *h, const uint8_t *k, const uint8_t *iv) {
    int i; uint16_t *R = h->R, t0, t1, t2, t3;
    for (i = 0; i < 8; i++) { h->key[i] = (uint16_t)(k[2 * i] | k[2 * i + 1] << 8); R[i] = (uint16_t)(iv[2 * (i % 4)] | iv[2 * (i % 4) + 1] << 8); }
    for (i = 0; i < 4; i++) {
        t0 = WD((uint16_t)(R[0] + i), h->key, NULL); t1 = WD((uint16_t)(R[1] + t0), h->key + 4, NULL);
        t2 = WD((uint16_t)(R[2] + t1), h->key, NULL); t3 = WD((uint16_t)(R[3] + t2), h->key + 4, NULL);
        R[0] = csl((uint16_t)(R[0] + t3), 3); R[1] = csl((uint16_t)(R[1] + t0), 15); R[2] = csl((uint16_t)(R[2] + t1), 8); R[3] = csl((uint16_t)(R[3] + t2), 1);
        R[4] ^= R[0]; R[5] ^= R[1]; R[6] ^= R[2]; R[7] ^= R[3];
    }
}
static uint16_t word(hb2 *h, uint16_t in, int op) {
    uint16_t *R = h->R, t0, t1, t2, p, c;
    if (op == 0) {
        p = in;
        t0 = WD((uint16_t)(R[0] + p), h->key, NULL); t1 = WD((uint16_t)(R[1] + t0), h->key + 4, R + 4);
        t2 = WD((uint16_t)(R[2] + t1), h->key, R + 4); c = (uint16_t)(WD((uint16_t)(R[3] + t2), h->key + 4, NULL) + R[0]);
        in = c;
    } else {
        t2 = (uint16_t)(WDi((uint16_t)(in - R[0]), h->key + 4, NULL) - R[3]); t1 = (uint16_t)(WDi(t2, h->key, R + 4) - R[2]);
        t0 = (uint16_t)(WDi(t1, h->key + 4, R + 4) - R[1]); in = (uint16_t)(WDi(t0, h->key, NULL) - R[0]);
    }
    R[4] ^= (uint16_t)(R[0] + t2); R[5] ^= (uint16_t)(R[1] + t0); R[6] ^= (uint16_t)(R[2] + t1); R[7] ^= (uint16_t)(R[3] + R[0] + t2 + t0);
    R[3] = (uint16_t)(R[3] + R[0] + t2 + t0); R[0] = (uint16_t)(R[0] + t2); R[1] = (uint16_t)(R[1] + t0); R[2] = (uint16_t)(R[2] + t1);
    return in;
}
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    hb2 h; size_t i;
    (void)kl; (void)nl; (void)a; (void)al; (void)ol;
    if (il % 2) return -1;
    init(&h, k, n);
    for (i = 0; i < il; i += 2) { uint16_t w = word(&h, (uint16_t)(in[i] | in[i + 1] << 8), op); out[i] = (uint8_t)w; out[i + 1] = (uint8_t)(w >> 8); }
    wipe(&h, sizeof h);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

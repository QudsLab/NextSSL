/* helix: line-by-line C port of the C (Python extension) source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

static uint32_t ld32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void st32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static int differs(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t d = 0; while (n--) d |= *a++ ^ *b++; return d != 0; }

typedef struct { uint32_t i8, keylen, key[8], X1[8], Z[5]; } helix_t;
static uint32_t rol(uint32_t v, int n) { return v << n | v >> (32 - n); }
static void helixBlock(helix_t *h, uint32_t X0, uint32_t P, uint32_t X1) {
    uint32_t Z0 = h->Z[0], Z1 = h->Z[1], Z2 = h->Z[2], Z3 = h->Z[3], Z4 = h->Z[4];
    Z0 += Z3;        Z3 = rol(Z3, 15);
    Z1 += Z4;        Z4 = rol(Z4, 25);
    Z2 ^= Z0;        Z0 = rol(Z0, 9);
    Z3 ^= Z1;        Z1 = rol(Z1, 10);
    Z4 += Z2;        Z2 = rol(Z2, 17);
    Z0 ^= (Z3 + X0); Z3 = rol(Z3, 30);
    Z1 ^= Z4;        Z4 = rol(Z4, 13);
    Z2 += Z0;        Z0 = rol(Z0, 20);
    Z3 += Z1;        Z1 = rol(Z1, 11);
    Z4 ^= Z2;        Z2 = rol(Z2, 5);
    Z0 += (Z3 ^ P);  Z3 = rol(Z3, 15);
    Z1 += Z4;        Z4 = rol(Z4, 25);
    Z2 ^= Z0;        Z0 = rol(Z0, 9);
    Z3 ^= Z1;        Z1 = rol(Z1, 10);
    Z4 += Z2;        Z2 = rol(Z2, 17);
    Z0 ^= (Z3 + X1); Z3 = rol(Z3, 30);
    Z1 ^= Z4;        Z4 = rol(Z4, 13);
    Z2 += Z0;        Z0 = rol(Z0, 20);
    Z3 += Z1;        Z1 = rol(Z1, 11);
    Z4 ^= Z2;        Z2 = rol(Z2, 5);
    h->Z[0] = Z0; h->Z[1] = Z1; h->Z[2] = Z2; h->Z[3] = Z3; h->Z[4] = Z4;
}
static void doBlk(helix_t *h, uint32_t p) { uint32_t i = h->i8 & 7; helixBlock(h, h->key[i], p, h->X1[i] + h->i8); h->i8++; }
static void new_helix(helix_t *h, const uint8_t *k, size_t kl) {
    uint8_t pad[32] = {0}; int i, j;
    memcpy(pad, k, kl);
    h->keylen = (uint32_t)kl;
    for (i = 0; i < 8; i++) h->key[i] = ld32(pad + 4 * i);
    for (i = 0; i < 8; i++) {
        uint32_t t[4];
        for (j = 0; j < 4; j++) h->Z[j] = h->key[j];
        h->Z[4] = h->keylen + 64;
        helixBlock(h, 0, 0, 0);
        for (j = 0; j < 4; j++) { t[j] = h->key[j]; h->key[j] = h->key[j + 4] ^ h->Z[j]; }
        for (j = 0; j < 4; j++) h->key[j + 4] = t[j];
    }
    wipe(pad, sizeof pad);
}
static void helix_start(helix_t *h, const uint8_t *nonce) {
    uint32_t N1[8]; int i;
    for (i = 0; i < 4; i++) { N1[i] = ld32(nonce + 4 * i); N1[i + 4] = (uint32_t)i - N1[i]; }
    for (i = 0; i < 8; i++) h->X1[i] = h->key[(i + 4) % 8] + N1[i] + (i % 4 == 1 ? 4 * h->keylen : 0);
    for (i = 0; i < 4; i++) h->Z[i] = h->key[i + 3] ^ N1[i];
    h->Z[4] = h->key[7];
    h->i8 = 0;
    for (i = 0; i < 8; i++) doBlk(h, 0);
}
static void helix_finish(helix_t *h, uint32_t lenm4, uint8_t *tag) {
    int i;
    h->Z[0] ^= 0x912d94f1u;
    for (i = 0; i < 8; i++) doBlk(h, lenm4);
    for (i = 0; i < 4; i++) { st32(tag + 4 * i, h->Z[0]); doBlk(h, lenm4); }
}
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    helix_t h; uint8_t b[4], tag[16]; size_t len = op ? il - 16 : il, i, j, c; int r = 0;
    (void)a; (void)al; (void)nl; (void)ol;
    new_helix(&h, k, kl);
    helix_start(&h, n);
    for (i = 0; i < len; i += c) {
        uint32_t w, mask;
        c = len - i < 4 ? len - i : 4;
        mask = c == 4 ? 0xffffffffu : (1u << (8 * c)) - 1;
        memset(b, 0, 4); memcpy(b, in + i, c);
        w = (ld32(b) ^ h.Z[0]) & mask;
        doBlk(&h, op ? w : ld32(b));
        st32(b, w);
        for (j = 0; j < c; j++) out[i + j] = b[j];
    }
    helix_finish(&h, (uint32_t)(len % 4), tag);
    if (op == 0) memcpy(out + len, tag, 16);
    else if (differs(tag, in + len, 16)) { wipe(out, len); r = 1; }
    wipe(&h, sizeof h); wipe(tag, 16); wipe(b, 4);
    return r;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

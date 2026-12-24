/* printcipher-48: line-by-line C port of the Python source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BB 48 /* block bits, also the number of rounds */
#define CB 6  /* counter bits */
static const unsigned char SB[4][8] = {{0, 1, 3, 6, 7, 4, 5, 2}, {0, 1, 7, 4, 3, 6, 5, 2}, {0, 3, 1, 6, 7, 5, 4, 2}, {0, 7, 3, 5, 1, 4, 6, 2}};
typedef struct { unsigned char rk[BB], pk[BB * 2 / 3], ct[BB][CB]; } shim_ctx;
/* num2bits: bit 0 is the least significant bit of the big-endian number */
static void bits(const unsigned char *b, int n, unsigned char *o) { int i; for (i = 0; i < n; i++) o[i] = (b[n / 8 - 1 - i / 8] >> (i % 8)) & 1; }
static void num(const unsigned char *o, int n, unsigned char *b) { int i; memset(b, 0, n / 8); for (i = 0; i < n; i++) b[n / 8 - 1 - i / 8] |= (unsigned char)(o[i] << (i % 8)); }
static void setup(shim_ctx *c, const unsigned char *k) {
    unsigned char s[CB] = {0}, t; int r, i;
    bits(k, BB, c->rk); bits(k + BB / 8, BB * 2 / 3, c->pk);
    for (r = 0; r < BB; r++) { t = 1 ^ s[CB - 1] ^ s[CB - 2]; for (i = CB - 1; i > 0; i--) s[i] = s[i - 1]; s[0] = t; memcpy(c->ct[r], s, CB); }
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    unsigned char x[BB], s[BB], v; int r, i;
    bits(in, BB, x);
    for (r = 0; r < BB; r++) {
        for (i = 0; i < BB; i++) x[i] ^= c->rk[i];
        for (i = 0; i < BB - 1; i++) s[(3 * i) % (BB - 1)] = x[i];
        s[BB - 1] = x[BB - 1];
        for (i = 0; i < CB; i++) s[i] ^= c->ct[r][i];
        for (i = 0; i < BB / 3; i++) {
            v = SB[c->pk[2 * i] | c->pk[2 * i + 1] << 1][s[3 * i] | s[3 * i + 1] << 1 | s[3 * i + 2] << 2];
            x[3 * i] = v & 1; x[3 * i + 1] = (v >> 1) & 1; x[3 * i + 2] = v >> 2;
        }
    }
    num(x, BB, out);
}
/* the upstream has encryption only; these are the inverse steps in reverse order */
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    unsigned char x[BB], s[BB], v, w; const unsigned char *t; int r, i;
    bits(in, BB, x);
    for (r = BB - 1; r >= 0; r--) {
        for (i = 0; i < BB / 3; i++) {
            t = SB[c->pk[2 * i] | c->pk[2 * i + 1] << 1]; w = x[3 * i] | x[3 * i + 1] << 1 | x[3 * i + 2] << 2;
            for (v = 0; t[v] != w; v++) { }
            s[3 * i] = v & 1; s[3 * i + 1] = (v >> 1) & 1; s[3 * i + 2] = v >> 2;
        }
        for (i = 0; i < CB; i++) s[i] ^= c->ct[r][i];
        for (i = 0; i < BB - 1; i++) x[i] = s[(3 * i) % (BB - 1)];
        x[BB - 1] = s[BB - 1];
        for (i = 0; i < BB; i++) x[i] ^= c->rk[i];
    }
    num(x, BB, out);
}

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

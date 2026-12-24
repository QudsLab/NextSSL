/* midori-128: line-by-line C port of the Python source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NR 20
#define W 8 /* bits per cell */
static const unsigned char SB[2][16] = {{12, 10, 13, 3, 14, 11, 15, 7, 8, 9, 1, 5, 0, 2, 4, 6}, {1, 0, 5, 3, 14, 2, 15, 7, 13, 10, 9, 11, 12, 8, 4, 6}};
static const unsigned char PERM[16] = {0, 10, 5, 15, 14, 4, 11, 1, 9, 3, 12, 6, 7, 13, 2, 8};
static const unsigned char SP[4][8] = {{4, 1, 6, 3, 0, 5, 2, 7}, {1, 6, 7, 0, 5, 2, 3, 4}, {2, 3, 4, 1, 6, 7, 0, 5}, {7, 4, 1, 2, 3, 0, 5, 6}};
static const unsigned char ISP[4][8] = {{4, 1, 6, 3, 0, 5, 2, 7}, {3, 0, 5, 6, 7, 4, 1, 2}, {6, 3, 0, 1, 2, 7, 4, 5}, {5, 2, 3, 4, 1, 6, 7, 0}};
static const unsigned char RC[19][4][4] = {
    {{0, 0, 1, 0}, {0, 1, 0, 0}, {0, 0, 1, 1}, {1, 1, 1, 1}},
    {{0, 1, 1, 0}, {1, 0, 1, 0}, {1, 0, 0, 0}, {1, 0, 0, 0}},
    {{1, 0, 0, 0}, {0, 1, 0, 1}, {1, 0, 1, 0}, {0, 0, 1, 1}},
    {{0, 0, 0, 0}, {1, 0, 0, 0}, {1, 1, 0, 1}, {0, 0, 1, 1}},
    {{0, 0, 0, 1}, {0, 0, 1, 1}, {0, 0, 0, 1}, {1, 0, 0, 1}},
    {{1, 0, 0, 0}, {1, 0, 1, 0}, {0, 0, 1, 0}, {1, 1, 1, 0}},
    {{0, 0, 0, 0}, {0, 0, 1, 1}, {0, 1, 1, 1}, {0, 0, 0, 0}},
    {{0, 1, 1, 1}, {0, 0, 1, 1}, {0, 1, 0, 0}, {0, 1, 0, 0}},
    {{1, 0, 1, 0}, {0, 1, 0, 0}, {0, 0, 0, 0}, {1, 0, 0, 1}},
    {{0, 0, 1, 1}, {1, 0, 0, 0}, {0, 0, 1, 0}, {0, 0, 1, 0}},
    {{0, 0, 1, 0}, {1, 0, 0, 1}, {1, 0, 0, 1}, {1, 1, 1, 1}},
    {{0, 0, 1, 1}, {0, 0, 0, 1}, {1, 1, 0, 1}, {0, 0, 0, 0}},
    {{0, 0, 0, 0}, {1, 0, 0, 0}, {0, 0, 1, 0}, {1, 1, 1, 0}},
    {{1, 1, 1, 1}, {1, 0, 1, 0}, {1, 0, 0, 1}, {1, 0, 0, 0}},
    {{1, 1, 1, 0}, {1, 1, 0, 0}, {0, 1, 0, 0}, {1, 1, 1, 0}},
    {{0, 1, 1, 0}, {1, 1, 0, 0}, {1, 0, 0, 0}, {1, 0, 0, 1}},
    {{0, 1, 0, 0}, {0, 1, 0, 1}, {0, 0, 1, 0}, {1, 0, 0, 0}},
    {{0, 0, 1, 0}, {0, 0, 0, 1}, {1, 1, 1, 0}, {0, 1, 1, 0}},
    {{0, 0, 1, 1}, {1, 0, 0, 0}, {1, 1, 0, 1}, {0, 0, 0, 0}},
};
typedef struct { unsigned char wk[16], rk[NR - 1][16]; } shim_ctx;
static void get(const unsigned char *b, unsigned char *s) { int i; for (i = 0; i < 16; i++) s[i] = W == 8 ? b[i] : (b[i / 2] >> (i % 2 ? 0 : 4)) & 15; }
static void put(const unsigned char *s, unsigned char *b) { int i; if (W == 8) memcpy(b, s, 16); else for (i = 0; i < 8; i++) b[i] = (unsigned char)(s[2 * i] << 4 | s[2 * i + 1]); }
static void setup(shim_ctx *c, const unsigned char *k) {
    unsigned char k0[16], k1[16]; int r, i;
    get(k, k0); if (W == 4) get(k + 8, k1); else memcpy(k1, k0, 16);
    for (i = 0; i < 16; i++) c->wk[i] = W == 4 ? k0[i] ^ k1[i] : k0[i];
    for (r = 0; r < NR - 1; r++) for (i = 0; i < 16; i++) c->rk[r][i] = (r % 2 ? k1[i] : k0[i]) ^ RC[r][i % 4][i / 4];
}
static void add(unsigned char *s, const unsigned char *k) { int i; for (i = 0; i < 16; i++) s[i] ^= k[i]; }
static unsigned char pbits(const unsigned char *p, unsigned char v) { unsigned char o = 0; int i; for (i = 0; i < 8; i++) o = (unsigned char)(o << 1 | ((v >> (7 - p[i])) & 1)); return o; }
static void sub(unsigned char *s) { int i; unsigned char v; for (i = 0; i < 16; i++) if (W == 4) s[i] = SB[0][s[i]]; else { v = pbits(SP[i % 4], s[i]); s[i] = pbits(ISP[i % 4], (unsigned char)(SB[1][v >> 4] << 4 | SB[1][v & 15])); } }
static void mix(unsigned char *s) { int i, j; unsigned char x; for (i = 0; i < 16; i += 4) { x = s[i] ^ s[i + 1] ^ s[i + 2] ^ s[i + 3]; for (j = 0; j < 4; j++) s[i + j] ^= x; } }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    unsigned char s[16], t[16]; int r, i;
    get(in, s); add(s, c->wk);
    for (r = 0; r < NR - 1; r++) { sub(s); for (i = 0; i < 16; i++) t[i] = s[PERM[i]]; mix(t); memcpy(s, t, 16); add(s, c->rk[r]); }
    sub(s); add(s, c->wk); put(s, out);
}
/* inverse steps in reverse order; SubCell and MixColumn are involutions */
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    unsigned char s[16], t[16]; int r, i;
    get(in, s); add(s, c->wk); sub(s);
    for (r = NR - 2; r >= 0; r--) { add(s, c->rk[r]); mix(s); for (i = 0; i < 16; i++) t[PERM[i]] = s[i]; memcpy(s, t, 16); sub(s); }
    add(s, c->wk); put(s, out);
}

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

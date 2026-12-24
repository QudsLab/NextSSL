/* craft: line-by-line C port of the C++ source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <stdint.h>
static const uint8_t S[16] = { 0xc, 0xa, 0xd, 0x3, 0xe, 0xb, 0xf, 0x7, 0x8, 0x9, 0x1, 0x5, 0x0, 0x2, 0x4, 0x6 };
static const uint8_t P[16] = { 0xF, 0xC, 0xD, 0xE, 0xA, 0x9, 0x8, 0xB, 0x6, 0x5, 0x4, 0x7, 0x1, 0x2, 0x3, 0x0 };
static const uint8_t Q[16] = { 0xC, 0xA, 0xF, 0x5, 0xE, 0x8, 0x9, 0x2, 0xB, 0x3, 0x7, 0x4, 0x6, 0x0, 0x1, 0xD };
static const uint8_t RC3[32] = { 0x1, 0x4, 0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4, 0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4, 0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4, 0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4, 0x2, 0x5 };
static const uint8_t RC4[32] = { 0x1, 0x8, 0x4, 0x2, 0x9, 0xc, 0x6, 0xb, 0x5, 0xa, 0xd, 0xe, 0xf, 0x7, 0x3, 0x1, 0x8, 0x4, 0x2, 0x9, 0xc, 0x6, 0xb, 0x5, 0xa, 0xd, 0xe, 0xf, 0x7, 0x3, 0x1, 0x8 };
static void Initialize(uint8_t TK_enc[][16], uint8_t TK_dec[][16], uint8_t key_0[16], uint8_t key_1[16], uint8_t Tweak[16], int r) {    
	for (uint8_t i = 0; i < 16; i++)
		TK_enc[0][i] = (key_0[i] & 0xf);
	for (uint8_t i = 0; i < 16; i++)
		TK_enc[1][i] = (key_1[i] & 0xf);
	for (uint8_t i = 0; i < 16; i++)
		TK_enc[2][i] = TK_enc[0][i];
	for (uint8_t i = 0; i < 16; i++)
		TK_enc[3][i] = TK_enc[1][i];

	for (uint8_t i = 0; i < 16; i++)
		TK_enc[0][i] ^= (Tweak[i] & 0xf);
	for (uint8_t i = 0; i < 16; i++)
		TK_enc[1][i] ^= (Tweak[i] & 0xf);
	for (uint8_t i = 0; i < 16; i++)
		TK_enc[2][i] ^= (Tweak[Q[i]] & 0xf);
	for (uint8_t i = 0; i < 16; i++)
		TK_enc[3][i] ^= (Tweak[Q[i]] & 0xf);
    
    for (uint8_t j = 0; j < 4; j++)
        for (uint8_t i = 0; i < 4; i++) {                        
            TK_dec[j][i] = TK_enc[j][i] ^ TK_enc[j][i + 8] ^ TK_enc[j][i + 12];
			TK_dec[j][i + 4] = TK_enc[j][i + 4] ^ TK_enc[j][i + 12];
            TK_dec[j][i + 8] = TK_enc[j][i + 8];
            TK_dec[j][i + 12] = TK_enc[j][i + 12];
        }    
}
typedef struct { uint8_t e[4][16], d[4][16]; } shim_ctx;
static void nib(const unsigned char *b, uint8_t *n) { int i; for (i = 0; i < 16; i++) n[i] = (b[i / 2] >> (i % 2 ? 0 : 4)) & 15; }
static void byt(const uint8_t *n, unsigned char *b) { int i; for (i = 0; i < 8; i++) b[i] = (unsigned char)(n[2 * i] << 4 | n[2 * i + 1]); }
static void setup(shim_ctx *c, const unsigned char *k) { uint8_t k0[16], k1[16], T[16]; nib(k, k0); nib(k + 8, k1); nib(k + 16, T); Initialize(c->e, c->d, k0, k1, T, 32); }
/* Enc() of the upstream without its round-reduced form: the last round has no permutation and no S-box. Decryption is the
   same walk with TK_dec in reverse order and the round constants reversed (all layers are involutions). */
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) {
    uint8_t s[16], Temp[16]; int i, q, r;
    nib(in, s);
    for (q = 0; q < 32; q++) {
        r = e ? q : 31 - q;
        for (i = 0; i < 4; i++) { s[i] ^= (s[i + 8] ^ s[i + 12]); s[i + 4] ^= s[i + 12]; }
        s[4] ^= RC4[r]; s[5] ^= RC3[r];
        for (i = 0; i < 16; i++) s[i] ^= e ? c->e[r % 4][i] : c->d[r % 4][i];
        if (q == 31) break;
        for (i = 0; i < 16; i++) Temp[P[i]] = s[i];
        for (i = 0; i < 16; i++) s[i] = S[Temp[i]];
    }
    byt(s, out);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 0); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 24) return NULL;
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

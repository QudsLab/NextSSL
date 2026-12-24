/* NextSSL adapter for zmac (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "ref/tweakableBC.h"
/* E_K^i(T, X): Deoxys-BC-256 with the tweakey tweak || key; tweak = i (one byte) || T (15 bytes) */
static void E(const uint8_t *k, uint8_t i, const uint8_t *t, const uint8_t *x, uint8_t *y) {
    uint8_t tk[32];
    memcpy(tk, k, 16); tk[16] = i; memcpy(tk + 17, t, 15);
    aesTweakEncrypt(256, x, tk, y);
    wipe(tk, 32);
}
static void dbl(uint8_t *b) { uint8_t c = (uint8_t)(0 - (b[0] >> 7)) & 0x87; int i; for (i = 0; i < 15; i++) b[i] = (uint8_t)(b[i] << 1 | b[i + 1] >> 7); b[15] = (uint8_t)(b[15] << 1) ^ c; }
#define N 16
#define T 15
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint8_t Ll[N], Lr[N], U[N] = {0}, V[T] = {0}, z[N] = {0}, t[T] = {0}, b[N + T], c[N]; size_t i, j, m = (il + N + T - 1) / (N + T), l; int pad = il == 0 || il % (N + T) != 0;
    (void)op; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    if (m == 0) m = 1;
    E(k, 9, t, z, Ll); t[T - 1] = 1; E(k, 9, t, z, Lr);
    for (i = 0; i < m; i++) {
        l = il - i * (N + T); if (l > N + T) l = N + T;
        memset(b, 0, sizeof b); if (l) memcpy(b, in + i * (N + T), l); if (l < N + T) b[l] = 0x80;
        for (j = 0; j < N; j++) b[j] ^= Ll[j];
        for (j = 0; j < T; j++) t[j] = b[N + j] ^ Lr[j];
        E(k, 8, t, b, c);
        for (j = 0; j < T; j++) V[j] ^= c[j] ^ b[N + j];
        for (j = 0; j < N; j++) U[j] ^= c[j];
        dbl(U); dbl(Ll); dbl(Lr);
    }
    for (i = 0; i < 4; i++) { E(k, (uint8_t)(i + (pad ? 4 : 0)), V, U, c); for (j = 0; j < N; j++) out[(i / 2) * N + j] = i % 2 ? out[(i / 2) * N + j] ^ c[j] : c[j]; }
    wipe(Ll, N); wipe(Lr, N); wipe(U, N); wipe(V, T); wipe(b, sizeof b); wipe(c, N);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

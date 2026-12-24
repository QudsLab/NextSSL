/* e0: line-by-line C port of the Python source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

typedef struct { uint8_t r[39]; int len, out; } reg;
static const int LEN[4] = {25, 31, 33, 39}, OUT[4] = {23, 23, 31, 31};
static const uint64_t MASK[4] = {139297, 557185, 536871457, 34359740425ULL};
static const uint8_t T2[4] = {0, 3, 1, 2};
/* LFSR.stepfunc(): the bit at the output position, then a shift by one; the feedback is off for the first len steps */
static int step(uint8_t *r, int i, int t, int in) {
    int o = r[OUT[i]], f = in, j;
    if (t >= LEN[i]) for (j = 0; j < LEN[i]; j++) if (MASK[i] >> (LEN[i] - 1 - j) & 1) f ^= r[j];
    memmove(r + 1, r, (size_t)LEN[i] - 1); r[0] = (uint8_t)f;
    return o;
}
static int bit(const uint8_t *p, int i) { return p[i / 8] >> (7 - i % 8) & 1; }
static int put(uint8_t *d, int at, const uint8_t *p, int byte) { int i; for (i = 0; i < 8; i++) d[at + i] = (uint8_t)bit(p, 8 * byte + i); return at + 8; }

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    const uint8_t *addr = n, *clk = n + 6; uint8_t ini[4][55], R[4][39], Z[128], by = 0; int il4[4] = {49, 55, 49, 55}, i, j, t, s, x, c = 0, c1 = 0, b; size_t q;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    if (clk[3] & 0x3f) return 2; /* the clock has 26 bits */
    memset(R, 0, sizeof R);
    j = put(ini[0], 0, addr, 2); j = put(ini[0], j, clk, 1); for (i = 12; i >= 0; i -= 4) j = put(ini[0], j, k, i); ini[0][48] = (uint8_t)bit(clk, 23);
    j = put(ini[1], 0, addr, 3); j = put(ini[1], j, addr, 0); for (i = 13; i >= 0; i -= 4) j = put(ini[1], j, k, i); for (i = 0; i < 4; i++) ini[1][j++] = (uint8_t)bit(clk, 7 - i); ini[1][j] = 0; ini[1][j + 1] = 0; ini[1][j + 2] = 1;
    j = put(ini[2], 0, addr, 4); j = put(ini[2], j, clk, 2); for (i = 14; i >= 0; i -= 4) j = put(ini[2], j, k, i); ini[2][48] = (uint8_t)bit(clk, 24);
    j = put(ini[3], 0, addr, 5); j = put(ini[3], j, addr, 1); for (i = 15; i >= 0; i -= 4) j = put(ini[3], j, k, i); for (i = 0; i < 4; i++) ini[3][j++] = (uint8_t)bit(clk, i); ini[3][j] = 1; ini[3][j + 1] = 1; ini[3][j + 2] = 1;
    /* c = top delay (the carry of this step), c1 = bottom delay (the carry before) */
    for (t = 0; t < 240; t++) {
        for (s = 0, x = 0, i = 0; i < 4; i++) { b = step(R[i], i, t, t < il4[i] ? ini[i][il4[i] - 1 - t] : 0); s += b; x ^= b; }
        if (t >= 112) Z[t - 112] = (uint8_t)(x ^ (c & 1));
        if (t < 40) c = 0;
        if (t < 239) { b = (((s + c) & 7) >> 1) ^ c ^ T2[c1]; c1 = c; c = b; } /* after the last step the carries are held */
    }
    for (i = 0; i < 4; i++) { /* the last 128 bits are loaded in parallel */
        static const int by4[4][4] = {{0, 4, 8, -1}, {1, 5, 9, -1}, {2, 6, 10, 13}, {3, 7, 11, 14}}, tail[4] = {96, 97, 120, 121};
        for (j = 0, t = 0; j < 4 && by4[i][j] >= 0; j++) { memcpy(R[i] + t, Z + 8 * by4[i][j], 8); t += 8; }
        memcpy(R[i] + t, Z + tail[i], (size_t)(LEN[i] - t));
    }
    for (q = 0; q < 8 * il; q++) {
        for (s = 0, x = 0, i = 0; i < 4; i++) { b = step(R[i], i, 240, 0); s += b; x ^= b; }
        by = (uint8_t)(by << 1 | (x ^ (c & 1))); if (q % 8 == 7) out[q / 8] = in[q / 8] ^ by;
        b = (((s + c) & 7) >> 1) ^ c ^ T2[c1]; c1 = c; c = b;
    }
    wipe(R, sizeof R); wipe(ini, sizeof ini); wipe(Z, sizeof Z);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

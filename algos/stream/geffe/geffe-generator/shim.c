/* geffe-generator: line-by-line C port of the Java source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* LFSR.shift(): out = lowest bit, feedback = parity of the tapped bits */
static int shift(uint32_t *s, uint32_t poly, int deg) { int o = (int)(*s & 1); uint32_t t = *s & poly; t ^= t >> 16; t ^= t >> 8; t ^= t >> 4; t ^= t >> 2; t ^= t >> 1; *s >>= 1; *s ^= (t & 1) << (deg - 1); return o; }

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint32_t r[3]; size_t i; int j, x, y, s; uint8_t z = 0;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    for (j = 0; j < 3; j++) r[j] = (uint32_t)k[4 * j] << 24 | (uint32_t)k[4 * j + 1] << 16 | (uint32_t)k[4 * j + 2] << 8 | k[4 * j + 3];
    r[0] &= 0x3fffffff; r[1] &= 0x7fffffff; /* registers of 30 and 31 bits */
    for (i = 0; i < 8 * il; i++) {
        x = shift(&r[0], 1u | 1u << 6 | 1u << 4 | 1u << 1, 30); y = shift(&r[1], 1u | 1u << 3, 31); s = shift(&r[2], 1u | 1u << 7 | 1u << 5 | 1u << 3 | 1u << 2 | 1u << 1, 32);
        z = (uint8_t)(z << 1 | ((s & x) ^ ((1 ^ s) & y))); if (i % 8 == 7) out[i / 8] = in[i / 8] ^ z;
    }
    wipe(r, sizeof r);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

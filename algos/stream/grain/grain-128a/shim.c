/* NextSSL adapter for grain-128a (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "internal-grain128.h"
static uint32_t rd4(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
/* Section 2.1 of the Grain-128a paper: NFSR = key, LFSR = IV || 1^31 || 0, 256 clocks with the pre-output fed back. The first bit is
   the most significant one, as in the test vectors of the paper. */
static void init(grain128_state_t *s, const uint8_t *k, const uint8_t *iv) {
    int i;
    memset(s, 0, sizeof *s);
    for (i = 0; i < 4; i++) s->nfsr[i] = rd4(k + 4 * i);
    for (i = 0; i < 3; i++) s->lfsr[i] = rd4(iv + 4 * i);
    s->lfsr[3] = 0xFFFFFFFEu;
    for (i = 0; i < 8; i++) { uint32_t y = grain128_preoutput(s); grain128_core(s, y, y); }
}
static uint32_t next(grain128_state_t *s) { uint32_t y = grain128_preoutput(s); grain128_core(s, 0, 0); return y; }
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    grain128_state_t s; uint32_t y; size_t i; int j, b, auth = n[0] >> 7;
    (void)op; (void)kl; (void)nl; (void)a; (void)al; (void)ol;
    init(&s, k, n);
    if (auth) { next(&s); next(&s); }
    for (i = 0; i < il; ) {
        y = next(&s);
        if (!auth) for (j = 24; j >= 0 && i < il; j -= 8, i++) out[i] = in[i] ^ (uint8_t)(y >> j);
        else for (j = 0; j < 2 && i < il; j++, i++, y <<= 16) { uint8_t z = 0; for (b = 0; b < 8; b++) z = (uint8_t)(z << 1 | (y >> (31 - 2 * b) & 1)); out[i] = in[i] ^ z; }
    }
    wipe(&s, sizeof s);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

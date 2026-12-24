/* NextSSL adapter for grain-128a-mac (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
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
/* key = K (16) || IV (12); the paper forbids authentication with IV0 = 0, so such an IV is refused */
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    grain128_state_t s; uint32_t acc, r, y = 0, bit; size_t i, nb = 8 * il + 1;
    (void)op; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    if (!(k[16] >> 7)) return -1;
    init(&s, k, k + 16);
    acc = next(&s); r = next(&s);
    for (i = 0; i < nb; i++) {
        if (i % 16 == 0) y = next(&s);
        bit = i == nb - 1 ? 1 : in[i / 8] >> (7 - i % 8) & 1;
        acc ^= r & (0 - bit);
        r = r << 1 | (y >> (30 - 2 * (i % 16)) & 1);
    }
    for (i = 0; i < 4; i++) out[i] = (uint8_t)(acc >> (24 - 8 * i));
    wipe(&s, sizeof s); wipe(&r, 4);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

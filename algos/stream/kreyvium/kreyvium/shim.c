/* kreyvium: line-by-line C port of the C++ source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint8_t state[288], ik[128], iv[128], by = 0; int i, j, t1, t2, t3, t4, t5; size_t q;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
#define BIT(p, i) ((uint8_t)((p)[(i) / 8] >> (7 - (i) % 8) & 1))
    for (i = 0; i < 93; i++) state[i] = BIT(k, i);
    for (i = 93; i < 93 + 128; i++) { state[i] = BIT(n, i - 93); iv[i - 93] = BIT(n, 128 + 92 - i); }
    for (i = 93 + 128; i < 287; i++) state[i] = 1;
    state[287] = 0;
    for (i = 0; i < 128; i++) ik[i] = BIT(k, 127 - i);
    for (q = 0; q < 1152 + 8 * il; q++) {
        t4 = ik[127]; t5 = iv[127];
        t1 = state[65] ^ state[92]; t2 = state[161] ^ state[176]; t3 = state[242] ^ state[287] ^ t4;
        if (q >= 1152) { j = (int)(q % 8); by = (uint8_t)(by << 1 | (t1 ^ t2 ^ t3)); if (j == 7) out[(q - 1152) / 8] = in[(q - 1152) / 8] ^ by; }
        t1 ^= (state[90] & state[91]) ^ state[170] ^ t5;
        t2 ^= (state[174] & state[175]) ^ state[263];
        t3 ^= (state[285] & state[286]) ^ state[68];
        memmove(state + 1, state, 287); memmove(ik + 1, ik, 127); memmove(iv + 1, iv, 127);
        state[0] = (uint8_t)t3; state[93] = (uint8_t)t1; state[177] = (uint8_t)t2; ik[0] = (uint8_t)t4; iv[0] = (uint8_t)t5;
    }
    wipe(state, sizeof state); wipe(ik, sizeof ik);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

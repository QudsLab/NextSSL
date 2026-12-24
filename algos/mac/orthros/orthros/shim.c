/* NextSSL adapter for orthros (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#define DISPLAY ns_display
#include "../upstream/attack/orthros.c"
/* The attack code runs whole rounds. The 12th round of the cipher has no linear layer: S-box, round key and constant only (see the comment in Process_Branch). */
static void branch(unsigned char *s, unsigned char *rk, int b) {
    int i; const unsigned char *rc = b == 1 ? RC_1[11] : RC_2[11];
    Process_Branch(s, rk, b, 0, 11);
    KEYSCHEDULING(rk, b);
    for (i = 0; i < 32; i++) s[i] = SBOX[s[i]] ^ rk[i] ^ rc[i];
}
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    unsigned char s[2][32], rk[2][32]; int i;
    (void)op; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)il; (void)ol;
    for (i = 0; i < 32; i++) { s[0][i] = s[1][i] = in[i / 2] >> (i % 2 ? 0 : 4) & 15; rk[0][i] = rk[1][i] = k[i / 2] >> (i % 2 ? 0 : 4) & 15; }
    branch(s[0], rk[0], 1); branch(s[1], rk[1], 2);
    for (i = 0; i < 16; i++) out[i] = (uint8_t)((s[0][2 * i] ^ s[1][2 * i]) << 4 | (s[0][2 * i + 1] ^ s[1][2 * i + 1]));
    wipe(s, sizeof s); wipe(rk, sizeof rk);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

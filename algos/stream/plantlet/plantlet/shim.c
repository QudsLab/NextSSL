/* plantlet: line-by-line C port of the Sage source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

static uint8_t lfsr_update(const uint8_t *L) { return L[0] ^ L[14] ^ L[20] ^ L[34] ^ L[43] ^ L[54]; }
static uint8_t nfsr_update(const uint8_t *N, uint8_t l0, const uint8_t *key, size_t t) {
    return (uint8_t)(l0 ^ (((t % 80) >> 4) & 1) ^ key[t % 80] ^ N[0] ^ N[13] ^ N[19] ^ N[35] ^ N[39] ^ (N[2] & N[25]) ^ (N[3] & N[5]) ^ (N[7] & N[8]) ^ (N[14] & N[21]) ^ (N[16] & N[18]) ^ (N[22] & N[24]) ^ (N[26] & N[32])
        ^ (N[33] & N[36] & N[37] & N[38]) ^ (N[10] & N[11] & N[12]) ^ (N[27] & N[30] & N[31]));
}
static uint8_t keystream(const uint8_t *L, const uint8_t *N) {
    return L[30] ^ N[1] ^ N[6] ^ N[15] ^ N[17] ^ N[23] ^ N[28] ^ N[34] ^ (N[4] & L[6]) ^ (L[8] & L[10]) ^ (L[32] & L[17]) ^ (L[19] & L[23]) ^ (N[4] & L[32] & N[38]);
}

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint8_t key[80], N[40], L[61], z, l0, ln, nn, by = 0; size_t i; int j;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
#define BIT(p, j) (((p)[(j) / 8] >> (7 - (j) % 8)) & 1)
    for (j = 0; j < 80; j++) key[j] = BIT(k, j);
    for (j = 0; j < 40; j++) N[j] = BIT(n, j);
    for (j = 0; j < 50; j++) L[j] = j + 40 < 88 ? BIT(n, j + 40) : 0; /* the last two of the 90 IV bits are zero */
    for (j = 50; j < 61; j++) L[j] = j != 59;
    for (i = 0; i < 320; i++) {
        z = keystream(L, N); ln = z ^ lfsr_update(L); l0 = L[0]; memmove(L, L + 1, 59); L[59] = ln;
        nn = z ^ nfsr_update(N, l0, key, i); memmove(N, N + 1, 39); N[39] = nn;
    }
    for (i = 0; i < 8 * il; i++) {
        z = keystream(L, N); by = (uint8_t)(by << 1 | z); if (i % 8 == 7) out[i / 8] = in[i / 8] ^ by;
        ln = lfsr_update(L); l0 = L[0]; memmove(L, L + 1, 60); L[60] = ln;
        nn = nfsr_update(N, l0, key, i); memmove(N, N + 1, 39); N[39] = nn;
    }
    wipe(key, sizeof key); wipe(N, sizeof N); wipe(L, sizeof L);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

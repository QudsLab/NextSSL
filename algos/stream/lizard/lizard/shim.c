/* lizard: line-by-line C port of the C source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* a(), NFSR1(), NFSR2() are the expressions of main.c; the arrays indexed by time are replaced by the current state. */
static uint8_t a_(const uint8_t *B, const uint8_t *S) {
    uint8_t L, Q, T, Ttilde;
    L = B[7] ^ B[11] ^ B[30] ^ B[40] ^ B[45] ^ B[54] ^ B[71];
    Q = B[4] * B[21] ^ B[9] * B[52] ^ B[18] * B[37] ^ B[44] * B[76];
    T = B[5] ^ B[8] * B[82] ^ B[34] * B[67] * B[73] ^ B[2] * B[28] * B[41] * B[65] ^ B[13] * B[29] * B[50] * B[64] * B[75] ^ B[6] *
        B[14] * B[26] * B[32] * B[47] * B[61] ^ B[1] * B[19] * B[27] * B[43] * B[57] * B[66] * B[78];
    Ttilde = S[23] ^ S[3] * S[16] ^ S[9] * S[13] * B[48] ^ S[1] * S[24] * B[38] * B[63];
    return L ^ Q ^ T ^ Ttilde;
}
static uint8_t NFSR2(const uint8_t *B, const uint8_t *S) {
    return S[0] ^ B[0] ^ B[24] ^ B[49] ^ B[79] ^ B[84] ^ B[3] * B[59] ^ B[10] * B[12] ^ B[15] * B[16] ^ B[25] * B[53] ^ B[35] * B[42]
        ^ B[55] * B[58] ^ B[60] * B[74] ^ B[20] * B[22] * B[23] ^ B[62] * B[68] * B[72] ^ B[77] * B[80] * B[81] * B[83];
}
static uint8_t NFSR1(const uint8_t *S) {
    return S[0] ^ S[2] ^ S[5] ^ S[6] ^ S[15] ^ S[17] ^ S[18] ^ S[20] ^ S[25] ^ S[8] * S[18] ^ S[8] * S[20] ^ S[12] * S[21] ^ S[14] *
        S[19] ^ S[17] * S[21] ^ S[20] * S[22] ^ S[4] * S[12] * S[22] ^ S[4] * S[19] * S[22] ^ S[7] * S[20] * S[21] ^ S[8] * S[18] * S[22]
        ^ S[8] * S[20] * S[22] ^ S[12] * S[19] * S[22] ^ S[20] * S[21] * S[22] ^ S[4] * S[7] * S[12] * S[21] ^ S[4] * S[7] * S[19] * S[21]
        ^ S[4] * S[12] * S[21] * S[22] ^ S[4] * S[19] * S[21] * S[22] ^ S[7] * S[8] * S[18] * S[21] ^ S[7] * S[8] * S[20] * S[21] ^ S[7] *
        S[12] * S[19] * S[21] ^ S[8] * S[18] * S[21] * S[22] ^ S[8] * S[20] * S[21] * S[22] ^ S[12] * S[19] * S[21] * S[22];
}
static void shift(uint8_t *B, uint8_t *S, uint8_t z) { uint8_t b = z ^ NFSR2(B, S), s = z ^ NFSR1(S); memmove(B, B + 1, 89); B[89] = b; memmove(S, S + 1, 30); S[30] = s; }

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint8_t K[120], B[90], S[31], z; size_t i; int j;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    for (j = 0; j < 120; j++) K[j] = (k[j / 8] >> (7 - j % 8)) & 1;
    for (j = 0; j < 90; j++) B[j] = K[j] ^ (j < 64 ? (n[j / 8] >> (7 - j % 8)) & 1 : 0);
    for (j = 0; j < 29; j++) S[j] = K[j + 90];
    S[29] = K[119] ^ 1; S[30] = 1;
    for (j = 0; j < 128; j++) { z = a_(B, S); shift(B, S, z); }
    for (j = 0; j < 90; j++) B[j] ^= K[j];
    for (j = 0; j < 30; j++) S[j] ^= K[j + 90];
    S[30] = 1;
    for (j = 0; j < 128; j++) shift(B, S, 0);
    for (i = 0; i < il; i++) { z = 0; for (j = 0; j < 8; j++) { z = (uint8_t)(z << 1 | a_(B, S)); shift(B, S, 0); } out[i] = in[i] ^ z; }
    wipe(K, sizeof K); wipe(B, sizeof B); wipe(S, sizeof S);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

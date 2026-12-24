/* rc4a: line-by-line C port of the Python source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#define SW(s, i, j) do { uint8_t t_ = (s)[i]; (s)[i] = (s)[j]; (s)[j] = t_; } while (0)
static void KSA(uint8_t *s, const uint8_t *k, size_t kl) { int i; uint8_t j = 0; for (i = 0; i < 256; i++) s[i] = (uint8_t)i; for (i = 0; i < 256; i++) { j = (uint8_t)(j + s[i] + k[(size_t)i % kl]); SW(s, i, j); } }

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint8_t s1[256], s2[256], k2[256], i = 0, j1 = 0, j2 = 0; size_t q;
    (void)op; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    if (kl < 1 || kl > 256) return 2;
    KSA(s1, k, kl);
    /* the upstream starts a new generator (i = j = 0) for every byte of the second key, on the same, still changing state */
    for (q = 0; q < kl; q++) { j1 = s1[1]; SW(s1, 1, j1); k2[q] = s1[(uint8_t)(s1[1] + s1[j1])]; }
    KSA(s2, k2, kl);
    j1 = 0;
    for (q = 0; q < il; q++) {
        if (q % 2 == 0) { i++; j1 = (uint8_t)(j1 + s1[i]); SW(s1, i, j1); out[q] = in[q] ^ s2[(uint8_t)(s1[i] + s1[j1])]; }
        else { j2 = (uint8_t)(j2 + s2[i]); SW(s2, i, j2); out[q] = in[q] ^ s1[(uint8_t)(s2[i] + s2[j2])]; }
    }
    wipe(s1, 256); wipe(s2, 256); wipe(k2, 256);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

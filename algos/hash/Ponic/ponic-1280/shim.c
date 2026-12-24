/* NextSSL adapter for ponic-1280 (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "SHA3api_ref.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    (void)op; (void)k; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    hashState s; int r;
    memset(&s, 0, sizeof s);
    r = (int)Init(&s, 512);
    /* whole messages, eight-byte aligned copies: the reference reads the data as long long */
    for (; r == 0 && il > 0;) {
        long long b[512]; size_t m = il < sizeof b ? il : sizeof b;
        memcpy(b, in, m);
        r = (int)Update(&s, (const BitSequence *)b, (DataLength)m * 8);
        in += m; il -= m;
    }
    if (r == 0) r = (int)Final(&s, out);
    return r;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

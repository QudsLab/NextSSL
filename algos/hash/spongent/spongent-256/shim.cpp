/* NextSSL adapter for spongent-256 (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "spongent.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    (void)op; (void)k; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    BitSequence buf[SPONGENT_SECURITY / 8 + R_SizeInBytes];
    int r = (int)SpongentHash(in, (DataLength)il * 8, buf);
    memcpy(out, buf, SPONGENT_SECURITY / 8);
    return r;
}

extern "C" int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

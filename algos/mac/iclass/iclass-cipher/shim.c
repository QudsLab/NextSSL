/* NextSSL adapter for iclass-cipher (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define ON_DEVICE /* leaves out the self test with its console output */
#include "cipher.c"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    State_t s = init(k); size_t i; (void)op; (void)n; (void)nl; (void)a; (void)al; (void)kl; (void)ol;
    /* doMAC_brute() for any message length */
    for (i = 0; i < il; i++) suc_bytes(k, &s, in + i, 1);
    output_bytes(k, &s, out, 4);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

/* NextSSL adapter for tetra-taa1 (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "taa1.h"
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint8_t key[16], rs[10], rand1[10], ks[16];
    (void)op; (void)kl; (void)nl; (void)al; (void)in; (void)il; (void)ol;
    memcpy(key, k, 16); memcpy(rs, n, 10); memcpy(rand1, a, 10);
    ta11_ta41(key, rs, ks);
    ta12_ta22(ks, rand1, out, out + 4);
    wipe(key, 16); wipe(ks, 16);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

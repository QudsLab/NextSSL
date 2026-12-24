/* NextSSL adapter for mcmambo (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "crypto_aed.h"
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    unsigned long long l = 0; uint8_t *t; int r;
    (void)kl; (void)nl;
    if (il % 64) return -1; /* the format hides the length of a partial block: whole blocks only */
    if (op == 0) { r = crypto_aed_encrypt(out, &l, in, il, a, al, NULL, n, k); return r != 0 || l != ol; }
    t = malloc(il);
    if (t == NULL) return -1;
    r = crypto_aed_decrypt(t, &l, NULL, in, il, a, al, n, k) != 0 || l != ol ? 1 : 0;
    if (r == 0) memcpy(out, t, ol);
    wipe(t, il);
    free(t);
    return r;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

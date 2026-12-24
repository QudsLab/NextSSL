/* NextSSL adapter for clhash (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "clhash.h"
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint64_t *m = malloc(il + 8 + kl + 16), h; uint8_t *key; int i;
    (void)op; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    if (m == NULL) return -1;
    if (il) memcpy(m, in, il);
    key = (uint8_t *)(((uintptr_t)m + il + 8 + 15) & ~(uintptr_t)15); /* aligned copies */
    memcpy(key, k, kl);
    h = clhash(key, (const char *)m, il);
    for (i = 0; i < 8; i++) out[i] = (uint8_t)(h >> (8 * i));
    wipe(key, kl);
    free(m);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

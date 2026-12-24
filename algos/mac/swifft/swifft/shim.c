/* NextSSL adapter for swifft (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "swifft.h"

/* Key: 16 x 64 coefficients, one byte each (readKey of test.c). Input: state (72 bytes) || data (56 bytes); output: the new state. */
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    HashKey key;
    HashState st;
    HashData d;
    int i, j;
    (void)op; (void)n; (void)nl; (void)a; (void)al;
    if (kl != 1024 || il != 128 || ol != 72) return 1;
    for (i = 0; i < M; i++)
        for (j = 0; j < N; j++) key.keyval[i][j / W][j % W] = k[64 * i + j];
    setupTables();
    setupKey_p(&key);
    memcpy(st, in, sizeof st);
    memcpy(d, in + sizeof st, sizeof d);
    SwiFFT(key, st, d);
    memcpy(out, st, sizeof st);
    wipe(&key, sizeof key);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

/* NextSSL adapter for gmr-1 (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "a5.c"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    uint32_t fn = (uint32_t)n[0] << 16 | (uint32_t)n[1] << 8 | n[2]; uint8_t key[8]; ubit_t *b; size_t i;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    b = (ubit_t *)calloc(8 * il + 1, 1);
    if (b == NULL) return 2;
    memcpy(key, k, 8);
    gmr1_a5(1, key, fn, (int)(8 * il), b, NULL);
    for (i = 0; i < il; i++) out[i] = in[i] ^ (uint8_t)(b[8 * i] << 7 | b[8 * i + 1] << 6 | b[8 * i + 2] << 5 | b[8 * i + 3] << 4 | b[8 * i + 4] << 3 | b[8 * i + 5] << 2 | b[8 * i + 6] << 1 | b[8 * i + 7]);
    wipe(b, 8 * il); wipe(key, 8); free(b);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

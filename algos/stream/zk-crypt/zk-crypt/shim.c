/* NextSSL adapter for zk-crypt (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "ZKengine.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    ECRYPT_ctx c; uint8_t last[4] = {0}; size_t full = il & ~(size_t)3;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    memset(&c, 0, sizeof c);
    ECRYPT_keysetup(&c, k, 160, 160);
    ECRYPT_ivsetup(&c, n);
    if (full) ECRYPT_process_bytes(0, &c, in, out, (u32)full);
    if (il > full) { memcpy(last, in + full, il - full); ECRYPT_process_bytes(0, &c, last, last, 4); memcpy(out + full, last, il - full); } /* the upstream writes 4 bytes for a short tail */
    wipe(&c, sizeof c); wipe(last, 4);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

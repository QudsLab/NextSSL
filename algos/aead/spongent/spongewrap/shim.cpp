/* NextSSL adapter for spongewrap (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "spongent.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    size_t n0 = op ? (il < 16 ? 0 : il - 16) : il, i; uint8_t tag[TAG_SIZE_BYTES + R_SizeInBytes], d = 0; HashReturn r;
    (void)kl; (void)n; (void)nl;
    if ((op && il < 16) || ol != (op ? n0 : n0 + 16)) return 2;
    r = SpongentWrap(k, a, (DataLength)al * 8, in, (DataLength)n0 * 8, out, tag, op != 0);
    if (r != SUCCESS) return 2;
    if (!op) { memcpy(out + n0, tag, 16); return 0; }
    for (i = 0; i < 16; i++) d |= (uint8_t)(tag[i] ^ in[n0 + i]);
    if (d != 0) wipe(out, n0);
    wipe(tag, sizeof tag);
    return d != 0;
}

extern "C" int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

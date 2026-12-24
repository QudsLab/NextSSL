/* NextSSL adapter for belt-fmt (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "bee2/crypto/belt.h"
/* a = the radix as 32-bit little-endian; one data byte is one digit */
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    u32 mod = 10; size_t i; u16 *s; int r = -1;
    (void)nl; (void)ol;
    if (al == 4) mod = a[0] | (u32)a[1] << 8;
    if (il < 2 || il > 600 || mod < 2 || mod > 256) return -1;
    s = malloc(2 * il);
    if (s == NULL) return -1;
    for (i = 0; i < il; i++) { s[i] = in[i]; if (s[i] >= mod) goto end; }
    if ((op ? beltFMTDecr : beltFMTEncr)(s, mod, s, il, k, kl, n) != 0) goto end;
    for (i = 0; i < il; i++) out[i] = (uint8_t)s[i];
    r = 0;
end:
    wipe(s, 2 * il);
    free(s);
    return r;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

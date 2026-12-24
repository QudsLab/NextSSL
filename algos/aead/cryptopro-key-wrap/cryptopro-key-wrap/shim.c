/* NextSSL adapter for cryptopro-key-wrap (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "gost89.h"
#include "gost_keywrap.h"
#include "gost89_hw.h"
/* no SIMD code: the generic code of gost89.c is used */
const GOST89_HW *gost89_hw(void) { return NULL; }
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    gost_ctx c;
    uint8_t w[44];
    int ok;
    (void)kl; (void)nl; (void)a; (void)al; (void)il; (void)ol;
    memset(&c, 0, sizeof c);
    gost_init(&c, &Gost28147_TC26ParamSetZ);
    if (op == 0) {
        /* wrapped key = UKM (8) || encrypted key (32) || MAC (4); the UKM is the nonce and is not repeated */
        ok = keyWrapCryptoPro(&c, k, n, in, w);
        memcpy(out, w + 8, 36);
    } else {
        memcpy(w, n, 8);
        memcpy(w + 8, in, 36);
        ok = keyUnwrapCryptoPro(&c, k, w, out);
    }
    wipe(&c, sizeof c);
    wipe(w, sizeof w);
    return op == 0 ? (ok ? 0 : 2) : (ok ? 0 : 1);
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

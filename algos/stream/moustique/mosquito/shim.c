/* NextSSL adapter for mosquito (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "ecrypt-ssyn.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    ECRYPT_ctx c; u8 previous[ECRYPT_SYNCLENGTH] = {0};
    (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    memset(&c, 0, sizeof c);
    ECRYPT_init();
    init_ctx(&c);
    ECRYPT_keysetup(&c, k, 96, 104);
    ECRYPT_ivsetup(&c, previous, n);
    if (op == 0) ECRYPT_encrypt_bytes(&c, previous, in, out, (u32)il); else ECRYPT_decrypt_bytes(&c, previous, in, out, (u32)il);
    wipe(&c, sizeof c);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

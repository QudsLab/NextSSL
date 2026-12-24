/* NextSSL adapter for cryptmt-v2 (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "ecrypt-sync.h"

typedef struct { ECRYPT_ctx c; u64 align; u8 i[4160], o[4160]; } work;

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    work *w = (work *)calloc(1, sizeof *w); size_t p;
    (void)op; (void)a; (void)al; (void)ol;
    if (w == NULL) return 2;
    ECRYPT_init();
    ECRYPT_keysetup(&w->c, k, (u32)(8 * kl), (u32)(8 * nl));
    ECRYPT_ivsetup(&w->c, n);
    {   /* one call for the whole message: the upstream keeps no position inside a block of 623 bytes */
        (void)p;
        if (il > 0) ECRYPT_encrypt_bytes(&w->c, in, out, (u32)il);
    }
    wipe(w, sizeof *w); free(w);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}

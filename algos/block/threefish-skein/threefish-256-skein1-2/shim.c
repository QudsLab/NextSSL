/* NextSSL adapter (not upstream code): one raw Threefish-256 block encryption through the package's UBI block
 * function. skein_block.c computes ctx->X = E_K,T(w) xor w and adds byteCntAdd to T[0]; with byteCntAdd = 0 the tweak is
 * used unchanged and xoring the input back gives the plain Threefish ciphertext. All state is wiped. */
#include <string.h>
#include "skein.h"

void Skein_256_Process_Block(Skein_256_Ctxt_t *ctx, const u08b_t *blkPtr, size_t blkCnt, size_t byteCntAdd);

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

int ns_encrypt(const unsigned char *key, const unsigned char *tweak, const unsigned char *in, unsigned char *out) {
    Skein_256_Ctxt_t c;
    u64b_t t[2];
    int i;
    memset(&c, 0, sizeof c);
    Skein_Get64_LSB_First(c.X, key, 4);
    Skein_Get64_LSB_First(t, tweak, 2);
    c.h.T[0] = t[0];
    c.h.T[1] = t[1];
    Skein_256_Process_Block(&c, in, 1, 0);
    Skein_Put64_LSB_First(out, c.X, 32);
    for (i = 0; i < 32; i++) out[i] ^= in[i];
    ns_wipe(&c, sizeof c);
    ns_wipe(t, sizeof t);
    return 0;
}

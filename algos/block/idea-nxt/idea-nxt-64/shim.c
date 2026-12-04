/* Shim (not crypto): one IDEA NXT 64 block under an 8/16/24/32-byte key via upstream nxt64_ks/encrypt/decrypt. */
#include <string.h>
#include "nxt64.h"
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    nxt64_ctx ctx;
    if (keylen != 8 && keylen != 16 && keylen != 24 && keylen != 32) return -1;
    nxt64_ks(&ctx, key, (uint16)(keylen * 8));
    if (enc) nxt64_encrypt(&ctx, in, out); else nxt64_decrypt(&ctx, in, out);
    memset(&ctx, 0, sizeof ctx);
    return 0;
}

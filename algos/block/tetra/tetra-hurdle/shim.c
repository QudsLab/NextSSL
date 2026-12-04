/* Shim (not crypto): one HURDLE block (8 bytes) under a 16-byte key via upstream HURDLE_set_key/HURDLE_encrypt. */
#include <stdint.h>
#include <string.h>
#include "hurdle.h"
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    HURDLE_CTX ctx;
    uint8_t k[16];
    if (keylen != 16) return -1;
    memcpy(k, key, 16);
    HURDLE_set_key(k, &ctx);
    HURDLE_encrypt(out, in, &ctx, enc ? HURDLE_ENCRYPT : HURDLE_DECRYPT);
    memset(&ctx, 0, sizeof ctx);
    memset(k, 0, sizeof k);
    return 0;
}

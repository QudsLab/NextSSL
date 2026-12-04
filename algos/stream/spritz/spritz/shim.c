/* Shim (not crypto): one-shot wrapper over spritz_setup / spritz_crypt_inplace. The upstream data length type is uint16_t, so the
 * data is processed in chunks of at most 65535 bytes (the keystream continues across the chunks, as in one call). */
#include <stddef.h>
#include <stdint.h>
#include "SpritzCipher.h"

int shim_apply(const unsigned char *key, size_t keylen, unsigned char *data, size_t len) {
    spritz_ctx ctx;
    if (keylen < 1 || keylen > 255) return -1;
    spritz_setup(&ctx, (const uint8_t *)key, (uint8_t)keylen);
    while (len > 0) {
        uint16_t n = len > 65535u ? (uint16_t)65535u : (uint16_t)len;
        spritz_crypt_inplace(&ctx, (uint8_t *)data, n);
        data += n;
        len -= n;
    }
    spritz_state_memzero(&ctx);
    return 0;
}

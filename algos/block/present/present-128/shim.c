/* Shim (not crypto): one-shot wrapper over present_encrypt / present_decrypt (in place, one 8 byte block, 16 byte key).
 * The upstream is configured at compile time; compat/conf.h (ours) selects the 128 bit key. */
#include <stdint.h>
#include <string.h>
#include "present.h"
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    uint8_t k[PRESENT_KEY_SIZE], b[PRESENT_CRYPT_SIZE];
    if (keylen != PRESENT_KEY_SIZE || PRESENT_KEY_SIZE != 16u || PRESENT_CRYPT_SIZE != 8u) return -1;
    memcpy(k, key, sizeof k);
    memcpy(b, in, sizeof b);
    if (enc) present_encrypt(b, k); else present_decrypt(b, k);
    memcpy(out, b, sizeof b);
    memset(k, 0, sizeof k);
    memset(b, 0, sizeof b);
    return 0;
}

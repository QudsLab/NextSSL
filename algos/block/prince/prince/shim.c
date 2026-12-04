/* Shim (not crypto): one-shot wrapper over the upstream header-only prince_encrypt / prince_decrypt (all upstream functions are static).
 * Key = k0 || k1 (16 bytes, as in the upstream test), block = 8 bytes big endian. */
#include <stdint.h>
#include <string.h>
#include "prince_ref.h"
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    uint8_t k[16], i8[8], o8[8];
    if (keylen != 16) return -1;
    memcpy(k, key, 16);
    memcpy(i8, in, 8);
    if (enc) prince_encrypt(i8, k, o8); else prince_decrypt(i8, k, o8);
    memcpy(out, o8, 8);
    memset(k, 0, sizeof k);
    memset(i8, 0, sizeof i8);
    memset(o8, 0, sizeof o8);
    return 0;
}

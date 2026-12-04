/* Shim (not crypto): bee2 bakeKDF (STB 34.101.66 section 6.1.3). secret = ikm, iv = salt, num = info read as an 8-byte
 * little-endian integer (info must be exactly 8 bytes), output exactly 32 bytes. `spec` is unused. */
#include "bee2/crypto/bake.h"
#include "bee2/core/err.h"

int nextssl__bake_kdf__derive(const char *spec, unsigned char *out, size_t outlen, const unsigned char *secret, size_t secretlen,
                          const unsigned char *salt, size_t saltlen, const unsigned char *label, size_t labellen) {
    unsigned long long num = 0;
    size_t i;
    (void)spec;
    if (outlen != 32 || labellen != 8) return -1;
    for (i = 0; i < 8; i++) num |= (unsigned long long)label[i] << (8 * i);
    if (num > (unsigned long long)SIZE_MAX) return -1;
    return bakeKDF(out, secret, secretlen, salt, saltlen, (size_t)num) == ERR_OK ? 0 : -1;
}

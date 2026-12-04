/* NextSSL shim (not crypto): one-shot call of the SUPERCOP function. */
#include "crypto_hash.h"

int shim_hash(unsigned char *out, const unsigned char *input, unsigned long len) {
    return crypto_hash(out, input, (unsigned long long)len);
}

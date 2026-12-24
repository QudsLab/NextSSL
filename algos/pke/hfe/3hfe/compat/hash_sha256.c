/* NextSSL compat (not upstream code): SUPERCOP's crypto_hash_sha256, computed by SHA256() of nextssl-ossl-min. */
#include <openssl/sha.h>
#include "crypto_hash_sha256.h"

int crypto_hash_sha256(unsigned char *out, const unsigned char *in, unsigned long long inlen) {
    SHA256(in, (size_t)inlen, out);
    return 0;
}

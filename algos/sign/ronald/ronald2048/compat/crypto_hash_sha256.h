/* NextSSL compat (not upstream code): SUPERCOP's hash call, on the SHA-256 of OpenSSL. */
#ifndef NS_CRYPTO_HASH
#define NS_CRYPTO_HASH
#include <openssl/sha.h>
static inline int crypto_hash_sha256(unsigned char *out, const unsigned char *in, unsigned long long n) {
    SHA256(in, (size_t)n, out);
    return 0;
}
#endif

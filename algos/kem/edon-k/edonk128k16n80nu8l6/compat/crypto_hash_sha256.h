/* NextSSL compat header (not upstream code): SUPERCOP crypto_hash_sha256 as a call of the verbatim OpenSSL SHA256 (nextssl-ossl-min). */
#ifndef NS_COMPAT_CRYPTO_HASH_SHA256
#define NS_COMPAT_CRYPTO_HASH_SHA256
#include <openssl/sha.h>
#define crypto_hash_sha256_BYTES 32
static inline int crypto_hash_sha256(unsigned char *out, const unsigned char *in, unsigned long long inlen) { SHA256(in, (size_t)inlen, out); return 0; }
#endif

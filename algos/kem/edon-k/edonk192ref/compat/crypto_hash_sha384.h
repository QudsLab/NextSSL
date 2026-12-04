/* NextSSL compat header (not upstream code): SUPERCOP crypto_hash_sha384 as a call of the verbatim OpenSSL SHA384 (nextssl-ossl-min). */
#ifndef NS_COMPAT_CRYPTO_HASH_SHA384
#define NS_COMPAT_CRYPTO_HASH_SHA384
#include <openssl/sha.h>
#define crypto_hash_sha384_BYTES 48
static inline int crypto_hash_sha384(unsigned char *out, const unsigned char *in, unsigned long long inlen) { SHA384(in, (size_t)inlen, out); return 0; }
#endif

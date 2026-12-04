/* NextSSL compat (not upstream code): SUPERCOP prototype of the sibling hash. */
#ifndef NS_COMPAT_CRYPTO_HASH_SHA256
#define NS_COMPAT_CRYPTO_HASH_SHA256
int crypto_hash_sha256(unsigned char *, const unsigned char *, unsigned long long);
#endif

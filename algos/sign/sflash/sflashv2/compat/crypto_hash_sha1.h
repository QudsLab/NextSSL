/* NextSSL compat (not upstream code): SUPERCOP prototype of the sibling hash. */
#ifndef NS_COMPAT_CRYPTO_HASH_SHA1
#define NS_COMPAT_CRYPTO_HASH_SHA1
int crypto_hash_sha1(unsigned char *, const unsigned char *, unsigned long long);
#endif

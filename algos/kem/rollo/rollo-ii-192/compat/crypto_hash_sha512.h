/* NextSSL compat (not upstream code): SUPERCOP prototype. */
#ifndef NS_COMPAT_SHA512
#define NS_COMPAT_SHA512
int crypto_hash_sha512(unsigned char *, const unsigned char *, unsigned long long);
#endif

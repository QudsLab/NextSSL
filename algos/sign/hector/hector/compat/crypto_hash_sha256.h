/* NextSSL compat (not upstream code): SUPERCOP prototype. */
#ifndef NS_COMPAT_SHA256
#define NS_COMPAT_SHA256
#ifdef __cplusplus
extern "C"
#endif
int crypto_hash_sha256(unsigned char *, const unsigned char *, unsigned long long);
#endif

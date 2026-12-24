/* NextSSL compat (not upstream code): SUPERCOP prototype. */
#ifndef NS_CH256_H
#define NS_CH256_H
#ifdef __cplusplus
extern "C"
#endif
int crypto_hash_sha256(unsigned char *out, const unsigned char *in, unsigned long long inlen);
#endif

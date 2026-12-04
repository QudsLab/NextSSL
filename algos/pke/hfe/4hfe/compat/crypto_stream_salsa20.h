/* NextSSL compat (not upstream code): SUPERCOP prototype of the sibling stream. */
#ifndef NS_SALSA
#define NS_SALSA
#ifdef __cplusplus
extern "C"
#endif
int crypto_stream_salsa20_xor(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
#endif

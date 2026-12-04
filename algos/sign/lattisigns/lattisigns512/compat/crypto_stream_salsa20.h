/* NextSSL compat (not upstream code): SUPERCOP prototypes of the sibling primitive. */
#ifndef NS_CRYPTO_STREAM_SALSA20
#define NS_CRYPTO_STREAM_SALSA20
#define crypto_stream_salsa20_KEYBYTES 32
#define crypto_stream_salsa20_NONCEBYTES 8
int crypto_stream_salsa20(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
#endif

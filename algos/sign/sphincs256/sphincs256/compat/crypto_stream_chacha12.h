/* NextSSL compat (not upstream code): SUPERCOP prototypes of the sibling primitive. */
#ifndef NS_CRYPTO_STREAM_CHACHA12
#define NS_CRYPTO_STREAM_CHACHA12
#define crypto_stream_chacha12_KEYBYTES 32
#define crypto_stream_chacha12_NONCEBYTES 8
int crypto_stream_chacha12(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
int crypto_stream_chacha12_xor(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
#endif

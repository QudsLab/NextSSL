/* NextSSL compat for the sibling eSTREAM wrapper: the SUPERCOP names of this primitive. */
#ifndef CRYPTO_NAMESPACE
#define CRYPTO_NAMESPACE(x) nextssl__horst__##x
#endif
#define crypto_stream_KEYBYTES 32
#define crypto_stream_NONCEBYTES 8
#define crypto_stream crypto_stream_chacha12
#define crypto_stream_xor crypto_stream_chacha12_xor
int crypto_stream_chacha12(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
int crypto_stream_chacha12_xor(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);

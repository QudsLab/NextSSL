/* NextSSL compat header (not upstream code): SUPERCOP lib crypto_stream_salsa20 built from stream_salsa20/api.h (implementation ref). */
#ifndef NS_CRYPTO_STREAM_SALSA20_H
#define NS_CRYPTO_STREAM_SALSA20_H
#define crypto_stream_salsa20_KEYBYTES 32
#define crypto_stream_salsa20_NONCEBYTES 8

#ifndef crypto_stream_salsa20_IMPLEMENTATION
#define crypto_stream_salsa20_IMPLEMENTATION "ref"
#endif
int crypto_stream_salsa20(unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
int crypto_stream_salsa20_xor(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#endif

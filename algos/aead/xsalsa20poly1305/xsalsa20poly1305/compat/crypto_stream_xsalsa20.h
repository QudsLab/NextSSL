/* NextSSL compat header (not upstream code): SUPERCOP lib crypto_stream_xsalsa20 built from stream_xsalsa20/api.h (implementation ref). */
#ifndef NS_CRYPTO_STREAM_XSALSA20_H
#define NS_CRYPTO_STREAM_XSALSA20_H
#define crypto_stream_xsalsa20_KEYBYTES 32
#define crypto_stream_xsalsa20_NONCEBYTES 24

#ifndef crypto_stream_xsalsa20_IMPLEMENTATION
#define crypto_stream_xsalsa20_IMPLEMENTATION "ref"
#endif
int crypto_stream_xsalsa20(unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
int crypto_stream_xsalsa20_xor(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#endif

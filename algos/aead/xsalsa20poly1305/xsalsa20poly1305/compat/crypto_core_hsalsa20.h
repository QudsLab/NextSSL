/* NextSSL compat header (not upstream code): SUPERCOP lib crypto_core_hsalsa20 built from core_hsalsa20/api.h (implementation ref). */
#ifndef NS_CRYPTO_CORE_HSALSA20_H
#define NS_CRYPTO_CORE_HSALSA20_H
#define crypto_core_hsalsa20_OUTPUTBYTES 32
#define crypto_core_hsalsa20_INPUTBYTES 16
#define crypto_core_hsalsa20_KEYBYTES 32
#define crypto_core_hsalsa20_CONSTBYTES 16

#ifndef crypto_core_hsalsa20_IMPLEMENTATION
#define crypto_core_hsalsa20_IMPLEMENTATION "ref"
#endif
int crypto_core_hsalsa20(unsigned char *,const unsigned char *,const unsigned char *,const unsigned char *);
#endif

/* NextSSL compat header (not upstream code): SUPERCOP lib crypto_core_salsa20 built from core_salsa20/api.h (implementation ref). */
#ifndef NS_CRYPTO_CORE_SALSA20_H
#define NS_CRYPTO_CORE_SALSA20_H
#define crypto_core_salsa20_OUTPUTBYTES 64
#define crypto_core_salsa20_INPUTBYTES 16
#define crypto_core_salsa20_KEYBYTES 32
#define crypto_core_salsa20_CONSTBYTES 16

#ifndef crypto_core_salsa20_IMPLEMENTATION
#define crypto_core_salsa20_IMPLEMENTATION "ref"
#endif
int crypto_core_salsa20(unsigned char *,const unsigned char *,const unsigned char *,const unsigned char *);
#endif

/* NextSSL compat header (not upstream code): SUPERCOP crypto_sign.h. Prototypes and the size macros sign.c uses. */
#ifndef NS_COMPAT_SIGN
#define NS_COMPAT_SIGN
#include "api.h"
#ifndef crypto_sign_PUBLICKEYBYTES
#define crypto_sign_PUBLICKEYBYTES CRYPTO_PUBLICKEYBYTES
#define crypto_sign_SECRETKEYBYTES CRYPTO_SECRETKEYBYTES
#define crypto_sign_BYTES CRYPTO_BYTES
#endif
int crypto_sign_keypair(unsigned char *,unsigned char *);
int crypto_sign(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *);
int crypto_sign_open(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *);
#endif

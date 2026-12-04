/* NextSSL compat header (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_SIGN
#define NS_COMPAT_SIGN
#include "api.h"
#ifndef crypto_sign_BYTES
#define crypto_sign_BYTES CRYPTO_BYTES
#define crypto_sign_PUBLICKEYBYTES CRYPTO_PUBLICKEYBYTES
#define crypto_sign_SECRETKEYBYTES CRYPTO_SECRETKEYBYTES
#endif
int crypto_sign_keypair(unsigned char *,unsigned char *);
int crypto_sign(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *);
int crypto_sign_open(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *);
#endif

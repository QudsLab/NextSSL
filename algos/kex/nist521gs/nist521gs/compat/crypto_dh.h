/* NextSSL compat header (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_DH
#define NS_COMPAT_DH
#include "api.h"
int crypto_dh_keypair(unsigned char *,unsigned char *);
int crypto_dh(unsigned char *,const unsigned char *,const unsigned char *);
#ifndef crypto_dh_SECRETKEYBYTES
#define crypto_dh_SECRETKEYBYTES CRYPTO_SECRETKEYBYTES
#endif
#ifndef crypto_dh_PUBLICKEYBYTES
#define crypto_dh_PUBLICKEYBYTES CRYPTO_PUBLICKEYBYTES
#endif
#ifndef crypto_dh_BYTES
#define crypto_dh_BYTES CRYPTO_BYTES
#endif
#endif

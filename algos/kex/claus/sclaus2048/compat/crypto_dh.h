/* NextSSL compat (not upstream code): SUPERCOP prototypes. */
#ifndef NS_DH
#define NS_DH
#include "../upstream/claus/api.h"
#define crypto_dh_PUBLICKEYBYTES CRYPTO_PUBLICKEYBYTES
#define crypto_dh_SECRETKEYBYTES CRYPTO_SECRETKEYBYTES
#define crypto_dh_BYTES CRYPTO_BYTES
extern "C" int crypto_dh_keypair(unsigned char *, unsigned char *);
extern "C" int crypto_dh(unsigned char *, const unsigned char *, const unsigned char *);
#endif

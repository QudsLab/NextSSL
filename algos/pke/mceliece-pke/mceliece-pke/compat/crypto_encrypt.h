/* NextSSL compat header (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_ENCRYPT
#define NS_COMPAT_ENCRYPT
#include "api.h"
int crypto_encrypt_keypair(unsigned char *,unsigned char *);
int crypto_encrypt(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *);
int crypto_encrypt_open(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *);
#ifndef crypto_encrypt_SECRETKEYBYTES
#define crypto_encrypt_SECRETKEYBYTES CRYPTO_SECRETKEYBYTES
#endif
#ifndef crypto_encrypt_PUBLICKEYBYTES
#define crypto_encrypt_PUBLICKEYBYTES CRYPTO_PUBLICKEYBYTES
#endif
#ifndef crypto_encrypt_BYTES
#define crypto_encrypt_BYTES CRYPTO_BYTES
#endif
#endif

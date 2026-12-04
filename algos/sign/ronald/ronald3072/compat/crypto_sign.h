/* NextSSL compat (not upstream code): the names SUPERCOP generates for this primitive. */
#ifndef NS_CRYPTO_SIGN
#define NS_CRYPTO_SIGN
#include "api.h"
#define crypto_sign_SECRETKEYBYTES CRYPTO_SECRETKEYBYTES
#define crypto_sign_PUBLICKEYBYTES CRYPTO_PUBLICKEYBYTES
#define crypto_sign_BYTES CRYPTO_BYTES
int crypto_sign_keypair(unsigned char *, unsigned char *);
int crypto_sign(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
int crypto_sign_open(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
#endif

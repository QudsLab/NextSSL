/* NextSSL compat (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_ENCRYPT
#define NS_COMPAT_ENCRYPT
#include "api.h"
int crypto_encrypt_keypair(unsigned char *, unsigned char *);
int crypto_encrypt(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
int crypto_encrypt_open(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
#endif

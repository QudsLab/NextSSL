/* NextSSL compat (not upstream code): the crypto_sign names for the package's pq_eaglesign5_ref_* functions. */
#ifndef NS_COMPAT_API
#define NS_COMPAT_API
#include <stddef.h>
#include <stdint.h>
#include "../upstream/ref/api.h"
#define CRYPTO_PUBLICKEYBYTES 3616
#define CRYPTO_SECRETKEYBYTES 1600
#define CRYPTO_BYTES 3488
int crypto_sign_keypair(unsigned char *, unsigned char *);
int crypto_sign(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
int crypto_sign_open(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
#endif

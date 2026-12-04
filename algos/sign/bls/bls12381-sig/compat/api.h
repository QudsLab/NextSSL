/* NextSSL compat (not upstream code): NIST-style names for the calls of nist.c. */
#ifndef NS_BLS_API
#define NS_BLS_API
#define CRYPTO_SECRETKEYBYTES 32
#define CRYPTO_PUBLICKEYBYTES 48
#define CRYPTO_BYTES 96
int crypto_sign_keypair(unsigned char *, unsigned char *);
int crypto_sign(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
int crypto_sign_open(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
#endif

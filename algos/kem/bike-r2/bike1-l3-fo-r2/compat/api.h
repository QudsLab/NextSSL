/* NextSSL compat (not upstream code): NIST names and the sizes of kem_bike.h. */
#ifndef NS_BIKE_API
#define NS_BIKE_API
#define CRYPTO_SECRETKEYBYTES 13236
#define CRYPTO_PUBLICKEYBYTES 6206
#define CRYPTO_CIPHERTEXTBYTES 6206
#define CRYPTO_BYTES 32
int crypto_kem_keypair(unsigned char *, unsigned char *);
int crypto_kem_enc(unsigned char *, unsigned char *, const unsigned char *);
int crypto_kem_dec(unsigned char *, const unsigned char *, const unsigned char *);
#endif

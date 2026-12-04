/* NextSSL compat header (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_KEM
#define NS_COMPAT_KEM
#include "api.h"
int crypto_kem_keypair(unsigned char *,unsigned char *);
int crypto_kem_enc(unsigned char *,unsigned char *,const unsigned char *);
int crypto_kem_dec(unsigned char *,const unsigned char *,const unsigned char *);
#ifndef crypto_kem_SECRETKEYBYTES
#define crypto_kem_SECRETKEYBYTES CRYPTO_SECRETKEYBYTES
#endif
#ifndef crypto_kem_PUBLICKEYBYTES
#define crypto_kem_PUBLICKEYBYTES CRYPTO_PUBLICKEYBYTES
#endif
#ifndef crypto_kem_CIPHERTEXTBYTES
#define crypto_kem_CIPHERTEXTBYTES CRYPTO_CIPHERTEXTBYTES
#endif
#ifndef crypto_kem_BYTES
#define crypto_kem_BYTES CRYPTO_BYTES
#endif
#endif

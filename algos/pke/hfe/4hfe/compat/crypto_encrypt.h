/* NextSSL compat (not upstream code): SUPERCOP prototypes with C linkage. */
#ifndef NS_ENC
#define NS_ENC
#include "api.h"
#ifdef __cplusplus
extern "C" {
#endif
int crypto_encrypt_keypair(unsigned char *, unsigned char *);
int crypto_encrypt(unsigned char *, unsigned long long *, const unsigned char *, const unsigned long long, const unsigned char *);
int crypto_encrypt_open(unsigned char *, unsigned long long *, const unsigned char *, const unsigned long long, const unsigned char *);
#ifdef __cplusplus
}
#endif
#endif

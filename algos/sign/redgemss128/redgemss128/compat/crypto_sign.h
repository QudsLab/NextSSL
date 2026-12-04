/* NextSSL compat header (not upstream code): SUPERCOP crypto_sign prototypes (C linkage, so C and C++ upstream files agree). */
#ifndef NS_COMPAT_SIGN
#define NS_COMPAT_SIGN
#include "api.h"
#ifdef __cplusplus
extern "C" {
#endif
int crypto_sign_keypair(unsigned char *, unsigned char *);
int crypto_sign(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
int crypto_sign_open(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
#ifdef __cplusplus
}
#endif
#endif

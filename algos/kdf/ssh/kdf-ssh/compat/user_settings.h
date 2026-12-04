/* NextSSL build configuration (not upstream) for wolfCrypt. */
#ifndef NS_USER_SETTINGS_H
#define NS_USER_SETTINGS_H
#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_ASN_TIME
#define NO_DEV_RANDOM
#define WC_NO_HASHDRBG
#define CUSTOM_RAND_GENERATE_BLOCK ns_rand_block
int ns_rand_block(unsigned char *out, unsigned int len);
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_MD4
#define NO_DES3
#define NO_ASN
#define NO_CERTS
#define NO_OLD_TLS
#define NO_PWDBASED
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define HAVE_HKDF
#define WOLFSSL_WOLFSSH
#define WOLFSSL_TLS13
#define NO_AES
#if defined(_MSC_VER)
/* cl.exe: stdlib.h already defines the min/max macros wolfSSL would define as functions. */
#include <stdlib.h>
#define WOLFSSL_HAVE_MIN
#define WOLFSSL_HAVE_MAX
#endif
#endif

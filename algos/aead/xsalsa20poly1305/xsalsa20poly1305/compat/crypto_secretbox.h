/* NextSSL compat header (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_SECRETBOX
#define NS_COMPAT_SECRETBOX
#include "api.h"
int crypto_secretbox(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
int crypto_secretbox_open(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#ifndef crypto_secretbox_KEYBYTES
#define crypto_secretbox_KEYBYTES CRYPTO_KEYBYTES
#endif
#ifndef crypto_secretbox_NONCEBYTES
#define crypto_secretbox_NONCEBYTES CRYPTO_NONCEBYTES
#endif
#ifndef crypto_secretbox_ZEROBYTES
#define crypto_secretbox_ZEROBYTES CRYPTO_ZEROBYTES
#endif
#ifndef crypto_secretbox_BOXZEROBYTES
#define crypto_secretbox_BOXZEROBYTES CRYPTO_BOXZEROBYTES
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif
/* NextSSL compat header (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_STREAM
#define NS_COMPAT_STREAM
#include "api.h"
/* the namespace and size macros of SUPERCOP's generated header */
#define CRYPTO_NAMESPACE(x) CRYPTO_##x
#define crypto_stream_KEYBYTES CRYPTO_KEYBYTES
#define crypto_stream_NONCEBYTES CRYPTO_NONCEBYTES
int crypto_stream(unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
int crypto_stream_xor(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#endif

#ifdef __cplusplus
}
#endif

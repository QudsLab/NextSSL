/* NextSSL compat header (not upstream code). With NS_SUP_NAME defined (support wrapper unit) it maps crypto_stream onto that SUPERCOP lib. */
#ifdef NS_SUP_NAME
#define crypto_stream NS_SUP_NAME
#define crypto_stream_xor NS_SUP_PFX(xor)
#define crypto_stream_xor NS_SUP_PFX(xor)
#define crypto_stream_beforenm NS_SUP_PFX(beforenm)
#define crypto_stream_afternm NS_SUP_PFX(afternm)
#define crypto_stream_xor_afternm NS_SUP_PFX(xor_afternm)
#define crypto_stream_KEYBYTES NS_SUP_PFX(KEYBYTES)
#define crypto_stream_NONCEBYTES NS_SUP_PFX(NONCEBYTES)
#define crypto_stream_BEFORENMBYTES NS_SUP_PFX(BEFORENMBYTES)
int crypto_stream(unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
int crypto_stream_xor(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#else
/* NextSSL compat header (not upstream code): SUPERCOP prototypes. */
#ifndef NS_COMPAT_STREAM
#define NS_COMPAT_STREAM
#include "api.h"
int crypto_stream(unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
int crypto_stream_xor(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#endif
#endif

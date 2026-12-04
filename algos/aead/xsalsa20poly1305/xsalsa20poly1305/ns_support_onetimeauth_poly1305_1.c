/* NextSSL wrapper (not upstream code): compiles the verbatim SUPERCOP onetimeauth/poly1305 code (verify.c) under the name crypto_onetimeauth_poly1305. */
#define NS_SUP_NAME crypto_onetimeauth_poly1305
#define NS_SUP_PFX(x) crypto_onetimeauth_poly1305_##x
#include "crypto_onetimeauth_poly1305.h"
#include "upstream/support/onetimeauth_poly1305/verify.c"

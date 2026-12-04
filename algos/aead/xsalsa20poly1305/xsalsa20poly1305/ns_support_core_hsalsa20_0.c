/* NextSSL wrapper (not upstream code): compiles the verbatim SUPERCOP core/hsalsa20 code (core.c) under the name crypto_core_hsalsa20. */
#define NS_SUP_NAME crypto_core_hsalsa20
#define NS_SUP_PFX(x) crypto_core_hsalsa20_##x
#include "crypto_core_hsalsa20.h"
#include "upstream/support/core_hsalsa20/core.c"

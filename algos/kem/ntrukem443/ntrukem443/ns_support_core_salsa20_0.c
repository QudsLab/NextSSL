/* NextSSL wrapper (not upstream code): compiles the verbatim SUPERCOP core/salsa20 code (core.c) under the name crypto_core_salsa20. */
#define NS_SUP_NAME crypto_core_salsa20
#define NS_SUP_PFX(x) crypto_core_salsa20_##x
#include "crypto_core_salsa20.h"
#include "upstream/support/core_salsa20/core.c"

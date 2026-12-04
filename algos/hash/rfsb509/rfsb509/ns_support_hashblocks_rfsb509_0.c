/* NextSSL wrapper (not upstream code): compiles the verbatim SUPERCOP hashblocks/rfsb509 code (compress.c) under the name crypto_hashblocks_rfsb509. */
#define NS_SUP_NAME crypto_hashblocks_rfsb509
#define NS_SUP_PFX(x) crypto_hashblocks_rfsb509_##x
#include "crypto_hashblocks_rfsb509.h"
#include "upstream/support/hashblocks_rfsb509/compress.c"

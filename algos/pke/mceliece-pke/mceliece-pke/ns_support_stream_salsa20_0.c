/* NextSSL wrapper (not upstream code): compiles the verbatim SUPERCOP stream/salsa20 code (stream.c) under the name crypto_stream_salsa20. */
#define NS_SUP_NAME crypto_stream_salsa20
#define NS_SUP_PFX(x) crypto_stream_salsa20_##x
#include "crypto_stream_salsa20.h"
#include "upstream/support/stream_salsa20/stream.c"

/* NextSSL wrapper (not upstream code): compiles the verbatim SUPERCOP stream/xsalsa20 code (stream.c) under the name crypto_stream_xsalsa20. */
#define NS_SUP_NAME crypto_stream_xsalsa20
#define NS_SUP_PFX(x) crypto_stream_xsalsa20_##x
#include "crypto_stream_xsalsa20.h"
#include "upstream/support/stream_xsalsa20/stream.c"

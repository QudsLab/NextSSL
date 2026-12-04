/* NextSSL wrapper (not upstream code): SUPERCOP passes CRYPTO_NAMESPACE on the command line. */
#ifndef CRYPTO_NAMESPACE
#define CRYPTO_NAMESPACE(x) x
#endif
#include "../upstream/chacha12/chacha.c"

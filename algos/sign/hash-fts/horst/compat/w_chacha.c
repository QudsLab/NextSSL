/* NextSSL wrapper (not upstream code): SUPERCOP passes CRYPTO_NAMESPACE on the command line. */
#ifndef CRYPTO_NAMESPACE
#define CRYPTO_NAMESPACE(x) nextssl__horst__##x
#endif
#include "../upstream/chacha12/chacha.c"

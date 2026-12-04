/* NextSSL compat header (not upstream code): SUPERCOP builds define CRYPTO_NAMESPACE(x) per cipher; the upstream symbols get the nextssl__tpypy__ prefix here, the shim symbols through build.rs. */
#ifndef NS_PRE_H
#define NS_PRE_H
#include <string.h>
#include <stdlib.h>
#if defined(_MSC_VER) && !defined(__clang__)
#define __attribute__(x)
#endif
#define CRYPTO_NAMESPACE(x) nextssl__tpypy__##x
#endif

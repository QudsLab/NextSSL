/* NextSSL compat header (not upstream code): SUPERCOP builds define CRYPTO_NAMESPACE(x) per cipher; the upstream symbols get the nextssl__hermes8_128__ prefix here, the shim symbols through build.rs. */
#ifndef NS_PRE_H
#define NS_PRE_H
#if defined(_MSC_VER) && !defined(__clang__)
#define __attribute__(x)
#endif
#define CRYPTO_NAMESPACE(x) nextssl__hermes8_128__##x
#include <stdio.h>
#define gets(s) ((s)[0] = 0, (char *)0)
/* hermes.c prints the key, IV and cipher state from ECRYPT_keysetup/ivsetup, Hermes8_init and Hermes8_stream to
 * stdout and to FILE *op, which only its test main() opens (NULL here: SIGSEGV). Secret material must not be
 * printed; no cipher value depends on the output, so every print is dropped. */
#define printf(...) ((void)0)
#define fprintf(...) ((void)0)
#endif

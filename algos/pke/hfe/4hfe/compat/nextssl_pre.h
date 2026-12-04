/* NextSSL compat (not upstream code), force-included. The C++ reference code draws every random value from the C library
 * rand(): it is renamed to nextssl_crand(), which reads the caller's entropy (compat/ns_crand.c). */
#ifndef NS_PRE_MQ
#define NS_PRE_MQ
#ifdef __cplusplus
#include <cstdio>
#include <cstdlib>
#include <stdlib.h>
#include <cstring>
#define nextssl_crand nextssl__4hfe__nextssl_crand
extern "C" int nextssl_crand(void);
#define rand nextssl_crand
/* the *-test.cpp files hold the signing functions next to their own main() */
#define main ns_upstream_main
/* SUPERCOP's namespace macro: symbols are renamed by the build anyway */
#define CRYPTO_NAMESPACE(x) x
/* upstream.patches renames the x86-64 assembly macro div31_r of conversion.h; this is the same division in C */
#define div31_r(x, rr) do { unsigned long long ns_x = (x); (x) = ns_x / 31; (rr) = ns_x % 31; } while (0);
#endif
#endif

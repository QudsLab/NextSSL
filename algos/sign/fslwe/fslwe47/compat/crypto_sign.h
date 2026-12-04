/* NextSSL compat header (not upstream code): SUPERCOP crypto_sign prototypes (C linkage, so C and C++ upstream files agree). */
#ifndef NS_COMPAT_SIGN
#define NS_COMPAT_SIGN
#include "api.h"
#ifdef __cplusplus
extern "C" {
#endif
int crypto_sign_keypair(unsigned char *, unsigned char *);
int crypto_sign(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
int crypto_sign_open(unsigned char *, unsigned long long *, const unsigned char *, unsigned long long, const unsigned char *);
#ifdef __cplusplus
}
#endif
#endif
/* POSIX random() (aux.cpp uses it) does not exist on Windows; the shim provides ns_random_win() from the caller's entropy source.
 * An overload (not a macro), so NTL's own random(x, n) stays usable. Outside the include guard on purpose. */
#ifdef _WIN32
#ifdef __cplusplus
extern "C" long ns_random_win(void);
/* The body is defined only once the symbol-rename macros exist (ns_random_win is then a macro), so it calls the prefixed shim function;
 * before that (probe pass, force-include ahead of the rename header) it is only declared. */
#if defined(ns_random_win)
#ifndef NS_RANDOM_DEFINED
#define NS_RANDOM_DEFINED
static inline long random(void) { return ns_random_win(); }
#endif
#else
static long random(void);
#endif
#endif
#endif

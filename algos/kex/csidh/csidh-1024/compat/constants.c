/* NextSSL wrapper (not upstream code): constants.h declares `primes` extern, but the upstream file defines it `static`, which
 * GCC and Clang reject. The upstream file has no other `static`, so the keyword is dropped while it is included. */
#include <params.h>
#define static
#include "../upstream/params/constants.c"

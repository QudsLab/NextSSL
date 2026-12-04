/* NextSSL compat header (not upstream code): upstream includes "NIST/rng.h" (NIST submission RNG header, not imported).
 * The only RNG call the scheme makes is randombytes(), declared in compat/rng.h and supplied by shim.c. */
#include "../rng.h"

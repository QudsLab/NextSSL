/* NextSSL wrapper (not upstream code): the seed expander of rng.c is part of the scheme; its randombytes is renamed,
 * randombytes is the caller's entropy (shim.cpp). */
#define randombytes ns_unused_randombytes
#include "../upstream/lib/rng/rng.c"

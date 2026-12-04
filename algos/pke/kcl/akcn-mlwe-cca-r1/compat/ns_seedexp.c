/* NextSSL compat (not upstream code): the seed expander of the package rng.c. Its DRBG entry points are renamed away;
 * randombytes() stays the caller's entropy (shim.c). */
#define randombytes ns_unused_drbg_randombytes
#define randombytes_init ns_unused_drbg_randombytes_init
#include "../upstream/rng.c"

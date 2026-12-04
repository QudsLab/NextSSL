/* NextSSL wrapper (not upstream code): compiles the verbatim NIST rng.c for its seedexpander_init/seedexpander only.
 * Its randombytes and randombytes_init (an AES-CTR DRBG) are renamed to unused names here; randombytes comes from shim.c. */
#define randombytes ns_nist_rng_randombytes_unused
#define randombytes_init ns_nist_rng_randombytes_init_unused
#include "../upstream/ref/rng.c"

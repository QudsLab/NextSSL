/* NextSSL compat (not upstream): compiles the verbatim NIST rng.c with its KAT DRBG entry points renamed, so
 * that `randombytes` (called by the HQC sources) is defined only by shim.c and draws from the caller's
 * EntropySource. seedexpander*, AES256_ECB and AES256_CTR_DRBG_Update are used unchanged. */
#include "../upstream/lib/rng/rng.h"
#undef randombytes
#undef randombytes_init
#define randombytes nextssl_hqc_kat_drbg_randombytes
#define randombytes_init nextssl_hqc_kat_drbg_randombytes_init
#include "../upstream/lib/rng/rng.c"

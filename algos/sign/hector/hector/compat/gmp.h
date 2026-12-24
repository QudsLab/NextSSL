/* NextSSL compat (not upstream code): the GMP calls of hector are served by GNU mini-gmp. */
#include "mini-gmp.h"
#include <stddef.h>
/* unused static inline helpers of mpfq call these; mini-gmp has no mpn_random (never referenced, never linked) */
void mpn_random(mp_limb_t *, long);
void mpn_random2(mp_limb_t *, long);
#define mpz_realloc(r, n) mpz_realloc2((r), (mp_bitcnt_t)(n) * sizeof(mp_limb_t) * 8)

/* NextSSL compat header (NOT upstream code, not crypto), force-included before every source of this crate.
 * mpfq's generated GF(2^n) code keeps field elements in arrays of `unsigned long` / GMP `mp_limb_t` and requires them to be
 * 64 bits (it #errors unless GMP_LIMB_BITS == 64). That holds on LP64 only: `long` is 32 bits on Windows (LLP64) and wasm32,
 * where it would halve the elements and break the shifts. mpfq has no configuration macro for the word type, so
 * upstream.patches name this typedef instead of `unsigned long` / `mp_limb_t` / GMP_LIMB_BITS (reasons are in that file).
 * ns_mpfq_word is GMP's own limb where that is 64 bits (identical pointer type for the mpn_* calls), else unsigned long long. */
#ifndef NS_COMPAT_MPFQ_H
#define NS_COMPAT_MPFQ_H
#include <gmp.h>
#if GMP_LIMB_BITS == 64
typedef mp_limb_t ns_mpfq_word;
#else
typedef unsigned long long ns_mpfq_word;
#endif
#define NS_MPFQ_LIMB_BITS 64
#endif

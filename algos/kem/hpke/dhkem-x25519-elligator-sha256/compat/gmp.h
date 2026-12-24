/* NextSSL compat (not upstream code): the GMP mpn_sec_* functions crypto_elligator.c calls, which GNU mini-gmp
 * does not have. Implemented in gmp_sec.c on mini-gmp. Unlike GMP's, they are NOT constant time. */
#ifndef NS_COMPAT_GMP
#define NS_COMPAT_GMP
#include <limits.h>
#include <stddef.h>
#include "mini-gmp.h"
#if ULONG_MAX == 0xffffffffUL
#define GMP_NUMB_BITS 32
#else
#define GMP_NUMB_BITS 64
#endif
mp_size_t mpn_sec_powm_itch(mp_size_t bn, mp_bitcnt_t enb, mp_size_t n);
mp_size_t mpn_sec_sqr_itch(mp_size_t an);
mp_size_t mpn_sec_mul_itch(mp_size_t an, mp_size_t bn);
mp_size_t mpn_sec_div_r_itch(mp_size_t nn, mp_size_t dn);
mp_size_t mpn_sec_add_1_itch(mp_size_t n);
mp_size_t mpn_sec_sub_1_itch(mp_size_t n);
void mpn_sec_powm(mp_limb_t *rp, const mp_limb_t *bp, mp_size_t bn, const mp_limb_t *ep, mp_bitcnt_t enb,
                  const mp_limb_t *mp, mp_size_t n, mp_limb_t *tp);
void mpn_sec_sqr(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t an, mp_limb_t *tp);
void mpn_sec_mul(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t an, const mp_limb_t *bp, mp_size_t bn, mp_limb_t *tp);
void mpn_sec_div_r(mp_limb_t *np, mp_size_t nn, const mp_limb_t *dp, mp_size_t dn, mp_limb_t *tp);
mp_limb_t mpn_sec_add_1(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t n, mp_limb_t b, mp_limb_t *tp);
mp_limb_t mpn_sec_sub_1(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t n, mp_limb_t b, mp_limb_t *tp);
void mpn_cnd_swap(mp_limb_t cnd, volatile mp_limb_t *ap, volatile mp_limb_t *bp, mp_size_t n);
#endif

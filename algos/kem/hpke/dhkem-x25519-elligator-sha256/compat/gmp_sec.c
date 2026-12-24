/* NextSSL compat (not upstream code): see gmp.h. Thin wrappers over GNU mini-gmp; variable time. */
#include "gmp.h"

mp_size_t mpn_sec_powm_itch(mp_size_t bn, mp_bitcnt_t enb, mp_size_t n) { (void)bn; (void)enb; (void)n; return 1; }
mp_size_t mpn_sec_sqr_itch(mp_size_t an) { (void)an; return 1; }
mp_size_t mpn_sec_mul_itch(mp_size_t an, mp_size_t bn) { (void)an; (void)bn; return 1; }
mp_size_t mpn_sec_div_r_itch(mp_size_t nn, mp_size_t dn) { (void)nn; (void)dn; return 1; }
mp_size_t mpn_sec_add_1_itch(mp_size_t n) { (void)n; return 1; }
mp_size_t mpn_sec_sub_1_itch(mp_size_t n) { (void)n; return 1; }

/* Writes x (0 <= x < 2^(n limbs)) into rp[0..n), zero padded. */
static void store(mp_limb_t *rp, mp_size_t n, const mpz_t x) {
    mp_size_t i;
    for (i = 0; i < n; i++)
        rp[i] = mpz_getlimbn(x, i);
}

void mpn_sec_powm(mp_limb_t *rp, const mp_limb_t *bp, mp_size_t bn, const mp_limb_t *ep, mp_bitcnt_t enb,
                  const mp_limb_t *mp, mp_size_t n, mp_limb_t *tp) {
    mpz_t b, e, m, r;
    mp_size_t en = (mp_size_t)((enb + GMP_NUMB_BITS - 1) / GMP_NUMB_BITS);
    (void)tp;
    mpz_roinit_n(b, bp, bn);
    mpz_roinit_n(e, ep, en);
    mpz_roinit_n(m, mp, n);
    mpz_init(r);
    mpz_powm(r, b, e, m);
    store(rp, n, r);
    mpz_clear(r);
}

void mpn_sec_sqr(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t an, mp_limb_t *tp) {
    (void)tp;
    mpn_sqr(rp, ap, an);
}

void mpn_sec_mul(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t an, const mp_limb_t *bp, mp_size_t bn, mp_limb_t *tp) {
    (void)tp;
    mpn_mul(rp, ap, an, bp, bn);
}

/* np mod dp is left in np[0..dn); GMP leaves the higher limbs undefined, they are cleared here. */
void mpn_sec_div_r(mp_limb_t *np, mp_size_t nn, const mp_limb_t *dp, mp_size_t dn, mp_limb_t *tp) {
    mpz_t n, d, r;
    (void)tp;
    mpz_roinit_n(n, np, nn);
    mpz_roinit_n(d, dp, dn);
    mpz_init(r);
    mpz_tdiv_r(r, n, d);
    store(np, nn, r);
    mpz_clear(r);
}

mp_limb_t mpn_sec_add_1(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t n, mp_limb_t b, mp_limb_t *tp) {
    (void)tp;
    return mpn_add_1(rp, ap, n, b);
}

mp_limb_t mpn_sec_sub_1(mp_limb_t *rp, const mp_limb_t *ap, mp_size_t n, mp_limb_t b, mp_limb_t *tp) {
    (void)tp;
    return mpn_sub_1(rp, ap, n, b);
}

void mpn_cnd_swap(mp_limb_t cnd, volatile mp_limb_t *ap, volatile mp_limb_t *bp, mp_size_t n) {
    mp_limb_t mask = (mp_limb_t)0 - (mp_limb_t)(cnd != 0);
    mp_size_t i;
    for (i = 0; i < n; i++) {
        mp_limb_t a = ap[i], b = bp[i], x = (a ^ b) & mask;
        ap[i] = a ^ x;
        bp[i] = b ^ x;
    }
}

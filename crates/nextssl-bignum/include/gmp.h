/* NextSSL compat layer, routes to libtommath.
 *
 * This is NOT GNU MP. It is a small, NextSSL-owned <gmp.h> whose functions are implemented in glue/ns_gmp.c by
 * calling libtommath (public domain, upstream/). No bignum arithmetic is written here.
 *
 * Every exported symbol is prefixed `nextssl_gmp_` (CLAUDE.md rule 8); the GMP names below are macros that map to
 * them, exactly like real gmp.h maps mpz_add to __gmpz_add. Consumer sources compile unchanged.
 *
 * mpz_t layout: opaque. Code that touches _mp_d/_mp_size/_mp_alloc, mpf_*, gmp_randstate_t, gmpxx.h, mpq_* or
 * mpn_* limb arithmetic is NOT covered (see bignum_needs.csv, status not-covered).
 * Errors: GMP functions return void; here an allocation failure, division by zero or an out-of-range argument
 * prints a message to stderr and calls abort() (no silent behaviour, CLAUDE.md rule 5).
 */
#ifndef NEXTSSL_BIGNUM_GMP_H
#define NEXTSSL_BIGNUM_GMP_H

#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* limb type: same width real GMP uses on the target (64-bit on LP64 and Win64, 32-bit elsewhere, e.g. wasm32) */
#if defined(_WIN64)
#define GMP_LIMB_BITS 64
typedef unsigned long long mp_limb_t;
typedef long long mp_limb_signed_t;
#elif defined(__LP64__) || defined(_LP64)
#define GMP_LIMB_BITS 64
typedef unsigned long mp_limb_t;
typedef long mp_limb_signed_t;
#else
#define GMP_LIMB_BITS 32
typedef unsigned long mp_limb_t;
typedef long mp_limb_signed_t;
#endif
#define GMP_NAIL_BITS 0
#define GMP_NUMB_BITS GMP_LIMB_BITS
#define GMP_NUMB_MASK (~(mp_limb_t)0)
#define GMP_NUMB_MAX GMP_NUMB_MASK
#define GMP_NAIL_MASK 0

typedef long mp_size_t;
typedef long mp_exp_t;
typedef unsigned long mp_bitcnt_t;
typedef mp_limb_t *mp_ptr;
typedef const mp_limb_t *mp_srcptr;

/* Same size/alignment as libtommath's mp_int ({int,int,int,pointer}); checked by a static assert in glue/ns_gmp.c.
 * Members are private on purpose; there is no _mp_d. */
typedef struct {
    int _ns_used;
    int _ns_alloc;
    int _ns_sign;
    void *_ns_dp;
} __nextssl_mpz_struct;
typedef __nextssl_mpz_struct mpz_t[1];
typedef __nextssl_mpz_struct *mpz_ptr;
typedef const __nextssl_mpz_struct *mpz_srcptr;

/* ---- mpz: init / clear / set ---- */
void nextssl_gmp_mpz_init(mpz_ptr);
void nextssl_gmp_mpz_init2(mpz_ptr, mp_bitcnt_t);
void nextssl_gmp_mpz_clear(mpz_ptr);
void nextssl_gmp_mpz_inits(mpz_ptr, ...);  /* NULL terminated */
void nextssl_gmp_mpz_clears(mpz_ptr, ...); /* NULL terminated */
void nextssl_gmp_mpz_init_set(mpz_ptr, mpz_srcptr);
void nextssl_gmp_mpz_init_set_ui(mpz_ptr, unsigned long);
int nextssl_gmp_mpz_init_set_str(mpz_ptr, const char *, int);
void nextssl_gmp_mpz_set(mpz_ptr, mpz_srcptr);
void nextssl_gmp_mpz_set_ui(mpz_ptr, unsigned long);
int nextssl_gmp_mpz_set_str(mpz_ptr, const char *, int);
void nextssl_gmp_mpz_swap(mpz_ptr, mpz_ptr);

/* ---- mpz: arithmetic ---- */
void nextssl_gmp_mpz_add(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_add_ui(mpz_ptr, mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_sub(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_sub_ui(mpz_ptr, mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_mul(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_mul_ui(mpz_ptr, mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_mul_si(mpz_ptr, mpz_srcptr, long);
void nextssl_gmp_mpz_mul_2exp(mpz_ptr, mpz_srcptr, mp_bitcnt_t);
void nextssl_gmp_mpz_addmul_ui(mpz_ptr, mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_neg(mpz_ptr, mpz_srcptr);
void nextssl_gmp_mpz_pow_ui(mpz_ptr, mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_ui_pow_ui(mpz_ptr, unsigned long, unsigned long);
void nextssl_gmp_mpz_powm(mpz_ptr, mpz_srcptr, mpz_srcptr, mpz_srcptr);
int nextssl_gmp_mpz_invert(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_sqrt(mpz_ptr, mpz_srcptr);
int nextssl_gmp_mpz_perfect_square_p(mpz_srcptr);
void nextssl_gmp_mpz_nextprime(mpz_ptr, mpz_srcptr);
/* Returns 0 (composite) or 1 (probably prime) ONLY; real GMP also returns 2 (definitely prime), which is not
 * reproduced. Routed to libtommath's probable-prime test with `reps` rounds (reps <= 0: libtommath default).
 * Safe for callers that test `> 0` / truthiness; code comparing against 2 is not covered. */
int nextssl_gmp_mpz_probab_prime_p(mpz_srcptr, int);

/* ---- mpz: division ---- */
void nextssl_gmp_mpz_mod(mpz_ptr, mpz_srcptr, mpz_srcptr);
unsigned long nextssl_gmp_mpz_mod_ui(mpz_ptr, mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_divexact(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_divexact_ui(mpz_ptr, mpz_srcptr, unsigned long);
int nextssl_gmp_mpz_divisible_ui_p(mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_fdiv_qr(mpz_ptr, mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_fdiv_r(mpz_ptr, mpz_srcptr, mpz_srcptr);
unsigned long nextssl_gmp_mpz_fdiv_q_ui(mpz_ptr, mpz_srcptr, unsigned long);
unsigned long nextssl_gmp_mpz_fdiv_ui(mpz_srcptr, unsigned long);
unsigned long nextssl_gmp_mpz_cdiv_q_ui(mpz_ptr, mpz_srcptr, unsigned long);
void nextssl_gmp_mpz_tdiv_r(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_fdiv_q_2exp(mpz_ptr, mpz_srcptr, mp_bitcnt_t);
void nextssl_gmp_mpz_fdiv_r_2exp(mpz_ptr, mpz_srcptr, mp_bitcnt_t);
void nextssl_gmp_mpz_cdiv_q_2exp(mpz_ptr, mpz_srcptr, mp_bitcnt_t);
void nextssl_gmp_mpz_tdiv_q_2exp(mpz_ptr, mpz_srcptr, mp_bitcnt_t);
void nextssl_gmp_mpz_tdiv_r_2exp(mpz_ptr, mpz_srcptr, mp_bitcnt_t);

/* ---- mpz: compare / inspect ---- */
int nextssl_gmp_mpz_cmp(mpz_srcptr, mpz_srcptr);
int nextssl_gmp_mpz_cmp_ui(mpz_srcptr, unsigned long);
int nextssl_gmp_mpz_sgn(mpz_srcptr);
int nextssl_gmp_mpz_odd_p(mpz_srcptr);
int nextssl_gmp_mpz_even_p(mpz_srcptr);
size_t nextssl_gmp_mpz_sizeinbase(mpz_srcptr, int);
unsigned long nextssl_gmp_mpz_get_ui(mpz_srcptr);
long nextssl_gmp_mpz_get_si(mpz_srcptr);
mp_limb_t nextssl_gmp_mpz_getlimbn(mpz_srcptr, mp_size_t);

/* ---- mpz: bits ---- */
void nextssl_gmp_mpz_and(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_xor(mpz_ptr, mpz_srcptr, mpz_srcptr);
void nextssl_gmp_mpz_com(mpz_ptr, mpz_srcptr);
void nextssl_gmp_mpz_setbit(mpz_ptr, mp_bitcnt_t);
void nextssl_gmp_mpz_clrbit(mpz_ptr, mp_bitcnt_t);
int nextssl_gmp_mpz_tstbit(mpz_srcptr, mp_bitcnt_t);
mp_bitcnt_t nextssl_gmp_mpz_popcount(mpz_srcptr);
mp_bitcnt_t nextssl_gmp_mpz_scan1(mpz_srcptr, mp_bitcnt_t);

/* ---- mpz: import / export / output ---- */
void nextssl_gmp_mpz_import(mpz_ptr, size_t, int, size_t, int, size_t, const void *);
void *nextssl_gmp_mpz_export(void *, size_t *, int, size_t, int, size_t, mpz_srcptr);
size_t nextssl_gmp_mpz_out_str(FILE *, int, mpz_srcptr);

/* ---- mpn: compare, string conversion, random fill ---- */
/* mpn_random / mpn_random2: n limbs filled uniformly from the nextssl_bignum_rand_set entropy hook (most significant
 * limb forced non-zero, as GMP). Fails closed (message + abort) if no source works. GMP's Mersenne-twister stream is
 * NOT reproduced, and mpn_random2's long-run bit pattern is NOT reproduced (uniform instead): a consumer KAT that
 * depends on that stream may differ. */
void nextssl_gmp_mpn_random(mp_ptr, mp_size_t);
void nextssl_gmp_mpn_random2(mp_ptr, mp_size_t);
int nextssl_gmp_mpn_cmp(mp_srcptr, mp_srcptr, mp_size_t);
size_t nextssl_gmp_mpn_get_str(unsigned char *, int, mp_ptr, mp_size_t);
mp_size_t nextssl_gmp_mpn_set_str(mp_ptr, const unsigned char *, size_t, int);

#define mpz_init nextssl_gmp_mpz_init
#define mpz_init2 nextssl_gmp_mpz_init2
#define mpz_clear nextssl_gmp_mpz_clear
#define mpz_inits nextssl_gmp_mpz_inits
#define mpz_clears nextssl_gmp_mpz_clears
#define mpz_init_set nextssl_gmp_mpz_init_set
#define mpz_init_set_ui nextssl_gmp_mpz_init_set_ui
#define mpz_init_set_str nextssl_gmp_mpz_init_set_str
#define mpz_set nextssl_gmp_mpz_set
#define mpz_set_ui nextssl_gmp_mpz_set_ui
#define mpz_set_str nextssl_gmp_mpz_set_str
#define mpz_swap nextssl_gmp_mpz_swap
#define mpz_add nextssl_gmp_mpz_add
#define mpz_add_ui nextssl_gmp_mpz_add_ui
#define mpz_sub nextssl_gmp_mpz_sub
#define mpz_sub_ui nextssl_gmp_mpz_sub_ui
#define mpz_mul nextssl_gmp_mpz_mul
#define mpz_mul_ui nextssl_gmp_mpz_mul_ui
#define mpz_mul_si nextssl_gmp_mpz_mul_si
#define mpz_mul_2exp nextssl_gmp_mpz_mul_2exp
#define mpz_addmul_ui nextssl_gmp_mpz_addmul_ui
#define mpz_neg nextssl_gmp_mpz_neg
#define mpz_pow_ui nextssl_gmp_mpz_pow_ui
#define mpz_ui_pow_ui nextssl_gmp_mpz_ui_pow_ui
#define mpz_powm nextssl_gmp_mpz_powm
#define mpz_invert nextssl_gmp_mpz_invert
#define mpz_sqrt nextssl_gmp_mpz_sqrt
#define mpz_perfect_square_p nextssl_gmp_mpz_perfect_square_p
#define mpz_nextprime nextssl_gmp_mpz_nextprime
#define mpz_probab_prime_p nextssl_gmp_mpz_probab_prime_p
#define mpz_mod nextssl_gmp_mpz_mod
#define mpz_mod_ui nextssl_gmp_mpz_mod_ui
#define mpz_divexact nextssl_gmp_mpz_divexact
#define mpz_divexact_ui nextssl_gmp_mpz_divexact_ui
#define mpz_divisible_ui_p nextssl_gmp_mpz_divisible_ui_p
#define mpz_fdiv_qr nextssl_gmp_mpz_fdiv_qr
#define mpz_fdiv_r nextssl_gmp_mpz_fdiv_r
#define mpz_fdiv_q_ui nextssl_gmp_mpz_fdiv_q_ui
#define mpz_fdiv_ui nextssl_gmp_mpz_fdiv_ui
#define mpz_cdiv_q_ui nextssl_gmp_mpz_cdiv_q_ui
#define mpz_tdiv_r nextssl_gmp_mpz_tdiv_r
#define mpz_fdiv_q_2exp nextssl_gmp_mpz_fdiv_q_2exp
#define mpz_fdiv_r_2exp nextssl_gmp_mpz_fdiv_r_2exp
#define mpz_cdiv_q_2exp nextssl_gmp_mpz_cdiv_q_2exp
#define mpz_tdiv_q_2exp nextssl_gmp_mpz_tdiv_q_2exp
#define mpz_tdiv_r_2exp nextssl_gmp_mpz_tdiv_r_2exp
#define mpz_cmp nextssl_gmp_mpz_cmp
#define mpz_cmp_ui nextssl_gmp_mpz_cmp_ui
#define mpz_sgn nextssl_gmp_mpz_sgn
#define mpz_odd_p nextssl_gmp_mpz_odd_p
#define mpz_even_p nextssl_gmp_mpz_even_p
#define mpz_sizeinbase nextssl_gmp_mpz_sizeinbase
#define mpz_get_ui nextssl_gmp_mpz_get_ui
#define mpz_get_si nextssl_gmp_mpz_get_si
#define mpz_getlimbn nextssl_gmp_mpz_getlimbn
#define mpz_and nextssl_gmp_mpz_and
#define mpz_xor nextssl_gmp_mpz_xor
#define mpz_com nextssl_gmp_mpz_com
#define mpz_setbit nextssl_gmp_mpz_setbit
#define mpz_clrbit nextssl_gmp_mpz_clrbit
#define mpz_tstbit nextssl_gmp_mpz_tstbit
#define mpz_popcount nextssl_gmp_mpz_popcount
#define mpz_scan1 nextssl_gmp_mpz_scan1
#define mpz_import nextssl_gmp_mpz_import
#define mpz_export nextssl_gmp_mpz_export
#define mpz_out_str nextssl_gmp_mpz_out_str
#define mpn_random nextssl_gmp_mpn_random
#define mpn_random2 nextssl_gmp_mpn_random2
#define mpn_cmp nextssl_gmp_mpn_cmp
#define mpn_get_str nextssl_gmp_mpn_get_str
#define mpn_set_str nextssl_gmp_mpn_set_str

#ifdef __cplusplus
}
#endif
#endif /* NEXTSSL_BIGNUM_GMP_H */

/* NextSSL compat layer, routes to libtommath.
 *
 * Implements the <gmp.h> subset declared in include/gmp.h. Every function converts its arguments to libtommath
 * calls (mp_add, mp_div, mp_exptmod, mp_pack, ...). Only the sign/rounding adjustments that GMP defines for its
 * division and two's-complement bit functions are written here; they are expressed with libtommath add/sub/exch.
 * Not covered here (see bignum_needs.csv): mpf_*, mpq_*, gmp_randstate_t/mpz_urandomb, mpz_probab_prime_p,
 * mpn limb arithmetic, gmp_printf, gmpxx.h, and any code reading the internals of mpz_t.
 */
#include "nextssl_ltm_rename.h"

#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tommath.h"
#include "tommath_private.h"

#include "../include/gmp.h"

/* mpz_t must have the exact layout of mp_int (it is only ever accessed through mp_int*). */
typedef char ns_gmp_chk_size[(sizeof(mp_int) == sizeof(__nextssl_mpz_struct)) ? 1 : -1];
typedef char ns_gmp_chk_dp[(offsetof(mp_int, dp) == offsetof(__nextssl_mpz_struct, _ns_dp)) ? 1 : -1];
typedef char ns_gmp_chk_used[(offsetof(mp_int, used) == offsetof(__nextssl_mpz_struct, _ns_used)) ? 1 : -1];

#define Z(p) ((mp_int *)(p))
#define ZC(p) ((const mp_int *)(p))
#define CK(x) ck_((x), #x)

enum { TD = 0, FD = 1, CD = 2 }; /* truncate / floor / ceiling */

static void die_(const char *what)
{
    fprintf(stderr, "nextssl-bignum (gmp layer): %s\n", what);
    abort();
}

static void ck_(mp_err e, const char *what)
{
    if (e != MP_OKAY) {
        fprintf(stderr, "nextssl-bignum (gmp layer): %s failed: %s\n", what, mp_error_to_string(e));
        abort();
    }
}

static int int_arg(mp_bitcnt_t b, const char *what)
{
    if (b > (mp_bitcnt_t)INT_MAX) {
        die_(what);
    }
    return (int)b;
}

/* ---- truncating / flooring / ceiling division on top of mp_div (which truncates) ---- */
static void divqr(mp_int *Q, mp_int *R, const mp_int *n, const mp_int *d, int mode)
{
    mp_int q, r;
    if (mp_iszero(d)) {
        die_("division by zero");
    }
    CK(mp_init_multi(&q, &r, NULL));
    CK(mp_div(n, d, &q, &r));
    if (mode != TD && !mp_iszero(&r)) {
        int rneg = mp_isneg(&r) ? 1 : 0, dneg = mp_isneg(d) ? 1 : 0;
        if (mode == FD && rneg != dneg) {
            CK(mp_sub_d(&q, 1, &q));
            CK(mp_add(&r, d, &r));
        } else if (mode == CD && rneg == dneg) {
            CK(mp_add_d(&q, 1, &q));
            CK(mp_sub(&r, d, &r));
        }
    }
    if (Q != NULL) {
        mp_exch(&q, Q);
    }
    if (R != NULL) {
        mp_exch(&r, R);
    }
    mp_clear_multi(&q, &r, NULL);
}

static void init_ul(mp_int *t, unsigned long v)
{
    CK(mp_init(t));
    mp_set_ul(t, v);
}

/* q = n / d (rounded by mode), returns |remainder| as unsigned long; Q may be NULL */
static unsigned long divqr_ul(mp_int *Q, const mp_int *n, unsigned long d, int mode)
{
    mp_int dd, r;
    unsigned long ret;
    init_ul(&dd, d);
    CK(mp_init(&r));
    divqr(Q, &r, n, &dd, mode);
    ret = mp_get_mag_ul(&r);
    mp_clear_multi(&dd, &r, NULL);
    return ret;
}

/* ---- init / clear / set ---- */
void nextssl_gmp_mpz_init(mpz_ptr z)
{
    CK(mp_init(Z(z)));
}

void nextssl_gmp_mpz_init2(mpz_ptr z, mp_bitcnt_t bits)
{
    int digits = (int_arg(bits, "mpz_init2: bit count too large") + MP_DIGIT_BIT - 1) / MP_DIGIT_BIT;
    CK(mp_init_size(Z(z), digits));
}

void nextssl_gmp_mpz_clear(mpz_ptr z)
{
    mp_clear(Z(z));
}

void nextssl_gmp_mpz_inits(mpz_ptr z, ...)
{
    va_list ap;
    mpz_ptr p = z;
    va_start(ap, z);
    while (p != NULL) {
        nextssl_gmp_mpz_init(p);
        p = va_arg(ap, mpz_ptr);
    }
    va_end(ap);
}

void nextssl_gmp_mpz_clears(mpz_ptr z, ...)
{
    va_list ap;
    mpz_ptr p = z;
    va_start(ap, z);
    while (p != NULL) {
        mp_clear(Z(p));
        p = va_arg(ap, mpz_ptr);
    }
    va_end(ap);
}

void nextssl_gmp_mpz_init_set(mpz_ptr z, mpz_srcptr s)
{
    CK(mp_init_copy(Z(z), ZC(s)));
}

void nextssl_gmp_mpz_init_set_ui(mpz_ptr z, unsigned long v)
{
    CK(mp_init_ul(Z(z), v));
}

void nextssl_gmp_mpz_set(mpz_ptr z, mpz_srcptr s)
{
    CK(mp_copy(ZC(s), Z(z)));
}

void nextssl_gmp_mpz_set_ui(mpz_ptr z, unsigned long v)
{
    mp_set_ul(Z(z), v);
}

void nextssl_gmp_mpz_swap(mpz_ptr a, mpz_ptr b)
{
    mp_exch(Z(a), Z(b));
}

/* GMP digit value: bases <= 36 are case-insensitive, bases 37..62 use 0-9A-Za-z */
static int dig_val(int c, int base)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'z') {
        return (base <= 36) ? (c - 'a' + 10) : (c - 'a' + 36);
    }
    return 255;
}

static int is_space_(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r';
}

int nextssl_gmp_mpz_set_str(mpz_ptr z, const char *str, int base)
{
    const unsigned char *s = (const unsigned char *)str;
    char *buf;
    size_t n = 0, cap;
    int c, negative = 0;
    mp_int t;
    if (base < 0 || base == 1 || base > 62) {
        return -1;
    }
    do {
        c = *s++;
    } while (is_space_(c));
    if (c == '-') {
        negative = 1;
        c = *s++;
    }
    if (dig_val(c, base == 0 ? 10 : base) >= (base == 0 ? 10 : base)) {
        return -1; /* no valid digit */
    }
    if (base == 0) {
        base = 10;
        if (c == '0') {
            base = 8;
            c = *s++;
            if (c == 'x' || c == 'X') {
                base = 16;
                c = *s++;
            } else if (c == 'b' || c == 'B') {
                base = 2;
                c = *s++;
            }
        }
    }
    cap = strlen((const char *)s) + 3;
    buf = (char *)malloc(cap);
    if (buf == NULL) {
        die_("out of memory");
    }
    if (negative) {
        buf[n++] = '-';
    }
    /* remaining characters, c is the current one; whitespace anywhere is ignored */
    for (;;) {
        if (c == 0) {
            break;
        }
        if (!is_space_(c)) {
            if (dig_val(c, base) >= base) {
                free(buf);
                return -1;
            }
            buf[n++] = (char)c;
        }
        c = *s++;
    }
    buf[n] = '\0';
    if (n == 0 || (n == 1 && negative)) {
        free(buf);
        mp_zero(Z(z));
        return 0;
    }
    CK(mp_init(&t));
    CK(mp_read_radix(&t, buf, base));
    mp_exch(&t, Z(z));
    mp_clear(&t);
    free(buf);
    return 0;
}

int nextssl_gmp_mpz_init_set_str(mpz_ptr z, const char *str, int base)
{
    nextssl_gmp_mpz_init(z);
    return nextssl_gmp_mpz_set_str(z, str, base);
}

/* ---- arithmetic ---- */
void nextssl_gmp_mpz_add(mpz_ptr r, mpz_srcptr a, mpz_srcptr b)
{
    CK(mp_add(ZC(a), ZC(b), Z(r)));
}

void nextssl_gmp_mpz_sub(mpz_ptr r, mpz_srcptr a, mpz_srcptr b)
{
    CK(mp_sub(ZC(a), ZC(b), Z(r)));
}

void nextssl_gmp_mpz_mul(mpz_ptr r, mpz_srcptr a, mpz_srcptr b)
{
    CK(mp_mul(ZC(a), ZC(b), Z(r)));
}

void nextssl_gmp_mpz_add_ui(mpz_ptr r, mpz_srcptr a, unsigned long v)
{
    mp_int t;
    init_ul(&t, v);
    CK(mp_add(ZC(a), &t, Z(r)));
    mp_clear(&t);
}

void nextssl_gmp_mpz_sub_ui(mpz_ptr r, mpz_srcptr a, unsigned long v)
{
    mp_int t;
    init_ul(&t, v);
    CK(mp_sub(ZC(a), &t, Z(r)));
    mp_clear(&t);
}

void nextssl_gmp_mpz_mul_ui(mpz_ptr r, mpz_srcptr a, unsigned long v)
{
    mp_int t;
    init_ul(&t, v);
    CK(mp_mul(ZC(a), &t, Z(r)));
    mp_clear(&t);
}

void nextssl_gmp_mpz_mul_si(mpz_ptr r, mpz_srcptr a, long v)
{
    mp_int t;
    CK(mp_init(&t));
    mp_set_l(&t, v);
    CK(mp_mul(ZC(a), &t, Z(r)));
    mp_clear(&t);
}

void nextssl_gmp_mpz_mul_2exp(mpz_ptr r, mpz_srcptr a, mp_bitcnt_t b)
{
    CK(mp_mul_2d(ZC(a), int_arg(b, "mpz_mul_2exp: shift too large"), Z(r)));
}

void nextssl_gmp_mpz_addmul_ui(mpz_ptr r, mpz_srcptr a, unsigned long v)
{
    mp_int t, u;
    init_ul(&t, v);
    CK(mp_init(&u));
    CK(mp_mul(ZC(a), &t, &u));
    CK(mp_add(ZC(r), &u, Z(r)));
    mp_clear_multi(&t, &u, NULL);
}

void nextssl_gmp_mpz_neg(mpz_ptr r, mpz_srcptr a)
{
    CK(mp_neg(ZC(a), Z(r)));
}

static void pow_core(mp_int *r, const mp_int *a, unsigned long e)
{
    if (e > (unsigned long)INT_MAX) {
        die_("mpz_pow_ui: exponent too large");
    }
    if (e == 0) {
        mp_set(r, 1u); /* x^0 = 1 for every x including 0 */
        return;
    }
    CK(mp_expt_n(a, (int)e, r));
}

void nextssl_gmp_mpz_pow_ui(mpz_ptr r, mpz_srcptr a, unsigned long e)
{
    pow_core(Z(r), ZC(a), e);
}

void nextssl_gmp_mpz_ui_pow_ui(mpz_ptr r, unsigned long b, unsigned long e)
{
    mp_int t;
    init_ul(&t, b);
    pow_core(Z(r), &t, e);
    mp_clear(&t);
}

void nextssl_gmp_mpz_powm(mpz_ptr r, mpz_srcptr b, mpz_srcptr e, mpz_srcptr m)
{
    mp_int mm, bb, res;
    if (mp_iszero(ZC(m))) {
        die_("mpz_powm: division by zero (modulus 0)");
    }
    CK(mp_init_multi(&mm, &bb, &res, NULL));
    CK(mp_abs(ZC(m), &mm)); /* GMP ignores the sign of the modulus */
    CK(mp_mod(ZC(b), &mm, &bb)); /* base reduced to [0, |m|) */
    CK(mp_exptmod(&bb, ZC(e), &mm, &res)); /* negative exponent: libtommath inverts the base, as GMP does */
    mp_exch(&res, Z(r));
    mp_clear_multi(&mm, &bb, &res, NULL);
}

int nextssl_gmp_mpz_invert(mpz_ptr r, mpz_srcptr a, mpz_srcptr n)
{
    mp_int m, x, res;
    int ok = 1;
    if (mp_iszero(ZC(n))) {
        die_("mpz_invert: modulus 0");
    }
    CK(mp_init_multi(&m, &x, &res, NULL));
    CK(mp_abs(ZC(n), &m));
    if (mp_cmp_d(&m, 1) == MP_EQ) {
        mp_zero(&res); /* GMP: modulo 1 the inverse is 0 and it exists */
    } else {
        CK(mp_mod(ZC(a), &m, &x));
        if (mp_invmod(&x, &m, &res) != MP_OKAY) {
            ok = 0; /* gcd(a, n) != 1 */
        }
    }
    if (ok) {
        mp_exch(&res, Z(r));
    }
    mp_clear_multi(&m, &x, &res, NULL);
    return ok;
}

void nextssl_gmp_mpz_sqrt(mpz_ptr r, mpz_srcptr a)
{
    if (mp_isneg(ZC(a))) {
        die_("mpz_sqrt: negative argument");
    }
    CK(mp_sqrt(ZC(a), Z(r)));
}

int nextssl_gmp_mpz_perfect_square_p(mpz_srcptr a)
{
    mp_bool res = MP_NO;
    if (mp_isneg(ZC(a))) {
        return 0;
    }
    CK(mp_is_square(ZC(a), &res));
    return res ? 1 : 0;
}

void nextssl_gmp_mpz_nextprime(mpz_ptr r, mpz_srcptr a)
{
    mp_int t;
    CK(mp_init(&t));
    if (mp_cmp_d(ZC(a), 2) == MP_LT) {
        mp_set(&t, 2u); /* GMP: next prime after anything < 2 is 2 */
    } else {
        CK(mp_copy(ZC(a), &t));
        CK(mp_prime_next_prime(&t, 0, 0)); /* strictly greater, Lucas + Miller-Rabin; uses mp_rand_source */
    }
    mp_exch(&t, Z(r));
    mp_clear(&t);
}

/* Baillie-PSW on a >= 2, composed of libtommath calls in the order mp_prime_is_prime uses them. */
static mp_err ns_bpsw_(const mp_int *a, mp_bool *result)
{
    mp_int b;
    mp_bool res;
    mp_err err;
    int ix;
    *result = MP_NO;
    if (a->used == 1 && a->dp[0] == 2u) {
        *result = MP_YES;
        return MP_OKAY;
    }
    if (MP_IS_EVEN(a)) {
        return MP_OKAY;
    }
    if ((err = mp_is_square(a, &res)) != MP_OKAY || res != MP_NO) {
        return err;
    }
    for (ix = 0; ix < PRIVATE_MP_PRIME_TAB_SIZE; ix++) {
        if (mp_cmp_d(a, s_mp_prime_tab[ix]) == MP_EQ) {
            *result = MP_YES;
            return MP_OKAY;
        }
    }
    if ((err = s_mp_prime_is_divisible(a, &res)) != MP_OKAY || res == MP_YES) {
        return err;
    }
    if ((err = mp_init_set(&b, 2uL)) != MP_OKAY) {
        return err;
    }
    if ((err = mp_prime_miller_rabin(a, &b, &res)) != MP_OKAY || res == MP_NO) {
        goto out;
    }
    b.dp[0]++;
    if ((err = mp_prime_miller_rabin(a, &b, &res)) != MP_OKAY || res == MP_NO) {
        goto out;
    }
    if ((err = mp_prime_strong_lucas_selfridge(a, &res)) != MP_OKAY || res == MP_NO) {
        goto out;
    }
    *result = MP_YES;
out:
    mp_clear(&b);
    return err;
}

int nextssl_gmp_mpz_probab_prime_p(mpz_srcptr a, int reps)
{
    mp_int t;
    mp_bool res = MP_NO;
    int ret;
    CK(mp_init(&t));
    CK(mp_abs(ZC(a), &t)); /* GMP tests the absolute value */
    if (mp_cmp_d(&t, 2) == MP_LT) {
        mp_clear(&t);
        return 0;
    }
    if (reps <= 24) {
        /* GMP (6.2+) runs only Baillie-PSW for reps <= 24, with no random bases, so callers such as
         * decapsulation reach it without any entropy source. Same steps as the head of libtommath's
         * mp_prime_is_prime (shortcuts, trial division, Miller-Rabin bases 2 and 3, strong
         * Lucas-Selfridge), all libtommath functions; only its random-base rounds are left out. */
        CK(ns_bpsw_(&t, &res));
    } else {
        /* reps - 24 extra Miller-Rabin rounds with random bases, as GMP; draws from mp_rand_source */
        CK(mp_prime_is_prime(&t, reps - 24, &res));
    }
    ret = res ? 1 : 0;
    mp_clear(&t);
    return ret;
}

/* ---- division ---- */
void nextssl_gmp_mpz_mod(mpz_ptr r, mpz_srcptr n, mpz_srcptr d)
{
    mp_int dd;
    CK(mp_init(&dd));
    CK(mp_abs(ZC(d), &dd)); /* GMP mpz_mod: divisor sign ignored, result in [0, |d|) */
    divqr(NULL, Z(r), ZC(n), &dd, FD);
    mp_clear(&dd);
}

unsigned long nextssl_gmp_mpz_mod_ui(mpz_ptr r, mpz_srcptr n, unsigned long d)
{
    mp_int rr;
    unsigned long ret;
    CK(mp_init(&rr));
    ret = divqr_ul(NULL, ZC(n), d, FD);
    mp_set_ul(&rr, ret);
    if (r != NULL) {
        mp_exch(&rr, Z(r));
    }
    mp_clear(&rr);
    return ret;
}

void nextssl_gmp_mpz_divexact(mpz_ptr q, mpz_srcptr n, mpz_srcptr d)
{
    divqr(Z(q), NULL, ZC(n), ZC(d), TD); /* exact by contract, so every rounding agrees */
}

void nextssl_gmp_mpz_divexact_ui(mpz_ptr q, mpz_srcptr n, unsigned long d)
{
    (void)divqr_ul(Z(q), ZC(n), d, TD);
}

int nextssl_gmp_mpz_divisible_ui_p(mpz_srcptr n, unsigned long d)
{
    if (d == 0) {
        return mp_iszero(ZC(n)) ? 1 : 0; /* GMP: only 0 is divisible by 0 */
    }
    return divqr_ul(NULL, ZC(n), d, TD) == 0 ? 1 : 0;
}

void nextssl_gmp_mpz_fdiv_qr(mpz_ptr q, mpz_ptr r, mpz_srcptr n, mpz_srcptr d)
{
    divqr(Z(q), Z(r), ZC(n), ZC(d), FD);
}

void nextssl_gmp_mpz_fdiv_r(mpz_ptr r, mpz_srcptr n, mpz_srcptr d)
{
    divqr(NULL, Z(r), ZC(n), ZC(d), FD);
}

void nextssl_gmp_mpz_tdiv_r(mpz_ptr r, mpz_srcptr n, mpz_srcptr d)
{
    divqr(NULL, Z(r), ZC(n), ZC(d), TD);
}

unsigned long nextssl_gmp_mpz_fdiv_q_ui(mpz_ptr q, mpz_srcptr n, unsigned long d)
{
    return divqr_ul(Z(q), ZC(n), d, FD);
}

unsigned long nextssl_gmp_mpz_fdiv_ui(mpz_srcptr n, unsigned long d)
{
    return divqr_ul(NULL, ZC(n), d, FD);
}

unsigned long nextssl_gmp_mpz_cdiv_q_ui(mpz_ptr q, mpz_srcptr n, unsigned long d)
{
    return divqr_ul(Z(q), ZC(n), d, CD); /* GMP returns the absolute value of the remainder */
}

static void div_2exp(mp_int *Q, mp_int *R, const mp_int *n, mp_bitcnt_t b, int mode)
{
    mp_int p;
    CK(mp_init(&p));
    CK(mp_2expt(&p, int_arg(b, "mpz_*div_*_2exp: shift too large")));
    divqr(Q, R, n, &p, mode);
    mp_clear(&p);
}

void nextssl_gmp_mpz_fdiv_q_2exp(mpz_ptr q, mpz_srcptr n, mp_bitcnt_t b)
{
    div_2exp(Z(q), NULL, ZC(n), b, FD);
}

void nextssl_gmp_mpz_fdiv_r_2exp(mpz_ptr r, mpz_srcptr n, mp_bitcnt_t b)
{
    div_2exp(NULL, Z(r), ZC(n), b, FD);
}

void nextssl_gmp_mpz_cdiv_q_2exp(mpz_ptr q, mpz_srcptr n, mp_bitcnt_t b)
{
    div_2exp(Z(q), NULL, ZC(n), b, CD);
}

void nextssl_gmp_mpz_tdiv_q_2exp(mpz_ptr q, mpz_srcptr n, mp_bitcnt_t b)
{
    div_2exp(Z(q), NULL, ZC(n), b, TD);
}

void nextssl_gmp_mpz_tdiv_r_2exp(mpz_ptr r, mpz_srcptr n, mp_bitcnt_t b)
{
    div_2exp(NULL, Z(r), ZC(n), b, TD);
}

/* ---- compare / inspect ---- */
int nextssl_gmp_mpz_cmp(mpz_srcptr a, mpz_srcptr b)
{
    return (int)mp_cmp(ZC(a), ZC(b));
}

int nextssl_gmp_mpz_cmp_ui(mpz_srcptr a, unsigned long v)
{
    mp_int t;
    int c;
    init_ul(&t, v);
    c = (int)mp_cmp(ZC(a), &t);
    mp_clear(&t);
    return c;
}

int nextssl_gmp_mpz_sgn(mpz_srcptr a)
{
    if (mp_iszero(ZC(a))) {
        return 0;
    }
    return mp_isneg(ZC(a)) ? -1 : 1;
}

int nextssl_gmp_mpz_odd_p(mpz_srcptr a)
{
    return mp_isodd(ZC(a)) ? 1 : 0;
}

int nextssl_gmp_mpz_even_p(mpz_srcptr a)
{
    return mp_iseven(ZC(a)) ? 1 : 0;
}

size_t nextssl_gmp_mpz_sizeinbase(mpz_srcptr a, int base)
{
    int shift = 0, size = 0;
    mp_int t;
    /* GMP's mp_bases table goes up to 256, and upstreams call mpz_sizeinbase(z, 256) for byte counts; power-of-two
       bases up to 256 are exact below, other bases follow the documented range 2..62. */
    if (base < 2 || base > 256 || (base > 62 && (base & (base - 1)) != 0)) {
        die_("mpz_sizeinbase: base out of range (2..62, or a power of two up to 256)");
    }
    if (mp_iszero(ZC(a))) {
        return 1;
    }
    while ((1 << (shift + 1)) <= base) {
        ++shift;
    }
    if ((1 << shift) == base) { /* power of two: exact, same as GMP */
        return (size_t)((mp_count_bits(ZC(a)) + shift - 1) / shift);
    }
    /* other bases: libtommath gives the exact digit count (GMP: exact or one too big, both within its contract) */
    CK(mp_init(&t));
    CK(mp_abs(ZC(a), &t));
    CK(mp_radix_size(&t, base, &size));
    mp_clear(&t);
    return (size_t)(size - 1);
}

unsigned long nextssl_gmp_mpz_get_ui(mpz_srcptr a)
{
    return mp_get_mag_ul(ZC(a));
}

long nextssl_gmp_mpz_get_si(mpz_srcptr a)
{
    unsigned long mag = mp_get_mag_ul(ZC(a)); /* same expressions as GMP's mpz_get_si */
    if (!mp_isneg(ZC(a))) {
        return (long)(mag & (unsigned long)LONG_MAX);
    }
    return -1 - (long)((mag - 1ul) & (unsigned long)LONG_MAX);
}

mp_limb_t nextssl_gmp_mpz_getlimbn(mpz_srcptr a, mp_size_t n)
{
    mp_int t;
    mp_limb_t ret;
    if (n < 0 || (unsigned long)n > (unsigned long)(INT_MAX / GMP_LIMB_BITS)) {
        return 0;
    }
    CK(mp_init(&t));
    CK(mp_abs(ZC(a), &t));
    CK(mp_div_2d(&t, (int)(n * GMP_LIMB_BITS), &t, NULL));
#if GMP_LIMB_BITS == 64
    ret = (mp_limb_t)mp_get_mag_u64(&t);
#else
    ret = (mp_limb_t)mp_get_mag_u32(&t);
#endif
    mp_clear(&t);
    return ret;
}

/* ---- bits (two's complement semantics for negative numbers, as in GMP) ---- */
void nextssl_gmp_mpz_and(mpz_ptr r, mpz_srcptr a, mpz_srcptr b)
{
    CK(mp_and(ZC(a), ZC(b), Z(r)));
}

void nextssl_gmp_mpz_xor(mpz_ptr r, mpz_srcptr a, mpz_srcptr b)
{
    CK(mp_xor(ZC(a), ZC(b), Z(r)));
}

void nextssl_gmp_mpz_com(mpz_ptr r, mpz_srcptr a)
{
    CK(mp_complement(ZC(a), Z(r)));
}

static void m_setbit(mp_int *m, int i) /* m >= 0 */
{
    if (!s_mp_get_bit(m, (unsigned)i)) {
        mp_int p;
        CK(mp_init(&p));
        CK(mp_2expt(&p, i));
        CK(mp_add(m, &p, m));
        mp_clear(&p);
    }
}

static void m_clrbit(mp_int *m, mp_bitcnt_t i) /* m >= 0 */
{
    if (i <= (mp_bitcnt_t)UINT_MAX && s_mp_get_bit(m, (unsigned)i)) {
        mp_int p;
        CK(mp_init(&p));
        CK(mp_2expt(&p, (int)i));
        CK(mp_sub(m, &p, m));
        mp_clear(&p);
    }
}

/* negative x = -(m+1) with m >= 0: its bit i is the complement of bit i of m */
static void neg_to_m(mp_int *x)
{
    CK(mp_abs(x, x));
    CK(mp_sub_d(x, 1, x));
}

static void m_to_neg(mp_int *m)
{
    CK(mp_add_d(m, 1, m));
    CK(mp_neg(m, m));
}

void nextssl_gmp_mpz_setbit(mpz_ptr z, mp_bitcnt_t i)
{
    if (!mp_isneg(ZC(z))) {
        m_setbit(Z(z), int_arg(i, "mpz_setbit: bit index too large"));
    } else {
        neg_to_m(Z(z));
        m_clrbit(Z(z), i);
        m_to_neg(Z(z));
    }
}

void nextssl_gmp_mpz_clrbit(mpz_ptr z, mp_bitcnt_t i)
{
    if (!mp_isneg(ZC(z))) {
        m_clrbit(Z(z), i);
    } else {
        neg_to_m(Z(z));
        m_setbit(Z(z), int_arg(i, "mpz_clrbit: bit index too large"));
        m_to_neg(Z(z));
    }
}

int nextssl_gmp_mpz_tstbit(mpz_srcptr z, mp_bitcnt_t i)
{
    int bit;
    if (!mp_isneg(ZC(z))) {
        return (i <= (mp_bitcnt_t)UINT_MAX && s_mp_get_bit(ZC(z), (unsigned)i)) ? 1 : 0;
    } else {
        mp_int m;
        CK(mp_init_copy(&m, ZC(z)));
        neg_to_m(&m);
        bit = (i <= (mp_bitcnt_t)UINT_MAX && s_mp_get_bit(&m, (unsigned)i)) ? 0 : 1;
        mp_clear(&m);
        return bit;
    }
}

mp_bitcnt_t nextssl_gmp_mpz_popcount(mpz_srcptr z)
{
    mp_bitcnt_t c = 0;
    int i, n;
    if (mp_isneg(ZC(z))) {
        return ~(mp_bitcnt_t)0; /* GMP: infinite, reported as ULONG_MAX */
    }
    n = mp_count_bits(ZC(z));
    for (i = 0; i < n; i++) {
        c += s_mp_get_bit(ZC(z), (unsigned)i) ? 1u : 0u;
    }
    return c;
}

mp_bitcnt_t nextssl_gmp_mpz_scan1(mpz_srcptr z, mp_bitcnt_t start)
{
    mp_bitcnt_t i;
    mp_bitcnt_t nb = (mp_bitcnt_t)mp_count_bits(ZC(z));
    int neg = mp_isneg(ZC(z)) ? 1 : 0;
    mp_bitcnt_t limit = (start > nb ? start : nb) + (neg ? 1u : 0u);
    for (i = start; i < limit; i++) {
        if (nextssl_gmp_mpz_tstbit(z, i)) {
            return i;
        }
    }
    return neg ? start : ~(mp_bitcnt_t)0; /* non-negative with no further 1 bit: ULONG_MAX */
}

/* ---- import / export / output ---- */
void nextssl_gmp_mpz_import(mpz_ptr r, size_t count, int order, size_t size, int endian, size_t nails,
                            const void *op)
{
    CK(mp_unpack(Z(r), count, order, size, endian, nails, op));
}

void *nextssl_gmp_mpz_export(void *rop, size_t *countp, int order, size_t size, int endian, size_t nails,
                             mpz_srcptr op)
{
    size_t count = mp_pack_count(ZC(op), nails, size), written = 0;
    if (rop == NULL) {
        size_t bytes = count * size;
        rop = malloc(bytes != 0 ? bytes : 1);
        if (rop == NULL) {
            die_("out of memory");
        }
    }
    CK(mp_pack(rop, count, &written, order, size, endian, nails, ZC(op)));
    if (countp != NULL) {
        *countp = written;
    }
    return rop;
}

size_t nextssl_gmp_mpz_out_str(FILE *f, int base, mpz_srcptr op)
{
    int upper = 0, size = 0;
    size_t written = 0, i;
    char *buf;
    if (base < 0) {
        upper = 1;
        base = -base;
    }
    if (base < 2 || base > 62) {
        return 0;
    }
    if (f == NULL) {
        f = stdout;
    }
    CK(mp_radix_size(ZC(op), base, &size));
    buf = (char *)malloc((size_t)size);
    if (buf == NULL) {
        die_("out of memory");
    }
    CK(mp_to_radix(ZC(op), buf, (size_t)size, &written, base));
    written -= 1; /* drop the NUL */
    if (base <= 36 && !upper) {
        for (i = 0; i < written; i++) {
            if (buf[i] >= 'A' && buf[i] <= 'Z') {
                buf[i] = (char)(buf[i] - 'A' + 'a');
            }
        }
    }
    i = fwrite(buf, 1, written, f);
    free(buf);
    return (i == written) ? written : 0;
}

/* ---- mpn: compare and string conversion only ---- */
static void limbs_in(mp_int *t, const mp_limb_t *p, mp_size_t n)
{
    CK(mp_init(t));
    CK(mp_unpack(t, (size_t)n, MP_LSB_FIRST, sizeof(mp_limb_t), MP_NATIVE_ENDIAN, 0, p));
}

int nextssl_gmp_mpn_cmp(mp_srcptr a, mp_srcptr b, mp_size_t n)
{
    mp_int x, y;
    int c;
    if (n <= 0) {
        return 0;
    }
    limbs_in(&x, a, n);
    limbs_in(&y, b, n);
    c = (int)mp_cmp(&x, &y);
    mp_clear_multi(&x, &y, NULL);
    return c;
}

size_t nextssl_gmp_mpn_get_str(unsigned char *str, int base, mp_ptr s1p, mp_size_t n)
{
    mp_int t;
    size_t cap, k = 0, i;
    unsigned char *tmp;
    if (base < 2 || base > 256 || n < 1 || s1p[n - 1] == 0) {
        die_("mpn_get_str: bad base, size or zero most significant limb");
    }
    limbs_in(&t, s1p, n);
    cap = (size_t)n * GMP_LIMB_BITS; /* digits of the worst case, base 2 */
    tmp = (unsigned char *)malloc(cap);
    if (tmp == NULL) {
        die_("out of memory");
    }
    while (!mp_iszero(&t)) {
        mp_digit rem = 0;
        CK(mp_div_d(&t, (mp_digit)base, &t, &rem));
        tmp[k++] = (unsigned char)rem;
    }
    for (i = 0; i < k; i++) { /* most significant digit first */
        str[i] = tmp[k - 1 - i];
    }
    free(tmp);
    mp_clear(&t);
    return k;
}

mp_size_t nextssl_gmp_mpn_set_str(mp_ptr rp, const unsigned char *str, size_t len, int base)
{
    mp_int t;
    size_t i, count, written = 0;
    if (base < 2 || base > 256) {
        die_("mpn_set_str: base out of range 2..256");
    }
    CK(mp_init(&t));
    for (i = 0; i < len; i++) {
        if (str[i] >= base) {
            die_("mpn_set_str: digit not below base");
        }
        CK(mp_mul_d(&t, (mp_digit)base, &t));
        CK(mp_add_d(&t, (mp_digit)str[i], &t));
    }
    count = mp_pack_count(&t, 0, sizeof(mp_limb_t));
    CK(mp_pack(rp, count, &written, MP_LSB_FIRST, sizeof(mp_limb_t), MP_NATIVE_ENDIAN, 0, &t));
    mp_clear(&t);
    return (mp_size_t)written;
}

/* uniform limbs from the shared entropy source (nextssl_bignum_rand_set); no generator is written here */
void nextssl_gmp_mpn_random(mp_ptr rp, mp_size_t n)
{
    if (n < 1) {
        return;
    }
    do {
        if (s_mp_rand_source(rp, (size_t)n * sizeof(mp_limb_t)) != MP_OKAY) {
            die_("mpn_random: no entropy source (install one with nextssl_bignum_rand_set)");
        }
    } while (rp[n - 1] == 0);
}

void nextssl_gmp_mpn_random2(mp_ptr rp, mp_size_t n)
{
    nextssl_gmp_mpn_random(rp, n); /* documented deviation: uniform, not GMP's long-run pattern */
}

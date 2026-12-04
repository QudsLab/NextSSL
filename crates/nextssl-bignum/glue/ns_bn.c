/* NextSSL compat layer, routes to libtommath.
 *
 * Implements the <openssl/bn.h> subset declared in include/openssl/bn.h on top of libtommath. All arithmetic is a
 * libtommath call; this file only maps OpenSSL's sign/return conventions (1 = success, 0 = failure) and keeps the
 * BN_CTX pool and the Montgomery context bookkeeping. Failures are returned, never ignored (CLAUDE.md rule 5).
 */
#include "nextssl_ltm_rename.h"

#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "tommath.h"
#include "tommath_private.h"

#include "../include/openssl/bn.h"

struct nextssl_bn_st {
    mp_int v;
};

struct nextssl_bn_ctx_st {
    BIGNUM **pool;
    size_t n, cap; /* pool entries allocated / capacity */
    size_t used;   /* next free pool index */
    size_t *frames;
    size_t nf, capf;
};

struct nextssl_bn_mont_ctx_st {
    mp_int n;    /* modulus */
    mp_int norm; /* R mod n, R = 2^(digit_bits * digits(n)) */
    mp_digit rho;
    int set;
};

#define V(x) (&(x)->v)
#define OK(x) ((x) == MP_OKAY)

/* ---- BIGNUM ---- */
BIGNUM *nextssl_bn_BN_new(void)
{
    BIGNUM *a = (BIGNUM *)calloc(1, sizeof(*a));
    if (a == NULL) {
        return NULL;
    }
    if (!OK(mp_init(V(a)))) {
        free(a);
        return NULL;
    }
    return a;
}

void nextssl_bn_BN_clear_free(BIGNUM *a)
{
    if (a == NULL) {
        return;
    }
    mp_zero(V(a)); /* wipes every allocated digit */
    mp_clear(V(a));
    free(a);
}

void nextssl_bn_BN_free(BIGNUM *a)
{
    nextssl_bn_BN_clear_free(a); /* secrets are zeroized on every exit path (CLAUDE.md rule 9) */
}

BIGNUM *nextssl_bn_BN_copy(BIGNUM *a, const BIGNUM *b)
{
    if (a == NULL || b == NULL || !OK(mp_copy(V(b), V(a)))) {
        return NULL;
    }
    return a;
}

/* ---- BN_CTX: a plain pool, no tricks ---- */
BN_CTX *nextssl_bn_BN_CTX_new(void)
{
    return (BN_CTX *)calloc(1, sizeof(struct nextssl_bn_ctx_st));
}

void nextssl_bn_BN_CTX_free(BN_CTX *c)
{
    size_t i;
    if (c == NULL) {
        return;
    }
    for (i = 0; i < c->n; i++) {
        nextssl_bn_BN_clear_free(c->pool[i]);
    }
    free(c->pool);
    free(c->frames);
    free(c);
}

void nextssl_bn_BN_CTX_start(BN_CTX *c)
{
    if (c == NULL) {
        return;
    }
    if (c->nf == c->capf) {
        size_t ncap = c->capf ? c->capf * 2 : 8;
        size_t *nf = (size_t *)realloc(c->frames, ncap * sizeof(size_t));
        if (nf == NULL) {
            return; /* BN_CTX_get then fails (no frame): the error is visible to the caller */
        }
        c->frames = nf;
        c->capf = ncap;
    }
    c->frames[c->nf++] = c->used;
}

BIGNUM *nextssl_bn_BN_CTX_get(BN_CTX *c)
{
    if (c == NULL || c->nf == 0) {
        return NULL;
    }
    if (c->used == c->n) {
        if (c->n == c->cap) {
            size_t ncap = c->cap ? c->cap * 2 : 16;
            BIGNUM **np = (BIGNUM **)realloc(c->pool, ncap * sizeof(BIGNUM *));
            if (np == NULL) {
                return NULL;
            }
            c->pool = np;
            c->cap = ncap;
        }
        c->pool[c->n] = nextssl_bn_BN_new();
        if (c->pool[c->n] == NULL) {
            return NULL;
        }
        c->n++;
    }
    mp_zero(V(c->pool[c->used])); /* OpenSSL returns zero-valued BIGNUMs */
    return c->pool[c->used++];
}

void nextssl_bn_BN_CTX_end(BN_CTX *c)
{
    if (c == NULL || c->nf == 0) {
        return;
    }
    c->used = c->frames[--c->nf];
}

/* ---- small helpers ---- */
static int set_word(mp_int *a, BN_ULONG w)
{
#if defined(_WIN64) || defined(__LP64__) || defined(_LP64)
    mp_set_u64(a, (uint64_t)w);
#else
    mp_set_u32(a, (uint32_t)w);
#endif
    return 1;
}

static int pos_modulus(const BIGNUM *m)
{
    return m != NULL && !mp_iszero(V(m)) && !mp_isneg(V(m));
}

/* ---- arithmetic ---- */
int nextssl_bn_BN_set_word(BIGNUM *a, BN_ULONG w)
{
    return a != NULL && set_word(V(a), w);
}

static int word_op(BIGNUM *a, BN_ULONG w, int sub)
{
    mp_int t;
    int ok;
    if (a == NULL || !OK(mp_init(&t))) {
        return 0;
    }
    set_word(&t, w);
    ok = OK(sub ? mp_sub(V(a), &t, V(a)) : mp_add(V(a), &t, V(a)));
    mp_clear(&t);
    return ok;
}

int nextssl_bn_BN_add_word(BIGNUM *a, BN_ULONG w)
{
    return word_op(a, w, 0);
}

int nextssl_bn_BN_sub_word(BIGNUM *a, BN_ULONG w)
{
    return word_op(a, w, 1);
}

int nextssl_bn_BN_add(BIGNUM *r, const BIGNUM *a, const BIGNUM *b)
{
    return r != NULL && a != NULL && b != NULL && OK(mp_add(V(a), V(b), V(r)));
}

int nextssl_bn_BN_mul(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, BN_CTX *ctx)
{
    (void)ctx;
    return r != NULL && a != NULL && b != NULL && OK(mp_mul(V(a), V(b), V(r)));
}

int nextssl_bn_BN_mod(BIGNUM *rem, const BIGNUM *a, const BIGNUM *m, BN_CTX *ctx)
{
    (void)ctx;
    if (rem == NULL || a == NULL || m == NULL || mp_iszero(V(m))) {
        return 0;
    }
    return OK(mp_div(V(a), V(m), NULL, V(rem))); /* truncating: remainder has the sign of a, as BN_div */
}

int nextssl_bn_BN_mod_mul(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, const BIGNUM *m, BN_CTX *ctx)
{
    (void)ctx;
    return r != NULL && a != NULL && b != NULL && pos_modulus(m) && OK(mp_mulmod(V(a), V(b), V(m), V(r)));
}

int nextssl_bn_BN_mod_sub(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, const BIGNUM *m, BN_CTX *ctx)
{
    (void)ctx;
    return r != NULL && a != NULL && b != NULL && pos_modulus(m) && OK(mp_submod(V(a), V(b), V(m), V(r)));
}

int nextssl_bn_BN_mod_exp(BIGNUM *r, const BIGNUM *a, const BIGNUM *p, const BIGNUM *m, BN_CTX *ctx)
{
    mp_int base, res;
    int ok = 0;
    (void)ctx;
    if (r == NULL || a == NULL || p == NULL || !pos_modulus(m) || mp_isneg(V(p))) {
        return 0; /* negative exponent / non-positive modulus: explicit failure */
    }
    if (!OK(mp_init_multi(&base, &res, NULL))) {
        return 0;
    }
    if (OK(mp_mod(V(a), V(m), &base)) && OK(mp_exptmod(&base, V(p), V(m), &res))) {
        mp_exch(&res, V(r));
        ok = 1;
    }
    mp_clear_multi(&base, &res, NULL);
    return ok;
}

BIGNUM *nextssl_bn_BN_mod_inverse(BIGNUM *ret, const BIGNUM *a, const BIGNUM *n, BN_CTX *ctx)
{
    BIGNUM *out = ret;
    mp_int x, res;
    int ok = 0;
    (void)ctx;
    if (a == NULL || !pos_modulus(n)) {
        return NULL;
    }
    if (out == NULL && (out = nextssl_bn_BN_new()) == NULL) {
        return NULL;
    }
    if (!OK(mp_init_multi(&x, &res, NULL))) {
        if (ret == NULL) {
            nextssl_bn_BN_free(out);
        }
        return NULL;
    }
    if (mp_cmp_d(V(n), 1) == MP_EQ) {
        mp_zero(&res); /* OpenSSL: inverse modulo 1 is 0 */
        ok = 1;
    } else if (OK(mp_mod(V(a), V(n), &x)) && OK(mp_invmod(&x, V(n), &res))) {
        ok = 1;
    }
    if (ok) {
        mp_exch(&res, V(out));
    }
    mp_clear_multi(&x, &res, NULL);
    if (!ok) {
        if (ret == NULL) {
            nextssl_bn_BN_free(out);
        }
        return NULL;
    }
    return out;
}

int nextssl_bn_BN_rshift(BIGNUM *r, const BIGNUM *a, int n)
{
    mp_int t;
    int ok = 0, neg;
    if (r == NULL || a == NULL || n < 0) {
        return 0;
    }
    neg = mp_isneg(V(a)) ? 1 : 0;
    if (!OK(mp_init(&t))) {
        return 0;
    }
    /* BIGNUM is sign-magnitude: shift the magnitude, keep the sign (zero stays non-negative) */
    if (OK(mp_abs(V(a), &t)) && OK(mp_div_2d(&t, n, &t, NULL)) && (!neg || OK(mp_neg(&t, &t)))) {
        mp_exch(&t, V(r));
        ok = 1;
    }
    mp_clear(&t);
    return ok;
}

int nextssl_bn_BN_lshift1(BIGNUM *r, const BIGNUM *a)
{
    return r != NULL && a != NULL && OK(mp_mul_2(V(a), V(r)));
}

/* ---- compare / bits ---- */
int nextssl_bn_BN_cmp(const BIGNUM *a, const BIGNUM *b)
{
    return (int)mp_cmp(V(a), V(b));
}

int nextssl_bn_BN_is_zero(const BIGNUM *a)
{
    return mp_iszero(V(a)) ? 1 : 0;
}

int nextssl_bn_BN_is_one(const BIGNUM *a)
{
    return mp_cmp_d(V(a), 1) == MP_EQ ? 1 : 0;
}

int nextssl_bn_BN_is_negative(const BIGNUM *a)
{
    return mp_isneg(V(a)) ? 1 : 0;
}

int nextssl_bn_BN_is_bit_set(const BIGNUM *a, int n)
{
    if (a == NULL || n < 0) {
        return 0;
    }
    return s_mp_get_bit(V(a), (unsigned)n) ? 1 : 0; /* bit of the magnitude, like OpenSSL */
}

int nextssl_bn_BN_set_bit(BIGNUM *a, int n)
{
    mp_int t, p;
    int ok = 0, neg;
    if (a == NULL || n < 0) {
        return 0;
    }
    neg = mp_isneg(V(a)) ? 1 : 0;
    if (!OK(mp_init_multi(&t, &p, NULL))) {
        return 0;
    }
    if (OK(mp_abs(V(a), &t))) {
        ok = 1;
        if (!s_mp_get_bit(&t, (unsigned)n)) {
            ok = OK(mp_2expt(&p, n)) && OK(mp_add(&t, &p, &t));
        }
        if (ok && neg) {
            ok = OK(mp_neg(&t, &t));
        }
    }
    if (ok) {
        mp_exch(&t, V(a));
    }
    mp_clear_multi(&t, &p, NULL);
    return ok;
}

int nextssl_bn_BN_num_bits(const BIGNUM *a)
{
    return mp_count_bits(V(a)); /* bits of the magnitude, 0 for zero */
}

/* ---- big-endian byte conversion ---- */
int nextssl_bn_BN_bn2bin(const BIGNUM *a, unsigned char *to)
{
    size_t n, w = 0;
    if (a == NULL || to == NULL) {
        return 0;
    }
    n = mp_ubin_size(V(a)); /* magnitude only, 0 bytes for zero */
    if (n != 0 && !OK(mp_to_ubin(V(a), to, n, &w))) {
        return 0;
    }
    return (int)n;
}

BIGNUM *nextssl_bn_BN_bin2bn(const unsigned char *s, int len, BIGNUM *ret)
{
    BIGNUM *out = ret;
    if (s == NULL || len < 0) {
        return NULL;
    }
    if (out == NULL && (out = nextssl_bn_BN_new()) == NULL) {
        return NULL;
    }
    if (len == 0) {
        mp_zero(V(out));
        return out;
    }
    if (!OK(mp_from_ubin(V(out), s, (size_t)len))) {
        if (ret == NULL) {
            nextssl_bn_BN_free(out);
        }
        return NULL;
    }
    return out;
}

/* ---- Montgomery ---- */
BN_MONT_CTX *nextssl_bn_BN_MONT_CTX_new(void)
{
    BN_MONT_CTX *m = (BN_MONT_CTX *)calloc(1, sizeof(*m));
    if (m == NULL) {
        return NULL;
    }
    if (!OK(mp_init_multi(&m->n, &m->norm, NULL))) {
        free(m);
        return NULL;
    }
    return m;
}

void nextssl_bn_BN_MONT_CTX_free(BN_MONT_CTX *m)
{
    if (m == NULL) {
        return;
    }
    mp_clear_multi(&m->n, &m->norm, NULL);
    free(m);
}

int nextssl_bn_BN_MONT_CTX_set(BN_MONT_CTX *mont, const BIGNUM *mod, BN_CTX *ctx)
{
    (void)ctx;
    if (mont == NULL || !pos_modulus(mod) || mp_iseven(V(mod))) {
        return 0; /* Montgomery needs an odd, positive modulus */
    }
    mont->set = 0;
    if (!OK(mp_copy(V(mod), &mont->n)) || !OK(mp_montgomery_setup(&mont->n, &mont->rho)) ||
        !OK(mp_montgomery_calc_normalization(&mont->norm, &mont->n))) {
        return 0;
    }
    mont->set = 1;
    return 1;
}

int nextssl_bn_BN_to_montgomery(BIGNUM *r, const BIGNUM *a, BN_MONT_CTX *mont, BN_CTX *ctx)
{
    (void)ctx;
    if (r == NULL || a == NULL || mont == NULL || !mont->set) {
        return 0;
    }
    return OK(mp_mulmod(V(a), &mont->norm, &mont->n, V(r))); /* a * R mod n */
}

int nextssl_bn_BN_from_montgomery(BIGNUM *r, const BIGNUM *a, BN_MONT_CTX *mont, BN_CTX *ctx)
{
    mp_int t;
    int ok = 0;
    (void)ctx;
    if (r == NULL || a == NULL || mont == NULL || !mont->set || !OK(mp_init(&t))) {
        return 0;
    }
    if (OK(mp_mod(V(a), &mont->n, &t)) && OK(mp_montgomery_reduce(&t, &mont->n, mont->rho))) {
        mp_exch(&t, V(r)); /* a * R^-1 mod n */
        ok = 1;
    }
    mp_clear(&t);
    return ok;
}

int nextssl_bn_BN_mod_mul_montgomery(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, BN_MONT_CTX *mont, BN_CTX *ctx)
{
    mp_int t;
    int ok = 0;
    (void)ctx;
    if (r == NULL || a == NULL || b == NULL || mont == NULL || !mont->set) {
        return 0;
    }
    /* inputs must already be reduced (0 <= x < n); anything else is refused instead of silently reduced */
    if (mp_isneg(V(a)) || mp_isneg(V(b)) || mp_cmp_mag(V(a), &mont->n) != MP_LT ||
        mp_cmp_mag(V(b), &mont->n) != MP_LT || !OK(mp_init(&t))) {
        return 0;
    }
    if (OK(mp_mul(V(a), V(b), &t)) && OK(mp_montgomery_reduce(&t, &mont->n, mont->rho))) {
        mp_exch(&t, V(r));
        ok = 1;
    }
    mp_clear(&t);
    return ok;
}

/* ---- primality, randomness ---- */
int nextssl_bn_BN_is_prime_fasttest(const BIGNUM *a, int checks, void (*callback)(int, int, void *), BN_CTX *ctx,
                                    void *cb_arg, int do_trial_division)
{
    mp_bool res = MP_NO;
    (void)ctx;
    (void)cb_arg;
    (void)do_trial_division; /* libtommath always trial-divides first; the result does not depend on it */
    if (a == NULL || callback != NULL || checks < 0) {
        return -1; /* progress callbacks are not supported: refuse, do not ignore */
    }
    if (mp_isneg(V(a))) {
        return 0;
    }
    if (!OK(mp_prime_is_prime(V(a), checks, &res))) {
        return -1;
    }
    return res ? 1 : 0;
}

int nextssl_bn_BN_rand(BIGNUM *rnd, int bits, int top, int bottom)
{
    unsigned char *buf;
    size_t nbytes;
    int ok = 0, mask_bits;
    if (rnd == NULL || bits < 0 || top < -1 || top > 1 || bottom < 0 || bottom > 1) {
        return 0;
    }
    if (bits == 0) {
        mp_zero(V(rnd));
        return 1;
    }
    if (bits == 1 && top > 0) {
        return 0; /* same refusal as OpenSSL: no room for two top bits */
    }
    nbytes = ((size_t)bits + 7) / 8;
    buf = (unsigned char *)malloc(nbytes);
    if (buf == NULL) {
        return 0;
    }
    if (s_mp_rand_source(buf, nbytes) == MP_OKAY) {
        mask_bits = (bits - 1) % 8; /* bit index of the top bit inside the first byte */
        buf[0] &= (unsigned char)(0xFFu >> (7 - mask_bits));
        if (top >= 0) {
            buf[0] |= (unsigned char)(1u << mask_bits);
            if (top == 1) {
                if (mask_bits == 0) {
                    buf[1] |= 0x80u;
                } else {
                    buf[0] |= (unsigned char)(1u << (mask_bits - 1));
                }
            }
        }
        if (bottom) {
            buf[nbytes - 1] |= 1u;
        }
        ok = OK(mp_from_ubin(V(rnd), buf, nbytes));
    }
    memset(buf, 0, nbytes);
    free(buf);
    return ok;
}

int nextssl_bn_BN_rand_range(BIGNUM *rnd, const BIGNUM *range)
{
    int bits, i;
    if (rnd == NULL || range == NULL || mp_iszero(V(range)) || mp_isneg(V(range))) {
        return 0;
    }
    if (mp_cmp_d(V(range), 1) == MP_EQ) {
        mp_zero(V(rnd));
        return 1;
    }
    bits = mp_count_bits(V(range));
    for (i = 0; i < 100; i++) { /* rejection sampling: uniform in [0, range) */
        if (!nextssl_bn_BN_rand(rnd, bits, -1, 0)) {
            return 0;
        }
        if (mp_cmp(V(rnd), V(range)) == MP_LT) {
            return 1;
        }
    }
    return 0; /* too many iterations: report failure, as OpenSSL does */
}

int nextssl_bn_BN_GF2m_add(BIGNUM *r, const BIGNUM *a, const BIGNUM *b)
{
    mp_int x, y;
    int ok = 0;
    if (r == NULL || a == NULL || b == NULL || !OK(mp_init_multi(&x, &y, NULL))) {
        return 0;
    }
    /* polynomials over GF(2): addition is XOR of the magnitudes, signs are ignored as in OpenSSL */
    if (OK(mp_abs(V(a), &x)) && OK(mp_abs(V(b), &y)) && OK(mp_xor(&x, &y, V(r)))) {
        ok = 1;
    }
    mp_clear_multi(&x, &y, NULL);
    return ok;
}

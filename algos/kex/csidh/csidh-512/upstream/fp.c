
#include <stddef.h>
#include <string.h>
#include <assert.h>

#include "params.h"
#include "uint.h"
#include "fp.h"

uint64_t *fp_mul_counter = NULL;
uint64_t *fp_sq_counter = NULL;
uint64_t *fp_inv_counter = NULL;
uint64_t *fp_sqt_counter = NULL;

bool fp_eq(fp_t const *x, fp_t const *y)
{
    uint64_t r = 0;
    for (size_t k = 0; k < LIMBS; ++k)
        r |= x->c[k] ^ y->c[k];
    return !r;
}

void fp_set(fp_t *x, uint64_t y)
{
    uint_set((uint_t *) x, y);
    fp_enc(x, (uint_t *) x);
}

static void reduce_once(uint_t *x)
{
    uint_t t;
    if (!uint_sub3(&t, x, &p))
        *x = t;
}

void fp_add3(fp_t *x, fp_t const *y, fp_t const *z)
{
    bool c = uint_add3((uint_t *) x, (uint_t *) y, (uint_t *) z);
    (void) c; assert(!c);
    reduce_once((uint_t *) x);
}

void fp_add2(fp_t *x, fp_t const *y)
{
    fp_add3(x, x, y);
}

void fp_sub3(fp_t *x, fp_t const *y, fp_t const *z)
{
    if (uint_sub3((uint_t *) x, (uint_t *) y, (uint_t *) z))
        uint_add3((uint_t *) x, (uint_t *) x, &p);
}

void fp_sub2(fp_t *x, fp_t const *y)
{
    fp_sub3(x, x, y);
}


/* Montgomery arithmetic */

void fp_enc(fp_t *x, uint_t const *y)
{
    fp_mul3(x, (fp_t *) y, &r_squared_mod_p);
}

void fp_dec(uint_t *x, fp_t const *y)
{
    fp_mul3((fp_t *) x, y, (fp_t *) &uint_1);
}

void fp_mul3(fp_t *x, fp_t const *y, fp_t const *z)
{
    if (fp_mul_counter) ++*fp_mul_counter;

    uint64_t t[LIMBS + 1] = {0};
    for (size_t k = 0; k < LIMBS; ++k) {
#define r(i) t[(k + (i)) % (LIMBS + 1)]

        uint64_t m = inv_min_p_mod_r * (y->c[k] * z->c[0] + r(0));

        bool c = 0, o = 0;
        for (size_t i = 0; i < LIMBS; ++i) {
            __uint128_t u = (__uint128_t) m * p.c[i];
            o = __builtin_add_overflow(r(i), o, &r(i));
            o |= __builtin_add_overflow(r(i), (uint64_t) u, &r(i));
            c = __builtin_add_overflow(r(i+1), c, &r(i+1));
            c |= __builtin_add_overflow(r(i+1), (uint64_t) (u >> 64), &r(i+1));
        }
        o = __builtin_add_overflow(r(LIMBS), o, &r(LIMBS));
        assert(!c && !o);

        c = o = 0;
        for (size_t i = 0; i < LIMBS; ++i) {
            __uint128_t u = (__uint128_t) y->c[k] * z->c[i];
            o = __builtin_add_overflow(r(i), o, &r(i));
            o |= __builtin_add_overflow(r(i), (uint64_t) u, &r(i));
            c = __builtin_add_overflow(r(i+1), c, &r(i+1));
            c |= __builtin_add_overflow(r(i+1), (uint64_t) (u >> 64), &r(i+1));
        }
        o = __builtin_add_overflow(r(LIMBS), o, &r(LIMBS));
        assert(!c && !o);
#undef r
    }

    for (size_t i = 0; i < LIMBS; ++i)
        x->c[i] = t[(LIMBS + i) % (LIMBS + 1)];

    reduce_once((uint_t *) x);
}


void fp_mul2(fp_t *x, fp_t const *y)
{
    fp_mul3(x, x, y);
}

void fp_sq2(fp_t *x, fp_t const *y)
{
    if (fp_sq_counter) ++*fp_sq_counter;
    uint64_t *mulcnt = fp_mul_counter;
    fp_mul_counter = NULL;
    fp_mul3(x, y, y);
    fp_mul_counter = mulcnt;
}

void fp_sq1(fp_t *x)
{
    fp_sq2(x, x);
}

/* (obviously) not constant time in the exponent */
static void fp_pow(fp_t *x, uint_t const *e)
{
    fp_t y = *x;
    *x = fp_1;
    for (size_t k = 0; k < LIMBS; ++k) {
        uint64_t t = e->c[k];
        for (size_t i = 0; i < 64; ++i, t >>= 1) {
            if (t & 1)
                fp_mul2(x, &y);
            fp_sq1(&y);
        }
    }
}

void fp_inv(fp_t *x)
{
    if (fp_inv_counter) ++*fp_inv_counter;
    uint64_t *mulcnt = fp_mul_counter;
    fp_mul_counter = NULL;
    fp_pow(x, &p_minus_2);
    fp_mul_counter = mulcnt;
}

bool fp_issquare(fp_t *x)
{
    if (fp_sqt_counter) ++*fp_sqt_counter;
    uint64_t *mulcnt = fp_mul_counter;
    fp_mul_counter = NULL;
    fp_pow(x, &p_minus_1_halves);
    fp_mul_counter = mulcnt;
    return !memcmp(x, &fp_1, sizeof(fp_t));
}


void fp_random(fp_t *x)
{
    uint_random((uint_t *) x, &p);
}


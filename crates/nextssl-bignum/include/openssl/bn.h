/* NextSSL compat layer, routes to libtommath.
 *
 * Not OpenSSL: a NextSSL-owned <openssl/bn.h> subset whose functions (glue/ns_bn.c) call libtommath. Exports are
 * prefixed `nextssl_bn_` (CLAUDE.md rule 8); the OpenSSL names below are macros mapping to them.
 *
 * BIGNUM, BN_CTX and BN_MONT_CTX are opaque (OpenSSL 1.1+ style): code that reads BIGNUM fields (->d, ->top,
 * ->neg) does not compile. Not covered: BN_FLG_CONSTTIME / BN_set_flags / BN_with_flags (libtommath has no
 * constant-time modular arithmetic; the symbols are left undeclared so use fails at compile time instead of being
 * ignored), BN_GF2m_mod_mul / BN_GF2m_mod_inv / any other GF(2^m) arithmetic, BN_generate_prime*, BN_gcd, BN_sqr,
 * BN_div, BN_nnmod, BN_mod_exp_mont, BN_GENCB, and the whole RSA_* API (RSA is a primitive: it comes from OpenSSL's
 * crypto/rsa, verbatim, not from this layer).
 * Montgomery values use libtommath's R = 2^(digit_bits * digits(n)), not OpenSSL's word-based R: values are valid
 * between BN_to_montgomery and BN_from_montgomery of the same BN_MONT_CTX only.
 */
#ifndef NEXTSSL_BIGNUM_OPENSSL_BN_H
#define NEXTSSL_BIGNUM_OPENSSL_BN_H

#include <stddef.h>

#include "../nextssl_bignum.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN64)
typedef unsigned long long BN_ULONG;
#elif defined(__LP64__) || defined(_LP64)
typedef unsigned long BN_ULONG;
#else
typedef unsigned int BN_ULONG;
#endif

typedef struct nextssl_bn_st BIGNUM;
typedef struct nextssl_bn_ctx_st BN_CTX;
typedef struct nextssl_bn_mont_ctx_st BN_MONT_CTX;

BIGNUM *nextssl_bn_BN_new(void);
void nextssl_bn_BN_free(BIGNUM *a);
void nextssl_bn_BN_clear_free(BIGNUM *a);
BIGNUM *nextssl_bn_BN_copy(BIGNUM *a, const BIGNUM *b);

BN_CTX *nextssl_bn_BN_CTX_new(void);
void nextssl_bn_BN_CTX_free(BN_CTX *c);
void nextssl_bn_BN_CTX_start(BN_CTX *c);
BIGNUM *nextssl_bn_BN_CTX_get(BN_CTX *c);
void nextssl_bn_BN_CTX_end(BN_CTX *c);

int nextssl_bn_BN_set_word(BIGNUM *a, BN_ULONG w);
int nextssl_bn_BN_add_word(BIGNUM *a, BN_ULONG w);
int nextssl_bn_BN_sub_word(BIGNUM *a, BN_ULONG w);
int nextssl_bn_BN_add(BIGNUM *r, const BIGNUM *a, const BIGNUM *b);
int nextssl_bn_BN_mul(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, BN_CTX *ctx);
int nextssl_bn_BN_mod(BIGNUM *rem, const BIGNUM *a, const BIGNUM *m, BN_CTX *ctx);
int nextssl_bn_BN_mod_mul(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, const BIGNUM *m, BN_CTX *ctx);
int nextssl_bn_BN_mod_sub(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, const BIGNUM *m, BN_CTX *ctx);
int nextssl_bn_BN_mod_exp(BIGNUM *r, const BIGNUM *a, const BIGNUM *p, const BIGNUM *m, BN_CTX *ctx);
BIGNUM *nextssl_bn_BN_mod_inverse(BIGNUM *ret, const BIGNUM *a, const BIGNUM *n, BN_CTX *ctx);
int nextssl_bn_BN_rshift(BIGNUM *r, const BIGNUM *a, int n);
int nextssl_bn_BN_lshift1(BIGNUM *r, const BIGNUM *a);

int nextssl_bn_BN_cmp(const BIGNUM *a, const BIGNUM *b);
int nextssl_bn_BN_is_zero(const BIGNUM *a);
int nextssl_bn_BN_is_one(const BIGNUM *a);
int nextssl_bn_BN_is_negative(const BIGNUM *a);
int nextssl_bn_BN_is_bit_set(const BIGNUM *a, int n);
int nextssl_bn_BN_set_bit(BIGNUM *a, int n);
int nextssl_bn_BN_num_bits(const BIGNUM *a);

int nextssl_bn_BN_bn2bin(const BIGNUM *a, unsigned char *to);
BIGNUM *nextssl_bn_BN_bin2bn(const unsigned char *s, int len, BIGNUM *ret);

BN_MONT_CTX *nextssl_bn_BN_MONT_CTX_new(void);
void nextssl_bn_BN_MONT_CTX_free(BN_MONT_CTX *m);
int nextssl_bn_BN_MONT_CTX_set(BN_MONT_CTX *mont, const BIGNUM *mod, BN_CTX *ctx);
int nextssl_bn_BN_to_montgomery(BIGNUM *r, const BIGNUM *a, BN_MONT_CTX *mont, BN_CTX *ctx);
int nextssl_bn_BN_from_montgomery(BIGNUM *r, const BIGNUM *a, BN_MONT_CTX *mont, BN_CTX *ctx);
int nextssl_bn_BN_mod_mul_montgomery(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, BN_MONT_CTX *mont, BN_CTX *ctx);

/* returns 1 probably prime, 0 composite, -1 error (also: a non-NULL progress callback, which is not supported) */
int nextssl_bn_BN_is_prime_fasttest(const BIGNUM *a, int checks, void (*callback)(int, int, void *), BN_CTX *ctx,
                                    void *cb_arg, int do_trial_division);
int nextssl_bn_BN_rand(BIGNUM *rnd, int bits, int top, int bottom);
int nextssl_bn_BN_rand_range(BIGNUM *rnd, const BIGNUM *range);

int nextssl_bn_BN_GF2m_add(BIGNUM *r, const BIGNUM *a, const BIGNUM *b);

#define BN_new nextssl_bn_BN_new
#define BN_free nextssl_bn_BN_free
#define BN_clear_free nextssl_bn_BN_clear_free
#define BN_copy nextssl_bn_BN_copy
#define BN_CTX_new nextssl_bn_BN_CTX_new
#define BN_CTX_free nextssl_bn_BN_CTX_free
#define BN_CTX_start nextssl_bn_BN_CTX_start
#define BN_CTX_get nextssl_bn_BN_CTX_get
#define BN_CTX_end nextssl_bn_BN_CTX_end
#define BN_set_word nextssl_bn_BN_set_word
#define BN_add_word nextssl_bn_BN_add_word
#define BN_sub_word nextssl_bn_BN_sub_word
#define BN_add nextssl_bn_BN_add
#define BN_mul nextssl_bn_BN_mul
#define BN_mod nextssl_bn_BN_mod
#define BN_mod_mul nextssl_bn_BN_mod_mul
#define BN_mod_sub nextssl_bn_BN_mod_sub
#define BN_mod_exp nextssl_bn_BN_mod_exp
#define BN_mod_inverse nextssl_bn_BN_mod_inverse
#define BN_rshift nextssl_bn_BN_rshift
#define BN_lshift1 nextssl_bn_BN_lshift1
#define BN_cmp nextssl_bn_BN_cmp
#define BN_is_zero nextssl_bn_BN_is_zero
#define BN_is_one nextssl_bn_BN_is_one
#define BN_is_negative nextssl_bn_BN_is_negative
#define BN_is_bit_set nextssl_bn_BN_is_bit_set
#define BN_set_bit nextssl_bn_BN_set_bit
#define BN_num_bits nextssl_bn_BN_num_bits
#define BN_bn2bin nextssl_bn_BN_bn2bin
#define BN_bin2bn nextssl_bn_BN_bin2bn
#define BN_MONT_CTX_new nextssl_bn_BN_MONT_CTX_new
#define BN_MONT_CTX_free nextssl_bn_BN_MONT_CTX_free
#define BN_MONT_CTX_set nextssl_bn_BN_MONT_CTX_set
#define BN_to_montgomery nextssl_bn_BN_to_montgomery
#define BN_from_montgomery nextssl_bn_BN_from_montgomery
#define BN_mod_mul_montgomery nextssl_bn_BN_mod_mul_montgomery
#define BN_is_prime_fasttest nextssl_bn_BN_is_prime_fasttest
#define BN_rand nextssl_bn_BN_rand
#define BN_rand_range nextssl_bn_BN_rand_range
#define BN_GF2m_add nextssl_bn_BN_GF2m_add

/* macros as in OpenSSL 1.0/1.1 */
#define BN_num_bytes(a) ((BN_num_bits(a) + 7) / 8)
#define BN_prime_checks 0 /* 0 = libtommath picks the number of rounds by size */

#ifdef __cplusplus
}
#endif
#endif /* NEXTSSL_BIGNUM_OPENSSL_BN_H */

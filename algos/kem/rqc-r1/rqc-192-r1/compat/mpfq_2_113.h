/* NextSSL compat header (not upstream code): GF(2^113) with the part of the mpfq API that the upstream uses. mpfq generates
 * x86 code (SSE2, inline assembly, 64-bit unsigned long); this file has the same element layout and results on every target.
 * P = x^113 + x^9 + 1. Multiplication is bit-serial with masks, so its time does not depend on the values. */
#ifndef MPFQ_2_113_H_
#define MPFQ_2_113_H_
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* The Windows C runtime defines min in stdlib.h; the upstream uses it without a definition of its own. */
#ifndef min
#define min(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef GMP_LIMB_BITS
#define GMP_LIMB_BITS 64
typedef uint64_t mp_limb_t;
#endif
#undef MPFQ_
#define MPFQ_(X) mpfq_2_113_ ## X
#define MPFQ_IO_TYPE 0
#define NS_FM 113
#define NS_FN 2
typedef struct { int unused; } mpfq_2_113_field_struct;
typedef mpfq_2_113_field_struct mpfq_2_113_field[1];
typedef uint64_t mpfq_2_113_elt[NS_FN];
typedef uint64_t *mpfq_2_113_dst_elt;
typedef const uint64_t *mpfq_2_113_src_elt;
typedef mpfq_2_113_elt *mpfq_2_113_vec;
#define mpfq_2_113_field_init(f) ((void)((f)->unused = 0))
#define mpfq_2_113_field_clear(f) ((void)0)
#define mpfq_2_113_field_setopt(f, x, y) ((void)(y))
#define mpfq_2_113_init(f, px) ((void)0)
#define mpfq_2_113_clear(f, px) ((void)0)
#define mpfq_2_113_print(...) ((void)0)
#define mpfq_2_113_vec_print(...) ((void)0)
#define NS_FQ(ret) static inline ret
NS_FQ(void) mpfq_2_113_set(const void *K, uint64_t *r, const uint64_t *a) { (void)K; if (r != a) memcpy(r, a, 8 * NS_FN); }
NS_FQ(void) mpfq_2_113_set_zero(const void *K, uint64_t *r) { (void)K; memset(r, 0, 8 * NS_FN); }
NS_FQ(void) mpfq_2_113_set_ui(const void *K, uint64_t *r, uint64_t x) { (void)K; memset(r, 0, 8 * NS_FN); r[0] = x & 1; }
NS_FQ(void) mpfq_2_113_set_uipoly(const void *K, uint64_t *r, uint64_t x) { (void)K; memset(r, 0, 8 * NS_FN); r[0] = x; }
NS_FQ(void) mpfq_2_113_set_uipoly_wide(const void *K, uint64_t *r, const uint64_t *x, unsigned int n) {
    unsigned int i;
    (void)K;
    memset(r, 0, 8 * NS_FN);
    for (i = 0; i < n && i < NS_FN; i++) r[i] = x[i];
    r[NS_FN - 1] &= (1ULL << (NS_FM % 64)) - 1;
}
NS_FQ(int) mpfq_2_113_sscan(const void *K, uint64_t *r, const char *s) { /* the upstream only reads the constant "1" */
    (void)K;
    memset(r, 0, 8 * NS_FN);
    r[0] = strtoul(s, NULL, 16);
    return 1;
}
NS_FQ(void) mpfq_2_113_add(const void *K, uint64_t *r, const uint64_t *a, const uint64_t *b) { int i; (void)K; for (i = 0; i < NS_FN; i++) r[i] = a[i] ^ b[i]; }
#define mpfq_2_113_sub(K, r, a, b) mpfq_2_113_add(K, r, a, b)
#define mpfq_2_113_neg(K, r, a) mpfq_2_113_set(K, r, a)
NS_FQ(int) mpfq_2_113_cmp(const void *K, const uint64_t *a, const uint64_t *b) {
    int i;
    (void)K;
    for (i = NS_FN - 1; i >= 0; i--) if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
    return 0;
}
NS_FQ(int) mpfq_2_113_is_zero(const void *K, const uint64_t *a) { uint64_t d = 0; int i; (void)K; for (i = 0; i < NS_FN; i++) d |= a[i]; return d == 0; }
NS_FQ(void) mpfq_2_113_mul(const void *K, uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t t[NS_FN] = {0}, m;
    int i, j;
    (void)K;
    for (i = NS_FM - 1; i >= 0; i--) {
        for (j = NS_FN - 1; j > 0; j--) t[j] = t[j] << 1 | t[j - 1] >> 63;
        t[0] <<= 1;
        m = 0 - (t[NS_FM / 64] >> (NS_FM % 64) & 1);
        t[NS_FM / 64] &= (1ULL << (NS_FM % 64)) - 1;
        t[0] ^= m & 0x201ULL;
        m = 0 - (b[i / 64] >> (i % 64) & 1);
        for (j = 0; j < NS_FN; j++) t[j] ^= m & a[j];
    }
    memcpy(r, t, sizeof t);
}
NS_FQ(void) mpfq_2_113_sqr(const void *K, uint64_t *r, const uint64_t *a) { mpfq_2_113_mul(K, r, a, a); }
NS_FQ(void) mpfq_2_113_sqrt(const void *K, uint64_t *r, const uint64_t *a) {
    int i;
    mpfq_2_113_set(K, r, a);
    for (i = 1; i < NS_FM; i++) mpfq_2_113_mul(K, r, r, r);
}
NS_FQ(int) mpfq_2_113_inv(const void *K, uint64_t *r, const uint64_t *a) { /* a^(2^m - 2); 0 gives 0 */
    uint64_t x[NS_FN], t[NS_FN];
    int i;
    memcpy(x, a, sizeof x);
    memcpy(t, a, sizeof t);
    for (i = 2; i < NS_FM; i++) {
        mpfq_2_113_mul(K, t, t, t);
        mpfq_2_113_mul(K, t, t, x);
    }
    mpfq_2_113_mul(K, r, t, t);
    return !mpfq_2_113_is_zero(K, x);
}
NS_FQ(void) mpfq_2_113_pow(const void *K, uint64_t *r, const uint64_t *a, const unsigned long *e, size_t n) {
    uint64_t x[NS_FN], t[NS_FN] = {1};
    size_t i = n * sizeof(unsigned long) * 8;
    memcpy(x, a, sizeof x);
    while (i--) {
        mpfq_2_113_mul(K, t, t, t);
        if (e[i / (sizeof(unsigned long) * 8)] >> (i % (sizeof(unsigned long) * 8)) & 1) mpfq_2_113_mul(K, t, t, x);
    }
    memcpy(r, t, sizeof t);
}
#define mpfq_2_113_vec_init(K, v, n) (*(v) = (mpfq_2_113_vec)calloc((n), sizeof(mpfq_2_113_elt)))
#define mpfq_2_113_vec_clear(K, v, n) free(*(v))
NS_FQ(void) mpfq_2_113_vec_set(const void *K, mpfq_2_113_elt *r, const mpfq_2_113_elt *a, size_t n) { (void)K; if (r != a) memcpy(r, a, n * sizeof *a); }
#define mpfq_2_113_vec_neg(K, r, a, n) mpfq_2_113_vec_set(K, r, a, n)
NS_FQ(void) mpfq_2_113_vec_set_zero(const void *K, mpfq_2_113_elt *r, size_t n) { (void)K; memset(r, 0, n * sizeof *r); }
NS_FQ(int) mpfq_2_113_vec_cmp(const void *K, const mpfq_2_113_elt *a, const mpfq_2_113_elt *b, size_t n) {
    size_t i;
    int c;
    for (i = 0; i < n; i++) if ((c = mpfq_2_113_cmp(K, a[i], b[i])) != 0) return c;
    return 0;
}
NS_FQ(void) mpfq_2_113_vec_add(const void *K, mpfq_2_113_elt *r, const mpfq_2_113_elt *a, const mpfq_2_113_elt *b, size_t n) { size_t i; for (i = 0; i < n; i++) mpfq_2_113_add(K, r[i], a[i], b[i]); }
NS_FQ(void) mpfq_2_113_vec_scal_mul(const void *K, mpfq_2_113_elt *r, const mpfq_2_113_elt *a, const uint64_t *x, size_t n) { size_t i; for (i = 0; i < n; i++) mpfq_2_113_mul(K, r[i], a[i], x); }
NS_FQ(void) mpfq_2_113_vec_conv(const void *K, mpfq_2_113_elt *w, const mpfq_2_113_elt *u, size_t n, const mpfq_2_113_elt *v, size_t m) {
    size_t i, j;
    mpfq_2_113_elt t;
    memset(w, 0, (n + m - 1) * sizeof *w);
    for (i = 0; i < n; i++) for (j = 0; j < m; j++) {
        mpfq_2_113_mul(K, t, u[i], v[j]);
        mpfq_2_113_add(K, w[i + j], w[i + j], t);
    }
}
#endif

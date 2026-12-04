/* NextSSL compat header (NOT upstream code, not crypto): <emmintrin.h> for targets without SSE2. The mpfq sources use the GCC
 * vector type __v2di and four SSE2 shifts; on x86 the real header is used, elsewhere (arm64, little-endian only) these
 * lane-wise definitions give the same results (shifts of 64-bit lanes; byte shifts of the whole 128-bit value).
 * NO UPSTREAM PORTABLE PATH: mpfq's multiplication for this field is written only with SSE2 / GCC vector types (checked in
 * mpfq_*.h: no plain-C alternative is shipped), so this is the only way to build it off x86. Used where SSE2 is absent: wasm32, arm64. */
#ifndef NS_COMPAT_EMMINTRIN_H
#define NS_COMPAT_EMMINTRIN_H
#if defined(__SSE2__) || defined(_M_X64) || defined(_M_AMD64)
#include_next <emmintrin.h>
#else
typedef long long __v2di __attribute__((vector_size(16)));
typedef unsigned long long __v2du __attribute__((vector_size(16)));
#define _mm_slli_epi64(a, n) ((__v2di)(((__v2du)(a)) << (n)))
#define _mm_srli_epi64(a, n) ((__v2di)(((__v2du)(a)) >> (n)))
/* whole-register byte shifts, n bytes with 0 < n < 16 (compile-time constant) */
#define _mm_slli_si128(a, n) ((n) >= 8 ? (__v2di){0, (long long)(((__v2du)(a))[0] << (8 * ((n) - 8)))} \
    : (__v2di){(long long)(((__v2du)(a))[0] << (8 * (n))), (long long)((((__v2du)(a))[1] << (8 * (n))) | (((__v2du)(a))[0] >> (64 - 8 * (n))))})
#define _mm_srli_si128(a, n) ((n) >= 8 ? (__v2di){(long long)(((__v2du)(a))[1] >> (8 * ((n) - 8))), 0} \
    : (__v2di){(long long)((((__v2du)(a))[0] >> (8 * (n))) | (((__v2du)(a))[1] << (64 - 8 * (n)))), (long long)(((__v2du)(a))[1] >> (8 * (n)))})
#endif
#endif

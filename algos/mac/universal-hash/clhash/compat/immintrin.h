/* NextSSL compat header (not upstream code): the SSE2/SSSE3/PCLMULQDQ intrinsics clhash.c uses, in portable C. The carry-less
 * product is computed with masks, so its time does not depend on the values. */
#ifndef NS_IMMINTRIN_H
#define NS_IMMINTRIN_H
#include <stdint.h>
#include <string.h>
typedef struct { uint64_t v[2]; } ns_m128i;
#define __m128i ns_m128i
#define NS_F static inline
NS_F ns_m128i ns_set(uint64_t hi, uint64_t lo) { ns_m128i r; r.v[0] = lo; r.v[1] = hi; return r; }
#define _mm_set_epi64x(h, l) ns_set((uint64_t)(h), (uint64_t)(l))
#define _mm_setzero_si128() ns_set(0, 0)
#define _mm_cvtsi64_si128(a) ns_set(0, (uint64_t)(a))
#define _mm_cvtsi128_si64(a) ((a).v[0])
#define _mm_xor_si128(a, b) ns_xor(a, b)
NS_F ns_m128i ns_xor(ns_m128i a, ns_m128i b) { return ns_set(a.v[1] ^ b.v[1], a.v[0] ^ b.v[0]); }
#define _mm_or_si128(a, b) ns_or(a, b)
NS_F ns_m128i ns_or(ns_m128i a, ns_m128i b) { return ns_set(a.v[1] | b.v[1], a.v[0] | b.v[0]); }
#define _mm_and_si128(a, b) ns_and(a, b)
NS_F ns_m128i ns_and(ns_m128i a, ns_m128i b) { return ns_set(a.v[1] & b.v[1], a.v[0] & b.v[0]); }
#define _mm_slli_epi64(a, n) ns_sl(a, n)
NS_F ns_m128i ns_sl(ns_m128i a, int n) { return ns_set(a.v[1] << n, a.v[0] << n); }
#define _mm_srli_epi64(a, n) ns_sr(a, n)
NS_F ns_m128i ns_sr(ns_m128i a, int n) { return ns_set(a.v[1] >> n, a.v[0] >> n); }
/* the upstream shifts whole registers by 8 bytes only */
#define _mm_slli_si128(a, n) ns_set((a).v[0], 0)
#define _mm_srli_si128(a, n) ns_set(0, (a).v[1])
NS_F uint64_t ns_rd(const uint8_t *p) { uint64_t r = 0; int i; for (i = 7; i >= 0; i--) r = r << 8 | p[i]; return r; }
#define _mm_load_si128(p) ns_set(ns_rd((const uint8_t *)(p) + 8), ns_rd((const uint8_t *)(p)))
#define _mm_lddqu_si128(p) _mm_load_si128(p)
#define _mm_loadl_epi64(p) ns_set(0, *(const uint64_t *)(p))
#define _mm_setr_epi32(a, b, c, d) ns_set((uint64_t)(uint32_t)(d) << 32 | (uint32_t)(c), (uint64_t)(uint32_t)(b) << 32 | (uint32_t)(a))
#define _mm_setr_epi8(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p) ns_set(NS_U8(i,j,k,l,m,n,o,p), NS_U8(a,b,c,d,e,f,g,h))
#define NS_B(x, s) ((uint64_t)(uint8_t)(x) << (s))
#define NS_U8(a,b,c,d,e,f,g,h) (NS_B(a, 0) | NS_B(b, 8) | NS_B(c, 16) | NS_B(d, 24) | NS_B(e, 32) | NS_B(f, 40) | NS_B(g, 48) | NS_B(h, 56))
/* table look-up that reads all 16 entries */
#define _mm_shuffle_epi8(t, x) ns_shuf(t, x)
NS_F ns_m128i ns_shuf(ns_m128i t, ns_m128i x) {
    ns_m128i r = ns_set(0, 0); int i, j;
    for (i = 0; i < 16; i++) {
        unsigned q = (unsigned)(x.v[i / 8] >> (8 * (i % 8))) & 255; uint64_t o = 0;
        for (j = 0; j < 16; j++) o |= ((t.v[j / 8] >> (8 * (j % 8))) & 255) & (0 - (uint64_t)((((q & 15) ^ (unsigned)j) - 1u) >> 31));
        r.v[i / 8] |= (o & (0 - (uint64_t)((q >> 7) ^ 1))) << (8 * (i % 8));
    }
    return r;
}
#define _mm_clmulepi64_si128(a, b, i) ns_clmul((a).v[(i) & 1], (b).v[(i) >> 4 & 1])
NS_F ns_m128i ns_clmul(uint64_t a, uint64_t b) {
    uint64_t lo = 0 - (b & 1) & a, hi = 0; int i;
    for (i = 1; i < 64; i++) { uint64_t m = 0 - (b >> i & 1); lo ^= (a << i) & m; hi ^= (a >> (64 - i)) & m; }
    return ns_set(hi, lo);
}
#endif

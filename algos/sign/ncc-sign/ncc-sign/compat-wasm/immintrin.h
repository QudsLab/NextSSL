/* NextSSL compat (not upstream), wasm32 only. sign.h declares unused extern AVX constants; only the type name is needed. */
#ifndef NS_WASM_IMMINTRIN_H
#define NS_WASM_IMMINTRIN_H
typedef struct { long long v[4]; } __m256i;
#endif

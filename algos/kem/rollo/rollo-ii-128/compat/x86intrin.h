/* NextSSL compat (not upstream code): the reference code includes <x86intrin.h> only for one `bsr` instruction, which
 * upstream.patches replaces with this function (index of the highest set bit of a non-zero word). */
#ifndef NS_COMPAT_X86INTRIN
#define NS_COMPAT_X86INTRIN
#include <stdint.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
static __inline int64_t ns_bsr64(uint64_t x) {
    unsigned long i = 0;
#if defined(_M_X64) || defined(_M_ARM64)
    _BitScanReverse64(&i, x);
    return (int64_t)i;
#else
    if (_BitScanReverse(&i, (unsigned long)(x >> 32))) return (int64_t)i + 32;
    _BitScanReverse(&i, (unsigned long)x);
    return (int64_t)i;
#endif
}
#else
static inline int64_t ns_bsr64(uint64_t x) {
    return 63 - (int64_t)__builtin_clzll(x);
}
#endif
#endif

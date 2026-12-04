/* NextSSL compat (not upstream code): index of the highest set bit; x86-64 keeps the upstream instruction. The caller
 * masks the result for x == 0. */
#ifndef NS_BSR_H
#define NS_BSR_H
#if defined(__x86_64__)
#define NS_BSR(r, x) __asm__ volatile("bsr %1,%0;" : "=r"(r) : "r"(x))
#else
#define NS_BSR(r, x) ((r) = 63 - __builtin_clzll((unsigned long long)(x) | 1ULL))
#endif
#endif

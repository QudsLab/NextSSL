/* NextSSL compat (not upstream code): smu_sum_192 is x86-64 add-with-carry assembly. Other CPUs get the same addition in C. */
#ifndef NS_SMU_H
#define NS_SMU_H
#include <stdint.h>
#if defined(__x86_64__)
#define smu_sum_192(c0, c1, c2, a0, a1, a2) ns_x86_smu_sum_192(c0, c1, c2, a0, a1, a2)
#else
#define smu_sum_192(c0, c1, c2, a0, a1, a2) \
    do { \
        unsigned __int128 ns_t = 0; \
        uint64_t ns_a0 = (uint64_t)(a0); \
        uint64_t ns_a1 = (uint64_t)(a1); \
        uint64_t ns_a2 = (uint64_t)(a2); \
        ns_t = (ns_t >> 64) + (uint64_t)(c0) + ns_a0; (c0) = (uint64_t)ns_t; \
        ns_t = (ns_t >> 64) + (uint64_t)(c1) + ns_a1; (c1) = (uint64_t)ns_t; \
        ns_t = (ns_t >> 64) + (uint64_t)(c2) + ns_a2; (c2) = (uint64_t)ns_t; \
    } while (0);
#endif
#endif

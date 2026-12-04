#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef TEMP_kum_fp_2e127m1_g ns_ty0_kum_fp_swap_2e127m1_g_ym_x8664_asm;
typedef uni_t ns_ty1_kum_fp_swap_2e127m1_g_ym_x8664_asm;
void kum_fp_swap_2e127m1_g_ym_x8664_asm(ns_ty0_kum_fp_swap_2e127m1_g_ym_x8664_asm a0, ns_ty1_kum_fp_swap_2e127m1_g_ym_x8664_asm a1)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
#define NS_RETURN return
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(8*8));  /* movq 8*8(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8*9));  /* movq 8*9(%rdi), %r11 */
    ns_t = r10 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*16)); cf = 0; zf = ns_t == 0; r10 = ns_t;  /* xorq 8*16(%rdi), %r10 */
    ns_t = r11 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*17)); cf = 0; zf = ns_t == 0; r11 = ns_t;  /* xorq 8*17(%rdi), %r11 */
    ns_t = r10 & rsi; cf = 0; zf = ns_t == 0; r10 = ns_t;  /* andq %rsi, %r10 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*8)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*8)) = ns_t;  /* xorq %r10, 8*8(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*9)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*9)) = ns_t;  /* xorq %r11, 8*9(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*16)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*16)) = ns_t;  /* xorq %r10, 8*16(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*17)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*17)) = ns_t;  /* xorq %r11, 8*17(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(8*10));  /* movq 8*10(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8*11));  /* movq 8*11(%rdi), %r11 */
    ns_t = r10 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*18)); cf = 0; zf = ns_t == 0; r10 = ns_t;  /* xorq 8*18(%rdi), %r10 */
    ns_t = r11 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*19)); cf = 0; zf = ns_t == 0; r11 = ns_t;  /* xorq 8*19(%rdi), %r11 */
    ns_t = r10 & rsi; cf = 0; zf = ns_t == 0; r10 = ns_t;  /* andq %rsi, %r10 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*10)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*10)) = ns_t;  /* xorq %r10, 8*10(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*11)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*11)) = ns_t;  /* xorq %r11, 8*11(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*18)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*18)) = ns_t;  /* xorq %r10, 8*18(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*19)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*19)) = ns_t;  /* xorq %r11, 8*19(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(8*12));  /* movq 8*12(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8*13));  /* movq 8*13(%rdi), %r11 */
    ns_t = r10 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*20)); cf = 0; zf = ns_t == 0; r10 = ns_t;  /* xorq 8*20(%rdi), %r10 */
    ns_t = r11 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*21)); cf = 0; zf = ns_t == 0; r11 = ns_t;  /* xorq 8*21(%rdi), %r11 */
    ns_t = r10 & rsi; cf = 0; zf = ns_t == 0; r10 = ns_t;  /* andq %rsi, %r10 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*12)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*12)) = ns_t;  /* xorq %r10, 8*12(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*13)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*13)) = ns_t;  /* xorq %r11, 8*13(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*20)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*20)) = ns_t;  /* xorq %r10, 8*20(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*21)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*21)) = ns_t;  /* xorq %r11, 8*21(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(8*14));  /* movq 8*14(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8*15));  /* movq 8*15(%rdi), %r11 */
    ns_t = r10 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*22)); cf = 0; zf = ns_t == 0; r10 = ns_t;  /* xorq 8*22(%rdi), %r10 */
    ns_t = r11 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*23)); cf = 0; zf = ns_t == 0; r11 = ns_t;  /* xorq 8*23(%rdi), %r11 */
    ns_t = r10 & rsi; cf = 0; zf = ns_t == 0; r10 = ns_t;  /* andq %rsi, %r10 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*14)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*14)) = ns_t;  /* xorq %r10, 8*14(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*15)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*15)) = ns_t;  /* xorq %r11, 8*15(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*22)) ^ r10; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*22)) = ns_t;  /* xorq %r10, 8*22(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*23)) ^ r11; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*23)) = ns_t;  /* xorq %r11, 8*23(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

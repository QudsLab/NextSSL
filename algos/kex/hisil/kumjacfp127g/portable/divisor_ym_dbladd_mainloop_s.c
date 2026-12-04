#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef TEMP_kum_fp_2e127m1_g ns_ty0_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm;
typedef void * ns_ty1_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm;
typedef void * ns_ty2_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm;
typedef uni_t ns_ty3_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm;
typedef CNS_kum_fp_2e127m1_g ns_ty4_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm;
typedef uni ns_ty5_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm;
void kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm(ns_ty0_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm a0, ns_ty1_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm a1, ns_ty2_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm a2, ns_ty3_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm a3, ns_ty4_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm a4, ns_ty5_kum_fp_dbladd_2e127m1_g_ym_mainloop_x8664_asm a5)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
    r9 = (uint64_t)(uintptr_t)a5;
#define NS_RETURN return
    ns_stack[ns_sp++] = rbx;  /* pushq %rbx */
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    ns_MAINLOOP: ;
    r10 = rcx;  /* movq %rcx, %r10 */
    ns_n = (unsigned)((uint64_t)(6)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $6, %r10 */
    r11 = NS_LD(r9 + r10 * 8);  /* movq (%r9,%r10,8), %r11 */
    ns_n = (unsigned)(rcx) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1;  /* btq  %rcx, %r11 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    rbx = NS_LD(rdi + (uint64_t)(int64_t)(8*24));  /* movq 8*24(%rdi), %rbx */
    NS_LD(rdi + (uint64_t)(int64_t)(8*24)) = rax;  /* movq %rax, 8*24(%rdi) */
    ns_t = rbx ^ rax; cf = 0; zf = ns_t == 0; rbx = ns_t;  /* xorq %rax, %rbx */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(8*8));  /* movq 8*8(%rdi), %r12 */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(8*9));  /* movq 8*9(%rdi), %r13 */
    ns_t = r12 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*16)); cf = 0; zf = ns_t == 0; r12 = ns_t;  /* xorq 8*16(%rdi), %r12 */
    ns_t = r13 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*17)); cf = 0; zf = ns_t == 0; r13 = ns_t;  /* xorq 8*17(%rdi), %r13 */
    ns_t = r12 & rbx; cf = 0; zf = ns_t == 0; r12 = ns_t;  /* andq %rbx, %r12 */
    ns_t = r13 & rbx; cf = 0; zf = ns_t == 0; r13 = ns_t;  /* andq %rbx, %r13 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*8)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*8)) = ns_t;  /* xorq %r12, 8*8(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*9)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*9)) = ns_t;  /* xorq %r13, 8*9(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*16)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*16)) = ns_t;  /* xorq %r12, 8*16(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*17)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*17)) = ns_t;  /* xorq %r13, 8*17(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(8*10));  /* movq 8*10(%rdi), %r12 */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(8*11));  /* movq 8*11(%rdi), %r13 */
    ns_t = r12 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*18)); cf = 0; zf = ns_t == 0; r12 = ns_t;  /* xorq 8*18(%rdi), %r12 */
    ns_t = r13 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*19)); cf = 0; zf = ns_t == 0; r13 = ns_t;  /* xorq 8*19(%rdi), %r13 */
    ns_t = r12 & rbx; cf = 0; zf = ns_t == 0; r12 = ns_t;  /* andq %rbx, %r12 */
    ns_t = r13 & rbx; cf = 0; zf = ns_t == 0; r13 = ns_t;  /* andq %rbx, %r13 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*10)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*10)) = ns_t;  /* xorq %r12, 8*10(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*11)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*11)) = ns_t;  /* xorq %r13, 8*11(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*18)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*18)) = ns_t;  /* xorq %r12, 8*18(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*19)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*19)) = ns_t;  /* xorq %r13, 8*19(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(8*12));  /* movq 8*12(%rdi), %r12 */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(8*13));  /* movq 8*13(%rdi), %r13 */
    ns_t = r12 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*20)); cf = 0; zf = ns_t == 0; r12 = ns_t;  /* xorq 8*20(%rdi), %r12 */
    ns_t = r13 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*21)); cf = 0; zf = ns_t == 0; r13 = ns_t;  /* xorq 8*21(%rdi), %r13 */
    ns_t = r12 & rbx; cf = 0; zf = ns_t == 0; r12 = ns_t;  /* andq %rbx, %r12 */
    ns_t = r13 & rbx; cf = 0; zf = ns_t == 0; r13 = ns_t;  /* andq %rbx, %r13 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*12)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*12)) = ns_t;  /* xorq %r12, 8*12(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*13)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*13)) = ns_t;  /* xorq %r13, 8*13(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*20)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*20)) = ns_t;  /* xorq %r12, 8*20(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*21)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*21)) = ns_t;  /* xorq %r13, 8*21(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(8*14));  /* movq 8*14(%rdi), %r12 */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(8*15));  /* movq 8*15(%rdi), %r13 */
    ns_t = r12 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*22)); cf = 0; zf = ns_t == 0; r12 = ns_t;  /* xorq 8*22(%rdi), %r12 */
    ns_t = r13 ^ NS_LD(rdi + (uint64_t)(int64_t)(8*23)); cf = 0; zf = ns_t == 0; r13 = ns_t;  /* xorq 8*23(%rdi), %r13 */
    ns_t = r12 & rbx; cf = 0; zf = ns_t == 0; r12 = ns_t;  /* andq %rbx, %r12 */
    ns_t = r13 & rbx; cf = 0; zf = ns_t == 0; r13 = ns_t;  /* andq %rbx, %r13 */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*14)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*14)) = ns_t;  /* xorq %r12, 8*14(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*15)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*15)) = ns_t;  /* xorq %r13, 8*15(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*22)) ^ r12; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*22)) = ns_t;  /* xorq %r12, 8*22(%rdi) */
    ns_t = NS_LD(rdi + (uint64_t)(int64_t)(8*23)) ^ r13; cf = 0; zf = ns_t == 0; NS_LD(rdi + (uint64_t)(int64_t)(8*23)) = ns_t;  /* xorq %r13, 8*23(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(80)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 80(%rdi), %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(88)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 88(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(rdi + (uint64_t)(int64_t)(80)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 80(%rdi), %rdx */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(rdi + (uint64_t)(int64_t)(88)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 88(%rdi), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(112)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 112(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(120)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 120(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rbx;  /* movq %rbx, 64(%rdi) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = rax;  /* movq %rax, 72(%rdi) */
    rbx = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rdi + (uint64_t)(int64_t)(112)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 112(%rdi), %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(120)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 120(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = r10;  /* movq %r10, 80(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = r12;  /* movq %r12, 96(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = rsi;  /* movq %rsi, 104(%rdi) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = rdx;  /* movq %rdx, 112(%rdi) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = r13;  /* movq %r13, 120(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(144)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 144(%rdi), %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(152)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 152(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(rdi + (uint64_t)(int64_t)(144)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 144(%rdi), %rdx */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(rdi + (uint64_t)(int64_t)(152)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 152(%rdi), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(176)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 176(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(184)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 184(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = rbx;  /* movq %rbx, 128(%rdi) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = rax;  /* movq %rax, 136(%rdi) */
    rbx = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rdi + (uint64_t)(int64_t)(176)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 176(%rdi), %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(184)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 184(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = r10;  /* movq %r10, 144(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = r11;  /* movq %r11, 152(%rdi) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = r12;  /* movq %r12, 160(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = rsi;  /* movq %rsi, 168(%rdi) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = rdx;  /* movq %rdx, 176(%rdi) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = r13;  /* movq %r13, 184(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %r12 */
    ns_w = (ns_u128)r12 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %r12, %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rsi */
    ns_w = (ns_u128)rsi + rsi + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rsi, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    ns_w = (ns_u128)r12 + NS_LD(rdi + (uint64_t)(int64_t)(80)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq 80(%rdi), %r12 */
    ns_w = (ns_u128)rsi + NS_LD(rdi + (uint64_t)(int64_t)(88)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq 88(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi) = r12;  /* movq %r12, (%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = r12;  /* movq %r12, 16(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = rsi;  /* movq %rsi, 24(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(144));  /* movq 144(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = r12;  /* movq %r12, 144(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = rsi;  /* movq %rsi, 152(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = r12;  /* movq %r12, 160(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = rsi;  /* movq %rsi, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(176));  /* movq 176(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(184));  /* movq 184(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(184));  /* movq 184(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = r12;  /* movq %r12, 176(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = rsi;  /* movq %rsi, 184(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(128)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 128(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = r12;  /* movq %r12, 128(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = rsi;  /* movq %rsi, 136(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(144)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 144(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(152)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 152(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(rdi + (uint64_t)(int64_t)(144)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 144(%rdi), %rdx */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(rdi + (uint64_t)(int64_t)(152)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 152(%rdi), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(176)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 176(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(184)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 184(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = rbx;  /* movq %rbx, 128(%rdi) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = rax;  /* movq %rax, 136(%rdi) */
    rbx = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rdi + (uint64_t)(int64_t)(176)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 176(%rdi), %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(184)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 184(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = r10;  /* movq %r10, 144(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = r11;  /* movq %r11, 152(%rdi) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = r12;  /* movq %r12, 160(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = rsi;  /* movq %rsi, 168(%rdi) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = rdx;  /* movq %rdx, 176(%rdi) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = r13;  /* movq %r13, 184(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = r12;  /* movq %r12, 80(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = rsi;  /* movq %rsi, 88(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = r12;  /* movq %r12, 96(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = rsi;  /* movq %rsi, 104(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = r12;  /* movq %r12, 112(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = rsi;  /* movq %rsi, 120(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = r12;  /* movq %r12, 64(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = rsi;  /* movq %rsi, 72(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(80)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 80(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(88)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 88(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(rdi + (uint64_t)(int64_t)(80)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 80(%rdi), %rdx */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(rdi + (uint64_t)(int64_t)(88)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 88(%rdi), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(112)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 112(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(120)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 120(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rbx;  /* movq %rbx, 64(%rdi) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = rax;  /* movq %rax, 72(%rdi) */
    rbx = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rdi + (uint64_t)(int64_t)(112)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 112(%rdi), %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(120)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 120(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = r10;  /* movq %r10, 80(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = r12;  /* movq %r12, 96(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = rsi;  /* movq %rsi, 104(%rdi) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = rdx;  /* movq %rdx, 112(%rdi) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = r13;  /* movq %r13, 120(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    ns_w = (ns_u128)r12 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %r12, %r12 */
    ns_w = (ns_u128)rsi + rsi + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rsi, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = r12;  /* movq %r12, 64(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = rsi;  /* movq %rsi, 72(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = r12;  /* movq %r12, 80(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = rsi;  /* movq %rsi, 88(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = r12;  /* movq %r12, 96(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = rsi;  /* movq %rsi, 104(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(128)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 128(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = r12;  /* movq %r12, 128(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = rsi;  /* movq %rsi, 136(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = r12;  /* movq %r12, 112(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = rsi;  /* movq %rsi, 120(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(144));  /* movq 144(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(144));  /* movq 144(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = r12;  /* movq %r12, 144(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = rsi;  /* movq %rsi, 152(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = r12;  /* movq %r12, 160(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = rsi;  /* movq %rsi, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(80));  /* movq 80(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = r12;  /* movq %r12, 96(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = rsi;  /* movq %rsi, 104(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(176));  /* movq 176(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(176));  /* movq 176(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(184));  /* movq 184(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = r12;  /* movq %r12, 176(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = rsi;  /* movq %rsi, 184(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(96));  /* movq 96(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = r12;  /* movq %r12, 112(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = rsi;  /* movq %rsi, 120(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(144));  /* movq 144(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(112));  /* movq 112(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = r12;  /* movq %r12, 144(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = rsi;  /* movq %rsi, 152(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(128)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 128(%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(128));  /* movq 128(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = r12;  /* movq %r12, 160(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = rsi;  /* movq %rsi, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(176));  /* movq 176(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(184));  /* movq 184(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(144));  /* movq 144(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(184));  /* movq 184(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = r12;  /* movq %r12, 176(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = rsi;  /* movq %rsi, 184(%rdi) */
    ns_t = rcx - 1; zf = ns_t == 0; rcx = ns_t;  /* decq %rcx */
    ns_w = (ns_u128)rcx - (uint64_t)(-1); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0;  /* cmp $-1, %rcx */
    if (!zf) goto ns_MAINLOOP;  /* jne MAINLOOP */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    rbx = ns_stack[--ns_sp];  /* popq %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

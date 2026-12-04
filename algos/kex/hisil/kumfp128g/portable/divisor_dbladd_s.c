#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_kum_fp_dbladd_2e128mc_g_x8664_asm;
typedef uni ns_ty1_kum_fp_dbladd_2e128mc_g_x8664_asm;
typedef uni_t ns_ty2_kum_fp_dbladd_2e128mc_g_x8664_asm;
typedef uni ns_ty3_kum_fp_dbladd_2e128mc_g_x8664_asm;
typedef uni ns_ty4_kum_fp_dbladd_2e128mc_g_x8664_asm;
typedef uni ns_ty5_kum_fp_dbladd_2e128mc_g_x8664_asm;
void kum_fp_dbladd_2e128mc_g_x8664_asm(ns_ty0_kum_fp_dbladd_2e128mc_g_x8664_asm a0, ns_ty1_kum_fp_dbladd_2e128mc_g_x8664_asm a1, ns_ty2_kum_fp_dbladd_2e128mc_g_x8664_asm a2, ns_ty3_kum_fp_dbladd_2e128mc_g_x8664_asm a3, ns_ty4_kum_fp_dbladd_2e128mc_g_x8664_asm a4, ns_ty5_kum_fp_dbladd_2e128mc_g_x8664_asm a5)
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
    ns_stack[ns_sp++] = r15;  /* pushq %r15 */
    ns_stack[ns_sp++] = r14;  /* pushq %r14 */
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_n = (unsigned)((uint64_t)(6)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $6, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    ns_n = (unsigned)((uint64_t)(6)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r11 = ns_t;  /* shlq $6, %r11 */
    ns_w = (ns_u128)rdx - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r11, %rdx */
    r11 = NS_LD(rsi + r10 * 8);  /* movq (%rsi,%r10,8), %r11 */
    ns_n = (unsigned)(rdx) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1;  /* bt %rdx, %r11 */
    r11 = rcx;  /* movq %rcx, %r11 */
    r10 = r8;  /* movq %r8, %r10 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rcx & ns_s);  /* cmovc %rcx, %r10 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r8 & ns_s);  /* cmovc %r8, %r11 */
    r8 = r11;  /* movq %r11, %r8 */
    rcx = r10;  /* movq %r10, %rcx */
    rsi = NS_LD(r9 + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%r9), %rsi */
    r10 = NS_LD(rcx);  /* movq (%rcx), %r10 */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 16(%rcx), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 24(%rcx), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    r12 = NS_LD(rcx);  /* movq (%rcx), %r12 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rcx), %r12 */
    r13 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r13 */
    ns_w = (ns_u128)r13 - NS_LD(rcx + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq 24(%rcx), %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    r14 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r14 */
    ns_w = (ns_u128)r14 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %rsi, %r14 */
    r15 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r15 */
    ns_w = (ns_u128)r15 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq $0, %r15 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r14 + NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq 48(%rcx), %r14 */
    ns_w = (ns_u128)r15 + NS_LD(rcx + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq 56(%rcx), %r15 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r14 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq %rdx, %r14 */
    ns_w = (ns_u128)r15 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq $0, %r15 */
    rax = r10;  /* movq %r10, %rax */
    ns_w = (ns_u128)rax + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r14, %rax */
    rbx = r11;  /* movq %r11, %rbx */
    ns_w = (ns_u128)rbx + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r15, %rbx */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    NS_LD(rcx) = rax;  /* movq %rax, (%rcx) */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rbx;  /* movq %rbx, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 48(%rcx), %rax */
    rbx = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rcx + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq 56(%rcx), %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)r10 - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r14, %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r11 - r15 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %r15, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    r10 = rax;  /* movq %rax, %r10 */
    ns_w = (ns_u128)r10 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r12, %r10 */
    r11 = rbx;  /* movq %rbx, %r11 */
    ns_w = (ns_u128)r11 + r13 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %r13, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rdx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rax, %r12 */
    ns_w = (ns_u128)r13 - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rbx, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%rcx) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%rcx) */
    r10 = NS_LD(r8);  /* movq (%r8), %r10 */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    r11 = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(r8 + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 16(%r8), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(r8 + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 24(%r8), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    r12 = NS_LD(r8);  /* movq (%r8), %r12 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - NS_LD(r8 + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%r8), %r12 */
    r13 = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %r13 */
    ns_w = (ns_u128)r13 - NS_LD(r8 + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq 24(%r8), %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    r14 = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %r14 */
    ns_w = (ns_u128)r14 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %rsi, %r14 */
    r15 = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %r15 */
    ns_w = (ns_u128)r15 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq $0, %r15 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r14 + NS_LD(r8 + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq 48(%r8), %r14 */
    ns_w = (ns_u128)r15 + NS_LD(r8 + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq 56(%r8), %r15 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r14 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq %rdx, %r14 */
    ns_w = (ns_u128)r15 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq $0, %r15 */
    rax = r10;  /* movq %r10, %rax */
    ns_w = (ns_u128)rax + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r14, %rax */
    rbx = r11;  /* movq %r11, %rbx */
    ns_w = (ns_u128)rbx + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r15, %rbx */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    NS_LD(r8) = rax;  /* movq %rax, (%r8) */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = rbx;  /* movq %rbx, 8(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)rax - NS_LD(r8 + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 48(%r8), %rax */
    rbx = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(r8 + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq 56(%r8), %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)r10 - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r14, %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r11 - r15 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %r15, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%r8) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%r8) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    r10 = rax;  /* movq %rax, %r10 */
    ns_w = (ns_u128)r10 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r12, %r10 */
    r11 = rbx;  /* movq %rbx, %r11 */
    ns_w = (ns_u128)r11 + r13 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %r13, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rdx, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%r8) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rax, %r12 */
    ns_w = (ns_u128)r13 - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rbx, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%r8) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%r8) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8) = r10;  /* movq %r10, (%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%r8) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rdi) = r10;  /* movq %r10, (%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx) = r10;  /* movq %r10, (%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%r8) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%r8) */
    r10 = NS_LD(rcx);  /* movq (%rcx), %r10 */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 16(%rcx), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 24(%rcx), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    r12 = NS_LD(rcx);  /* movq (%rcx), %r12 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rcx), %r12 */
    r13 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r13 */
    ns_w = (ns_u128)r13 - NS_LD(rcx + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq 24(%rcx), %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    r14 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r14 */
    ns_w = (ns_u128)r14 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %rsi, %r14 */
    r15 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r15 */
    ns_w = (ns_u128)r15 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq $0, %r15 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r14 + NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq 48(%rcx), %r14 */
    ns_w = (ns_u128)r15 + NS_LD(rcx + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq 56(%rcx), %r15 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r14 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq %rdx, %r14 */
    ns_w = (ns_u128)r15 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq $0, %r15 */
    rax = r10;  /* movq %r10, %rax */
    ns_w = (ns_u128)rax + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r14, %rax */
    rbx = r11;  /* movq %r11, %rbx */
    ns_w = (ns_u128)rbx + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r15, %rbx */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    NS_LD(rcx) = rax;  /* movq %rax, (%rcx) */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rbx;  /* movq %rbx, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 48(%rcx), %rax */
    rbx = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rcx + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq 56(%rcx), %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)r10 - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r14, %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r11 - r15 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %r15, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    r10 = rax;  /* movq %rax, %r10 */
    ns_w = (ns_u128)r10 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r12, %r10 */
    r11 = rbx;  /* movq %rbx, %r11 */
    ns_w = (ns_u128)r11 + r13 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %r13, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rdx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rax, %r12 */
    ns_w = (ns_u128)r13 - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rbx, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%rcx) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%rcx) */
    r10 = NS_LD(r8);  /* movq (%r8), %r10 */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    r11 = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(r8 + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 16(%r8), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(r8 + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 24(%r8), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    r12 = NS_LD(r8);  /* movq (%r8), %r12 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - NS_LD(r8 + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%r8), %r12 */
    r13 = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %r13 */
    ns_w = (ns_u128)r13 - NS_LD(r8 + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq 24(%r8), %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    r14 = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %r14 */
    ns_w = (ns_u128)r14 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %rsi, %r14 */
    r15 = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %r15 */
    ns_w = (ns_u128)r15 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq $0, %r15 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r14 + NS_LD(r8 + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq 48(%r8), %r14 */
    ns_w = (ns_u128)r15 + NS_LD(r8 + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq 56(%r8), %r15 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r14 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq %rdx, %r14 */
    ns_w = (ns_u128)r15 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq $0, %r15 */
    rax = r10;  /* movq %r10, %rax */
    ns_w = (ns_u128)rax + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r14, %rax */
    rbx = r11;  /* movq %r11, %rbx */
    ns_w = (ns_u128)rbx + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r15, %rbx */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    NS_LD(r8) = rax;  /* movq %rax, (%r8) */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = rbx;  /* movq %rbx, 8(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)rax - NS_LD(r8 + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 48(%r8), %rax */
    rbx = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(r8 + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq 56(%r8), %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)r10 - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r14, %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r11 - r15 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %r15, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%r8) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%r8) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    r10 = rax;  /* movq %rax, %r10 */
    ns_w = (ns_u128)r10 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r12, %r10 */
    r11 = rbx;  /* movq %rbx, %r11 */
    ns_w = (ns_u128)r11 + r13 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %r13, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rdx, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%r8) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r12 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rax, %r12 */
    ns_w = (ns_u128)r13 - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rbx, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r12 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rdx, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%r8) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%r8) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx) = r10;  /* movq %r10, (%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rcx) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rcx) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    rax = NS_LD(r8);  /* movq (%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8);  /* movq (%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8) = r10;  /* movq %r10, (%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%r8) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx) = r10;  /* movq %r10, (%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rcx) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(128)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 128(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(128)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 128(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%r9) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    r13 = rdx;  /* movq %rdx, %r13 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r13 = (uint64_t)(0);  /* movq $0, %r13 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r13 */
    ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r13, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%r8) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%r8) */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    r14 = ns_stack[--ns_sp];  /* popq %r14 */
    r15 = ns_stack[--ns_sp];  /* popq %r15 */
    rbx = ns_stack[--ns_sp];  /* popq %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

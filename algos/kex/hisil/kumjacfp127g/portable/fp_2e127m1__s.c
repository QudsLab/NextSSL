#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_fp_dv2_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_dv2_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_dv2_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_dv2_2e127m1_x8664_asm;
void fp_dv2_2e127m1_x8664_asm(ns_ty0_fp_dv2_2e127m1_x8664_asm a0, ns_ty1_fp_dv2_2e127m1_x8664_asm a1, ns_ty2_fp_dv2_2e127m1_x8664_asm a2, ns_ty3_fp_dv2_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r11 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $63, %rax */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_n = (unsigned)((uint64_t)(1)) & 63; ns_t = r11; if (ns_n) { while (ns_n--) { ns_s = ns_t & 1; ns_t = (ns_t >> 1) | ((uint64_t)cf << 63); cf = (unsigned)ns_s; } } r11 = ns_t;  /* rcrq $1, %r11 */
    ns_n = (unsigned)((uint64_t)(1)) & 63; ns_t = r10; if (ns_n) { while (ns_n--) { ns_s = ns_t & 1; ns_t = (ns_t >> 1) | ((uint64_t)cf << 63); cf = (unsigned)ns_s; } } r10 = ns_t;  /* rcrq $1, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_ml2_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_ml2_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_ml2_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_ml2_2e127m1_x8664_asm;
void fp_ml2_2e127m1_x8664_asm(ns_ty0_fp_ml2_2e127m1_x8664_asm a0, ns_ty1_fp_ml2_2e127m1_x8664_asm a1, ns_ty2_fp_ml2_2e127m1_x8664_asm a2, ns_ty3_fp_ml2_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    ns_w = (ns_u128)r10 + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r10, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r11 */
    ns_w = (ns_u128)r11 + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %r11, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_ml3_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_ml3_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_ml3_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_ml3_2e127m1_x8664_asm;
void fp_ml3_2e127m1_x8664_asm(ns_ty0_fp_ml3_2e127m1_x8664_asm a0, ns_ty1_fp_ml3_2e127m1_x8664_asm a1, ns_ty2_fp_ml3_2e127m1_x8664_asm a2, ns_ty3_fp_ml3_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    ns_w = (ns_u128)r10 + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r10, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r11 */
    ns_w = (ns_u128)r11 + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %r11, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    cf = 1;  /* stc */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(8*0)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 8*0(%rcx), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1(%rcx), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_ad1_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_ad1_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_ad1_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_ad1_2e127m1_x8664_asm;
typedef uni_t ns_ty4_fp_ad1_2e127m1_x8664_asm;
void fp_ad1_2e127m1_x8664_asm(ns_ty0_fp_ad1_2e127m1_x8664_asm a0, ns_ty1_fp_ad1_2e127m1_x8664_asm a1, ns_ty2_fp_ad1_2e127m1_x8664_asm a2, ns_ty3_fp_ad1_2e127m1_x8664_asm a3, ns_ty4_fp_ad1_2e127m1_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    cf = 1;  /* stc */
    ns_w = (ns_u128)r8 + NS_LD(rcx + (uint64_t)(int64_t)(8*0)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* adcq 8*0(%rcx), %r8 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)r8 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq $0, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sub_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_sub_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_sub_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_sub_2e127m1_x8664_asm;
typedef uni ns_ty4_fp_sub_2e127m1_x8664_asm;
void fp_sub_2e127m1_x8664_asm(ns_ty0_fp_sub_2e127m1_x8664_asm a0, ns_ty1_fp_sub_2e127m1_x8664_asm a1, ns_ty2_fp_sub_2e127m1_x8664_asm a2, ns_ty3_fp_sub_2e127m1_x8664_asm a3, ns_ty4_fp_sub_2e127m1_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(r8 + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0(%r8), %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(r8 + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1(%r8), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_hdm_2e127m1_x8664_asm;
typedef uni ns_ty1_fp_hdm_2e127m1_x8664_asm;
typedef uni ns_ty2_fp_hdm_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_hdm_2e127m1_x8664_asm;
void fp_hdm_2e127m1_x8664_asm(ns_ty0_fp_hdm_2e127m1_x8664_asm a0, ns_ty1_fp_hdm_2e127m1_x8664_asm a1, ns_ty2_fp_hdm_2e127m1_x8664_asm a2, ns_ty3_fp_hdm_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    ns_stack[ns_sp++] = rbx;  /* push %rbx */
    ns_stack[ns_sp++] = r12;  /* push %r12 */
    ns_stack[ns_sp++] = r13;  /* push %r13 */
    ns_stack[ns_sp++] = r14;  /* push %r14 */
    ns_stack[ns_sp++] = r15;  /* push %r15 */
    cf = 1;  /* stc */
    r8 = NS_LD(rdi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdi), %r8 */
    ns_w = (ns_u128)r8 + NS_LD(rsi + (uint64_t)(int64_t)(8*0)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* adcq 8*0(%rsi), %r8 */
    r9 = NS_LD(rdi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdi), %r9 */
    ns_w = (ns_u128)r9 + NS_LD(rsi + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq 8*1(%rsi), %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)r8 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq $0, %r8 */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    cf = 1;  /* stc */
    r10 = NS_LD(rdx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdx), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(8*0)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 8*0(%rcx), %r10 */
    r11 = NS_LD(rdx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdx), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1(%rcx), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rsi + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0(%rsi), %r12 */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdi), %r13 */
    ns_w = (ns_u128)r13 - NS_LD(rsi + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq 8*1(%rsi), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    r14 = NS_LD(rdx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdx), %r14 */
    ns_w = (ns_u128)r14 - NS_LD(rcx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq 8*0(%rcx), %r14 */
    r15 = NS_LD(rdx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdx), %r15 */
    ns_w = (ns_u128)r15 - NS_LD(rcx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq 8*1(%rcx), %r15 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r15; cf = (ns_t >> ns_n) & 1; r15 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r15 */
    ns_w = (ns_u128)r14 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* sbbq $0, %r14 */
    ns_w = (ns_u128)r15 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq $0, %r15 */
    cf = 1;  /* stc */
    rax = r8;  /* movq %r8, %rax */
    ns_w = (ns_u128)rax + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r10, %rax */
    rbx = r9;  /* movq %r9, %rbx */
    ns_w = (ns_u128)rbx + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r11, %rbx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rbx */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = rax;  /* movq %rax, 8*0(%rdi) */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = rbx;  /* movq %rbx, 8*1(%rdi) */
    ns_w = (ns_u128)r8 - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %r10, %r8 */
    ns_w = (ns_u128)r9 - r11 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq %r11, %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    ns_w = (ns_u128)r8 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq $0, %r8 */
    NS_LD(rsi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rsi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rsi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rsi) */
    cf = 1;  /* stc */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax + r14 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r14, %rax */
    rbx = r13;  /* movq %r13, %rbx */
    ns_w = (ns_u128)rbx + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r15, %rbx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rbx */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = rax;  /* movq %rax, 8*0(%rdx) */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = rbx;  /* movq %rbx, 8*1(%rdx) */
    ns_w = (ns_u128)r12 - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %r14, %r12 */
    ns_w = (ns_u128)r13 - r15 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %r15, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(8*0)) = r12;  /* movq %r12, 8*0(%rcx) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rcx + (uint64_t)(int64_t)(8*1)) = r13;  /* movq %r13, 8*1(%rcx) */
    r15 = ns_stack[--ns_sp];  /* pop %r15 */
    r14 = ns_stack[--ns_sp];  /* pop %r14 */
    r13 = ns_stack[--ns_sp];  /* pop %r13 */
    r12 = ns_stack[--ns_sp];  /* pop %r12 */
    rbx = ns_stack[--ns_sp];  /* pop %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_hdy_2e127m1_x8664_asm;
typedef uni ns_ty1_fp_hdy_2e127m1_x8664_asm;
typedef uni ns_ty2_fp_hdy_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_hdy_2e127m1_x8664_asm;
void fp_hdy_2e127m1_x8664_asm(ns_ty0_fp_hdy_2e127m1_x8664_asm a0, ns_ty1_fp_hdy_2e127m1_x8664_asm a1, ns_ty2_fp_hdy_2e127m1_x8664_asm a2, ns_ty3_fp_hdy_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    ns_stack[ns_sp++] = rbx;  /* push %rbx */
    ns_stack[ns_sp++] = r12;  /* push %r12 */
    ns_stack[ns_sp++] = r13;  /* push %r13 */
    ns_stack[ns_sp++] = r14;  /* push %r14 */
    ns_stack[ns_sp++] = r15;  /* push %r15 */
    r8 = NS_LD(rdi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdi), %r8 */
    ns_w = (ns_u128)r8 - NS_LD(rsi + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq 8*0(%rsi), %r8 */
    r9 = NS_LD(rdi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdi), %r9 */
    ns_w = (ns_u128)r9 - NS_LD(rsi + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq 8*1(%rsi), %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    ns_w = (ns_u128)r8 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq $0, %r8 */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    cf = 1;  /* stc */
    r10 = NS_LD(rdx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdx), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(8*0)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 8*0(%rcx), %r10 */
    r11 = NS_LD(rdx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdx), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1(%rcx), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    cf = 1;  /* stc */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdi), %r12 */
    ns_w = (ns_u128)r12 + NS_LD(rsi + (uint64_t)(int64_t)(8*0)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq 8*0(%rsi), %r12 */
    r13 = NS_LD(rdi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdi), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(rsi + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 8*1(%rsi), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    r14 = NS_LD(rdx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdx), %r14 */
    ns_w = (ns_u128)r14 - NS_LD(rcx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq 8*0(%rcx), %r14 */
    r15 = NS_LD(rdx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdx), %r15 */
    ns_w = (ns_u128)r15 - NS_LD(rcx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq 8*1(%rcx), %r15 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r15; cf = (ns_t >> ns_n) & 1; r15 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r15 */
    ns_w = (ns_u128)r14 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* sbbq $0, %r14 */
    ns_w = (ns_u128)r15 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* sbbq $0, %r15 */
    cf = 1;  /* stc */
    rax = r8;  /* movq %r8, %rax */
    ns_w = (ns_u128)rax + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r10, %rax */
    rbx = r9;  /* movq %r9, %rbx */
    ns_w = (ns_u128)rbx + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r11, %rbx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rbx */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = rax;  /* movq %rax, 8*0(%rdi) */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = rbx;  /* movq %rbx, 8*1(%rdi) */
    ns_w = (ns_u128)r10 - r8; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r8, %r10 */
    ns_w = (ns_u128)r11 - r9 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %r9, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rsi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rsi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rsi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rsi) */
    cf = 1;  /* stc */
    rax = r12;  /* movq %r12, %rax */
    ns_w = (ns_u128)rax + r14 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r14, %rax */
    rbx = r13;  /* movq %r13, %rbx */
    ns_w = (ns_u128)rbx + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r15, %rbx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rbx */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = rax;  /* movq %rax, 8*0(%rdx) */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = rbx;  /* movq %rbx, 8*1(%rdx) */
    ns_w = (ns_u128)r12 - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %r14, %r12 */
    ns_w = (ns_u128)r13 - r15 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %r15, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(8*0)) = r12;  /* movq %r12, 8*0(%rcx) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rcx + (uint64_t)(int64_t)(8*1)) = r13;  /* movq %r13, 8*1(%rcx) */
    r15 = ns_stack[--ns_sp];  /* pop %r15 */
    r14 = ns_stack[--ns_sp];  /* pop %r14 */
    r13 = ns_stack[--ns_sp];  /* pop %r13 */
    r12 = ns_stack[--ns_sp];  /* pop %r12 */
    rbx = ns_stack[--ns_sp];  /* pop %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

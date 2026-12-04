#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_fp_cpy_2e127m1_x8664;
typedef uni ns_ty1_fp_cpy_2e127m1_x8664;
void fp_cpy_2e127m1_x8664(ns_ty0_fp_cpy_2e127m1_x8664 a0, ns_ty1_fp_cpy_2e127m1_x8664 a1)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
#define NS_RETURN return
    r9 = NS_LD(rsi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rsi), %r9 */
    r8 = NS_LD(rsi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rsi), %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_set_1_2e127m1_x8664;
typedef uni_t ns_ty1_fp_set_1_2e127m1_x8664;
void fp_set_1_2e127m1_x8664(ns_ty0_fp_set_1_2e127m1_x8664 a0, ns_ty1_fp_set_1_2e127m1_x8664 a1)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
#define NS_RETURN return
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = rsi;  /* movq %rsi, 8*0(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = (uint64_t)(0);  /* movq $0, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_neg_2e127m1_x8664;
typedef uni ns_ty1_fp_neg_2e127m1_x8664;
void fp_neg_2e127m1_x8664(ns_ty0_fp_neg_2e127m1_x8664 a0, ns_ty1_fp_neg_2e127m1_x8664 a1)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
#define NS_RETURN return
    r8 = (uint64_t)(0);  /* movq $0, %r8 */
    ns_w = (ns_u128)r8 - NS_LD(rsi + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq 8*0(%rsi), %r8 */
    r9 = (uint64_t)(0);  /* movq $0, %r9 */
    ns_w = (ns_u128)r9 - NS_LD(rsi + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq 8*1(%rsi), %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    ns_w = (ns_u128)r8 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq $0, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_add_1_2e127m1_x8664;
typedef uni ns_ty1_fp_add_1_2e127m1_x8664;
typedef uni_t ns_ty2_fp_add_1_2e127m1_x8664;
void fp_add_1_2e127m1_x8664(ns_ty0_fp_add_1_2e127m1_x8664 a0, ns_ty1_fp_add_1_2e127m1_x8664 a1, ns_ty2_fp_add_1_2e127m1_x8664 a2)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
#define NS_RETURN return
    cf = 1;  /* stc */
    ns_w = (ns_u128)rdx + NS_LD(rsi + (uint64_t)(int64_t)(8*0)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 8*0(%rsi), %rdx */
    r9 = NS_LD(rsi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rsi), %r9 */
    ns_w = (ns_u128)r9 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0, %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    cf ^= 1;  /* cmc */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = rdx;  /* movq %rdx, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sub_1_2e127m1_x8664;
typedef uni ns_ty1_fp_sub_1_2e127m1_x8664;
typedef uni_t ns_ty2_fp_sub_1_2e127m1_x8664;
void fp_sub_1_2e127m1_x8664(ns_ty0_fp_sub_1_2e127m1_x8664 a0, ns_ty1_fp_sub_1_2e127m1_x8664 a1, ns_ty2_fp_sub_1_2e127m1_x8664 a2)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
#define NS_RETURN return
    r8 = NS_LD(rsi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rsi), %r8 */
    ns_w = (ns_u128)r8 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %rdx, %r8 */
    r9 = NS_LD(rsi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rsi), %r9 */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    ns_w = (ns_u128)r8 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq $0, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sub_2_2e127m1_x8664;
typedef uni_t ns_ty1_fp_sub_2_2e127m1_x8664;
typedef uni ns_ty2_fp_sub_2_2e127m1_x8664;
void fp_sub_2_2e127m1_x8664(ns_ty0_fp_sub_2_2e127m1_x8664 a0, ns_ty1_fp_sub_2_2e127m1_x8664 a1, ns_ty2_fp_sub_2_2e127m1_x8664 a2)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
#define NS_RETURN return
    r8 = rsi;  /* movq %rsi, %r8 */
    ns_w = (ns_u128)r8 - NS_LD(rdx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq 8*0(%rdx), %r8 */
    r9 = (uint64_t)(0);  /* movq $0, %r9 */
    ns_w = (ns_u128)r9 - NS_LD(rdx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq 8*1(%rdx), %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    ns_w = (ns_u128)r8 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq $0, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mul_2e127m1_x8664;
typedef uni ns_ty1_fp_mul_2e127m1_x8664;
typedef void * ns_ty2_fp_mul_2e127m1_x8664;
typedef uni ns_ty3_fp_mul_2e127m1_x8664;
void fp_mul_2e127m1_x8664(ns_ty0_fp_mul_2e127m1_x8664 a0, ns_ty1_fp_mul_2e127m1_x8664 a1, ns_ty2_fp_mul_2e127m1_x8664 a2, ns_ty3_fp_mul_2e127m1_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    rax = NS_LD(rsi + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rsi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%rcx) */
    r10 = rdx;  /* movq %rdx, %r10 */
    r9 = rax;  /* movq %rax, %r9 */
    rax = NS_LD(rsi + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%rsi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%rcx) */
    ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rax, %r9 */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rsi + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%rsi) */
    ns_w = (ns_u128)r9 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rdx, %r9 */
    r8 = rax;  /* movq %rax, %r8 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rsi + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%rsi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%rcx) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    ns_w = (ns_u128)r8 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* adcq %rax, %r8 */
    ns_w = (ns_u128)r9 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %rdx, %r9 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r9; cf = (ns_t >> ns_n) & 1; r9 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r9 */
    ns_w = (ns_u128)r8 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* adcq $0, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

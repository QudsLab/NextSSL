#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_fp_cpy_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_cpy_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_cpy_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_cpy_2e127m1_x8664_asm;
void fp_cpy_2e127m1_x8664_asm(ns_ty0_fp_cpy_2e127m1_x8664_asm a0, ns_ty1_fp_cpy_2e127m1_x8664_asm a1, ns_ty2_fp_cpy_2e127m1_x8664_asm a2, ns_ty3_fp_cpy_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r11 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_st1_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_st1_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_st1_2e127m1_x8664_asm;
typedef uni_t ns_ty3_fp_st1_2e127m1_x8664_asm;
void fp_st1_2e127m1_x8664_asm(ns_ty0_fp_st1_2e127m1_x8664_asm a0, ns_ty1_fp_st1_2e127m1_x8664_asm a1, ns_ty2_fp_st1_2e127m1_x8664_asm a2, ns_ty3_fp_st1_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = rcx;  /* movq %rcx, 8*0(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = (uint64_t)(0);  /* movq $0, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_neg_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_neg_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_neg_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_neg_2e127m1_x8664_asm;
void fp_neg_2e127m1_x8664_asm(ns_ty0_fp_neg_2e127m1_x8664_asm a0, ns_ty1_fp_neg_2e127m1_x8664_asm a1, ns_ty2_fp_neg_2e127m1_x8664_asm a2, ns_ty3_fp_neg_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0(%rcx), %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rcx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1(%rcx), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sb2_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_sb2_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_sb2_2e127m1_x8664_asm;
typedef uni_t ns_ty3_fp_sb2_2e127m1_x8664_asm;
typedef uni ns_ty4_fp_sb2_2e127m1_x8664_asm;
void fp_sb2_2e127m1_x8664_asm(ns_ty0_fp_sb2_2e127m1_x8664_asm a0, ns_ty1_fp_sb2_2e127m1_x8664_asm a1, ns_ty2_fp_sb2_2e127m1_x8664_asm a2, ns_ty3_fp_sb2_2e127m1_x8664_asm a3, ns_ty4_fp_sb2_2e127m1_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    r10 = rcx;  /* movq %rcx, %r10 */
    ns_w = (ns_u128)r10 - NS_LD(r8 + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0(%r8), %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_w = (ns_u128)r11 - NS_LD(r8 + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1(%r8), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_add_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_add_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_add_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_add_2e127m1_x8664_asm;
typedef uni ns_ty4_fp_add_2e127m1_x8664_asm;
void fp_add_2e127m1_x8664_asm(ns_ty0_fp_add_2e127m1_x8664_asm a0, ns_ty1_fp_add_2e127m1_x8664_asm a1, ns_ty2_fp_add_2e127m1_x8664_asm a2, ns_ty3_fp_add_2e127m1_x8664_asm a3, ns_ty4_fp_add_2e127m1_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    r10 = NS_LD(r8 + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%r8), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0(%rcx), %r10 */
    r11 = NS_LD(r8 + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%r8), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1(%rcx), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sqr_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_sqr_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_sqr_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_sqr_2e127m1_x8664_asm;
void fp_sqr_2e127m1_x8664_asm(ns_ty0_fp_sqr_2e127m1_x8664_asm a0, ns_ty1_fp_sqr_2e127m1_x8664_asm a1, ns_ty2_fp_sqr_2e127m1_x8664_asm a2, ns_ty3_fp_sqr_2e127m1_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    ns_stack[ns_sp++] = rbx;  /* push %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    ns_w = (ns_u128)r11 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %r11, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)rbx + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rbx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%rcx) */
    ns_w = (ns_u128)r11 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rdx, %r11 */
    r10 = rax;  /* movq %rax, %r10 */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%rcx) */
    ns_w = (ns_u128)rax + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rbx, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    rbx = ns_stack[--ns_sp];  /* pop %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mul_2e127m1_x8664_asm;
typedef void * ns_ty1_fp_mul_2e127m1_x8664_asm;
typedef void * ns_ty2_fp_mul_2e127m1_x8664_asm;
typedef uni ns_ty3_fp_mul_2e127m1_x8664_asm;
typedef uni ns_ty4_fp_mul_2e127m1_x8664_asm;
void fp_mul_2e127m1_x8664_asm(ns_ty0_fp_mul_2e127m1_x8664_asm a0, ns_ty1_fp_mul_2e127m1_x8664_asm a1, ns_ty2_fp_mul_2e127m1_x8664_asm a2, ns_ty3_fp_mul_2e127m1_x8664_asm a3, ns_ty4_fp_mul_2e127m1_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    ns_stack[ns_sp++] = rbx;  /* push %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%rcx) */
    rbx = rdx;  /* movq %rdx, %rbx */
    r11 = rax;  /* movq %rax, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%r8) */
    ns_w = (ns_u128)r11 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rdx, %r11 */
    r10 = rax;  /* movq %rax, %r10 */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%rcx) */
    ns_w = (ns_u128)rax + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rbx, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r11;  /* movq %r11, 8*1(%rdi) */
    rbx = ns_stack[--ns_sp];  /* pop %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

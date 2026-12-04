#include "ns_asm2c.h"
#include "_core.h"
#include "finite064.h"

typedef uni ns_ty0_fp_cpy_2e064mc_x8664_asm;
typedef uni_t ns_ty1_fp_cpy_2e064mc_x8664_asm;
typedef void * ns_ty2_fp_cpy_2e064mc_x8664_asm;
typedef uni ns_ty3_fp_cpy_2e064mc_x8664_asm;
void fp_cpy_2e064mc_x8664_asm(ns_ty0_fp_cpy_2e064mc_x8664_asm a0, ns_ty1_fp_cpy_2e064mc_x8664_asm a1, ns_ty2_fp_cpy_2e064mc_x8664_asm a2, ns_ty3_fp_cpy_2e064mc_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_st1_2e064mc_x8664_asm;
typedef uni_t ns_ty1_fp_st1_2e064mc_x8664_asm;
typedef void * ns_ty2_fp_st1_2e064mc_x8664_asm;
typedef uni_t ns_ty3_fp_st1_2e064mc_x8664_asm;
void fp_st1_2e064mc_x8664_asm(ns_ty0_fp_st1_2e064mc_x8664_asm a0, ns_ty1_fp_st1_2e064mc_x8664_asm a1, ns_ty2_fp_st1_2e064mc_x8664_asm a2, ns_ty3_fp_st1_2e064mc_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = rcx;  /* movq %rcx, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_neg_2e064mc_x8664_asm;
typedef uni_t ns_ty1_fp_neg_2e064mc_x8664_asm;
typedef void * ns_ty2_fp_neg_2e064mc_x8664_asm;
typedef uni ns_ty3_fp_neg_2e064mc_x8664_asm;
void fp_neg_2e064mc_x8664_asm(ns_ty0_fp_neg_2e064mc_x8664_asm a0, ns_ty1_fp_neg_2e064mc_x8664_asm a1, ns_ty2_fp_neg_2e064mc_x8664_asm a2, ns_ty3_fp_neg_2e064mc_x8664_asm a3)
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
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r11, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_add_2e064mc_x8664_asm;
typedef uni_t ns_ty1_fp_add_2e064mc_x8664_asm;
typedef void * ns_ty2_fp_add_2e064mc_x8664_asm;
typedef uni ns_ty3_fp_add_2e064mc_x8664_asm;
typedef uni ns_ty4_fp_add_2e064mc_x8664_asm;
void fp_add_2e064mc_x8664_asm(ns_ty0_fp_add_2e064mc_x8664_asm a0, ns_ty1_fp_add_2e064mc_x8664_asm a1, ns_ty2_fp_add_2e064mc_x8664_asm a2, ns_ty3_fp_add_2e064mc_x8664_asm a3, ns_ty4_fp_add_2e064mc_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r10 + NS_LD(r8 + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0(%r8), %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %r11 */
    ns_w = (ns_u128)r10 - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r11, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mul_2e064mc_x8664_asm;
typedef uni_t ns_ty1_fp_mul_2e064mc_x8664_asm;
typedef void * ns_ty2_fp_mul_2e064mc_x8664_asm;
typedef uni ns_ty3_fp_mul_2e064mc_x8664_asm;
typedef uni ns_ty4_fp_mul_2e064mc_x8664_asm;
void fp_mul_2e064mc_x8664_asm(ns_ty0_fp_mul_2e064mc_x8664_asm a0, ns_ty1_fp_mul_2e064mc_x8664_asm a1, ns_ty2_fp_mul_2e064mc_x8664_asm a2, ns_ty3_fp_mul_2e064mc_x8664_asm a3, ns_ty4_fp_mul_2e064mc_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r11, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sqr_2e064mc_x8664_asm;
typedef uni_t ns_ty1_fp_sqr_2e064mc_x8664_asm;
typedef void * ns_ty2_fp_sqr_2e064mc_x8664_asm;
typedef uni ns_ty3_fp_sqr_2e064mc_x8664_asm;
void fp_sqr_2e064mc_x8664_asm(ns_ty0_fp_sqr_2e064mc_x8664_asm a0, ns_ty1_fp_sqr_2e064mc_x8664_asm a1, ns_ty2_fp_sqr_2e064mc_x8664_asm a2, ns_ty3_fp_sqr_2e064mc_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r11, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_fp_cpy_2e064mce2_x8664;
typedef uni_t ns_ty1_fp_cpy_2e064mce2_x8664;
typedef void * ns_ty2_fp_cpy_2e064mce2_x8664;
typedef uni ns_ty3_fp_cpy_2e064mce2_x8664;
void fp_cpy_2e064mce2_x8664(ns_ty0_fp_cpy_2e064mce2_x8664 a0, ns_ty1_fp_cpy_2e064mce2_x8664 a1, ns_ty2_fp_cpy_2e064mce2_x8664 a2, ns_ty3_fp_cpy_2e064mce2_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r9 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r9 */
    r8 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_st1_2e064mce2_x8664;
typedef uni_t ns_ty1_fp_st1_2e064mce2_x8664;
typedef void * ns_ty2_fp_st1_2e064mce2_x8664;
typedef uni_t ns_ty3_fp_st1_2e064mce2_x8664;
void fp_st1_2e064mce2_x8664(ns_ty0_fp_st1_2e064mce2_x8664 a0, ns_ty1_fp_st1_2e064mce2_x8664 a1, ns_ty2_fp_st1_2e064mce2_x8664 a2, ns_ty3_fp_st1_2e064mce2_x8664 a3)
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

typedef uni ns_ty0_fp_neg_2e064mce2_x8664;
typedef uni_t ns_ty1_fp_neg_2e064mce2_x8664;
typedef void * ns_ty2_fp_neg_2e064mce2_x8664;
typedef uni ns_ty3_fp_neg_2e064mce2_x8664;
void fp_neg_2e064mce2_x8664(ns_ty0_fp_neg_2e064mce2_x8664 a0, ns_ty1_fp_neg_2e064mce2_x8664 a1, ns_ty2_fp_neg_2e064mce2_x8664 a2, ns_ty3_fp_neg_2e064mce2_x8664 a3)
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
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8*1)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*1(%rcx), %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r11, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r10;  /* movq %r10, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_cjg_2e064mce2_x8664;
typedef uni_t ns_ty1_fp_cjg_2e064mce2_x8664;
typedef void * ns_ty2_fp_cjg_2e064mce2_x8664;
typedef uni ns_ty3_fp_cjg_2e064mce2_x8664;
void fp_cjg_2e064mce2_x8664(ns_ty0_fp_cjg_2e064mce2_x8664 a0, ns_ty1_fp_cjg_2e064mce2_x8664 a1, ns_ty2_fp_cjg_2e064mce2_x8664 a2, ns_ty3_fp_cjg_2e064mce2_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8*1)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*1(%rcx), %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r11, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r10;  /* movq %r10, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mld_2e064mce2_x8664;
typedef uni_t ns_ty1_fp_mld_2e064mce2_x8664;
typedef void * ns_ty2_fp_mld_2e064mce2_x8664;
typedef uni ns_ty3_fp_mld_2e064mce2_x8664;
typedef uni ns_ty4_fp_mld_2e064mce2_x8664;
void fp_mld_2e064mce2_x8664(ns_ty0_fp_mld_2e064mce2_x8664 a0, ns_ty1_fp_mld_2e064mce2_x8664 a1, ns_ty2_fp_mld_2e064mce2_x8664 a2, ns_ty3_fp_mld_2e064mce2_x8664 a3, ns_ty4_fp_mld_2e064mce2_x8664 a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r11, %r10 */
    r13 = r10;  /* movq %r10, %r13 */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r13;  /* movq %r13, 8*1(%rdi) */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mul_2e064mce2_x8664;
typedef uni_t ns_ty1_fp_mul_2e064mce2_x8664;
typedef void * ns_ty2_fp_mul_2e064mce2_x8664;
typedef uni ns_ty3_fp_mul_2e064mce2_x8664;
typedef uni ns_ty4_fp_mul_2e064mce2_x8664;
void fp_mul_2e064mce2_x8664(ns_ty0_fp_mul_2e064mce2_x8664 a0, ns_ty1_fp_mul_2e064mce2_x8664 a1, ns_ty2_fp_mul_2e064mce2_x8664 a2, ns_ty3_fp_mul_2e064mce2_x8664 a3, ns_ty4_fp_mul_2e064mce2_x8664 a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*1)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r11, %r10 */
    r13 = r10;  /* movq %r10, %r13 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*1)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1(%r8) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r10 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %r11, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r10;  /* movq %r10, 8*0(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r13;  /* movq %r13, 8*1(%rdi) */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

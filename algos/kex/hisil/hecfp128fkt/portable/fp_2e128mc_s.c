#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_fp_cpy_2e128mc_x8664;
typedef uni ns_ty1_fp_cpy_2e128mc_x8664;
void fp_cpy_2e128mc_x8664(ns_ty0_fp_cpy_2e128mc_x8664 a0, ns_ty1_fp_cpy_2e128mc_x8664 a1)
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

typedef uni ns_ty0_fp_set_1_2e128mc_x8664;
typedef uni_t ns_ty1_fp_set_1_2e128mc_x8664;
void fp_set_1_2e128mc_x8664(ns_ty0_fp_set_1_2e128mc_x8664 a0, ns_ty1_fp_set_1_2e128mc_x8664 a1)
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

typedef uni ns_ty0_fp_add_1_2e128mc_x8664;
typedef uni_t ns_ty1_fp_add_1_2e128mc_x8664;
typedef uni ns_ty2_fp_add_1_2e128mc_x8664;
typedef uni_t ns_ty3_fp_add_1_2e128mc_x8664;
void fp_add_1_2e128mc_x8664(ns_ty0_fp_add_1_2e128mc_x8664 a0, ns_ty1_fp_add_1_2e128mc_x8664 a1, ns_ty2_fp_add_1_2e128mc_x8664 a2, ns_ty3_fp_add_1_2e128mc_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r8 = rsi;  /* movq %rsi, %r8 */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r8 + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %rcx, %r8 */
    r9 = (uint64_t)(0);  /* movq $0, %r9 */
    ns_w = (ns_u128)r9 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0, %r9 */
    ns_w = (ns_u128)r8 + NS_LD(rdx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq 8*0(%rdx), %r8 */
    ns_w = (ns_u128)r9 + NS_LD(rdx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq 8*1(%rdx), %r9 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %r10 */
    ns_w = (ns_u128)r8 - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %r10, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sub_2_2e128mc_x8664;
typedef uni_t ns_ty1_fp_sub_2_2e128mc_x8664;
typedef uni_t ns_ty2_fp_sub_2_2e128mc_x8664;
typedef uni ns_ty3_fp_sub_2_2e128mc_x8664;
void fp_sub_2_2e128mc_x8664(ns_ty0_fp_sub_2_2e128mc_x8664 a0, ns_ty1_fp_sub_2_2e128mc_x8664 a1, ns_ty2_fp_sub_2_2e128mc_x8664 a2, ns_ty3_fp_sub_2_2e128mc_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r8 = rdx;  /* movq %rdx, %r8 */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r8 - NS_LD(rcx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq 8*0(%rcx), %r8 */
    r9 = (uint64_t)(0);  /* movq $0, %r9 */
    ns_w = (ns_u128)r9 - NS_LD(rcx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq 8*1(%rcx), %r9 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r10 */
    ns_w = (ns_u128)r8 - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %r10, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_dv2_2e128mc_x8664;
typedef uni_t ns_ty1_fp_dv2_2e128mc_x8664;
typedef uni ns_ty2_fp_dv2_2e128mc_x8664;
void fp_dv2_2e128mc_x8664(ns_ty0_fp_dv2_2e128mc_x8664 a0, ns_ty1_fp_dv2_2e128mc_x8664 a1, ns_ty2_fp_dv2_2e128mc_x8664 a2)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
#define NS_RETURN return
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    r11 = (uint64_t)(0x8000000000000000);  /* movq $0x8000000000000000, %r11 */
    r9 = NS_LD(rdx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdx), %r9 */
    ns_n = (unsigned)((uint64_t)(1)) & 63; ns_t = r9; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r9 = ns_t;  /* shrq $1, %r9 */
    r8 = NS_LD(rdx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdx), %r8 */
    ns_n = (unsigned)((uint64_t)(1)) & 63; ns_t = r8; if (ns_n) { while (ns_n--) { ns_s = ns_t & 1; ns_t = (ns_t >> 1) | ((uint64_t)cf << 63); cf = (unsigned)ns_s; } } r8 = ns_t;  /* rcrq $1, %r8 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r10 & ns_s);  /* cmovnc %r10, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r10 */
    ns_w = (ns_u128)r8 - r10 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* sbbq %r10, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - r11 - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq %r11, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_ml2_2e128mc_x8664;
typedef uni_t ns_ty1_fp_ml2_2e128mc_x8664;
typedef uni ns_ty2_fp_ml2_2e128mc_x8664;
void fp_ml2_2e128mc_x8664(ns_ty0_fp_ml2_2e128mc_x8664 a0, ns_ty1_fp_ml2_2e128mc_x8664 a1, ns_ty2_fp_ml2_2e128mc_x8664 a2)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
#define NS_RETURN return
    r8 = rsi;  /* movq %rsi, %r8 */
    ns_w = (ns_u128)r8 + NS_LD(rdx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq 8*0(%rdx), %r8 */
    r9 = (uint64_t)(0);  /* movq $0, %r9 */
    ns_w = (ns_u128)r9 + NS_LD(rdx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq 8*1(%rdx), %r9 */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r8 + NS_LD(rdx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq 8*0(%rdx), %r8 */
    ns_w = (ns_u128)r9 + NS_LD(rdx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq 8*1(%rdx), %r9 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %r10 */
    ns_w = (ns_u128)r8 - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %r10, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_add_2e128mc_x8664;
typedef uni_t ns_ty1_fp_add_2e128mc_x8664;
typedef uni ns_ty2_fp_add_2e128mc_x8664;
typedef uni ns_ty3_fp_add_2e128mc_x8664;
void fp_add_2e128mc_x8664(ns_ty0_fp_add_2e128mc_x8664 a0, ns_ty1_fp_add_2e128mc_x8664 a1, ns_ty2_fp_add_2e128mc_x8664 a2, ns_ty3_fp_add_2e128mc_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r8 = rsi;  /* movq %rsi, %r8 */
    ns_w = (ns_u128)r8 + NS_LD(rcx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq 8*0(%rcx), %r8 */
    r9 = (uint64_t)(0);  /* movq $0, %r9 */
    ns_w = (ns_u128)r9 + NS_LD(rcx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq 8*1(%rcx), %r9 */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r8 + NS_LD(rdx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq 8*0(%rdx), %r8 */
    ns_w = (ns_u128)r9 + NS_LD(rdx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq 8*1(%rdx), %r9 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %r10 */
    ns_w = (ns_u128)r8 - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %r10, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sub_2e128mc_x8664;
typedef uni_t ns_ty1_fp_sub_2e128mc_x8664;
typedef uni ns_ty2_fp_sub_2e128mc_x8664;
typedef uni ns_ty3_fp_sub_2e128mc_x8664;
void fp_sub_2e128mc_x8664(ns_ty0_fp_sub_2e128mc_x8664 a0, ns_ty1_fp_sub_2e128mc_x8664 a1, ns_ty2_fp_sub_2e128mc_x8664 a2, ns_ty3_fp_sub_2e128mc_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r8 = NS_LD(rdx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rdx), %r8 */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r8 - NS_LD(rcx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq 8*0(%rcx), %r8 */
    r9 = NS_LD(rdx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rdx), %r9 */
    ns_w = (ns_u128)r9 - NS_LD(rcx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq 8*1(%rcx), %r9 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r10 */
    ns_w = (ns_u128)r8 - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %r10, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mld_2e128mc_x8664;
typedef uni_t ns_ty1_fp_mld_2e128mc_x8664;
typedef void * ns_ty2_fp_mld_2e128mc_x8664;
typedef uni_t ns_ty3_fp_mld_2e128mc_x8664;
typedef uni ns_ty4_fp_mld_2e128mc_x8664;
void fp_mld_2e128mc_x8664(ns_ty0_fp_mld_2e128mc_x8664 a0, ns_ty1_fp_mld_2e128mc_x8664 a1, ns_ty2_fp_mld_2e128mc_x8664 a2, ns_ty3_fp_mld_2e128mc_x8664 a3, ns_ty4_fp_mld_2e128mc_x8664 a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    ns_stack[ns_sp++] = r12;  /* push %r12 */
    ns_stack[ns_sp++] = r13;  /* push %r13 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)rcx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rcx */
    r12 = rax;  /* movq %rax, %r12 */
    rdi = rdx;  /* movq %rdx, %rdi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)rcx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rcx */
    ns_w = (ns_u128)rax + rdi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdi, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %rdx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rdx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rdx */
    ns_w = (ns_u128)r12 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %rax, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0x0, %r13 */
    rcx = (rcx & ~0xffULL) | (((uint64_t)(0x0)) & 0xffULL);  /* mov $0x0, %cl */
    ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x0) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x0, %cl */
    r10 = r12;  /* movq %r12, %r10 */
    ns_w = (ns_u128)r12 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %rsi, %r12 */
    r11 = r13;  /* movq %r13, %r11 */
    ns_w = (ns_u128)r13 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0x0, %r13 */
    ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x1) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x1, %cl */
    ns_n = (unsigned)((uint64_t)(0x2)) & 31; ns_t = (rcx & 0xffULL); if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rcx = (rcx & ~0xffULL) | ((ns_t) & 0xffULL);  /* shr $0x2, %cl */
    ns_s = 0 - (uint64_t)(!cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (r10 & ns_s);  /* cmovnc %r10, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r12;  /* movq %r12, 8*0(%rdi) */
    ns_s = 0 - (uint64_t)(!cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (r11 & ns_s);  /* cmovnc %r11, %r13 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r13;  /* movq %r13, 8*1(%rdi) */
    r13 = ns_stack[--ns_sp];  /* pop %r13 */
    r12 = ns_stack[--ns_sp];  /* pop %r12 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mul_2e128mc_x8664;
typedef uni_t ns_ty1_fp_mul_2e128mc_x8664;
typedef void * ns_ty2_fp_mul_2e128mc_x8664;
typedef uni ns_ty3_fp_mul_2e128mc_x8664;
typedef uni ns_ty4_fp_mul_2e128mc_x8664;
void fp_mul_2e128mc_x8664(ns_ty0_fp_mul_2e128mc_x8664 a0, ns_ty1_fp_mul_2e128mc_x8664 a1, ns_ty2_fp_mul_2e128mc_x8664 a2, ns_ty3_fp_mul_2e128mc_x8664 a3, ns_ty4_fp_mul_2e128mc_x8664 a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    ns_stack[ns_sp++] = r12;  /* push %r12 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %rax */
    r9 = rdx;  /* movq %rdx, %r9 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*1)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    r11 = rdx;  /* movq %rdx, %r11 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*1)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1(%r8) */
    ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rax, %r9 */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %rax */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rax, %r9 */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rax, %r9 */
    r11 = rdx;  /* movq %rdx, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = r10;  /* movq %r10, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r12 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %rax, %r12 */
    ns_w = (ns_u128)r9 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %rdx, %r9 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r12 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %rax, %r12 */
    ns_w = (ns_u128)r9 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %rdx, %r9 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r12 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %r11, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r12;  /* movq %r12, 8*0(%rdi) */
    ns_w = (ns_u128)r9 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    r12 = ns_stack[--ns_sp];  /* pop %r12 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_sqr_2e128mc_x8664;
typedef uni_t ns_ty1_fp_sqr_2e128mc_x8664;
typedef void * ns_ty2_fp_sqr_2e128mc_x8664;
typedef uni ns_ty3_fp_sqr_2e128mc_x8664;
void fp_sqr_2e128mc_x8664(ns_ty0_fp_sqr_2e128mc_x8664 a0, ns_ty1_fp_sqr_2e128mc_x8664 a1, ns_ty2_fp_sqr_2e128mc_x8664 a2, ns_ty3_fp_sqr_2e128mc_x8664 a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%rcx) */
    r8 = rax;  /* movq %rax, %r8 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%rcx), %rax */
    r9 = rdx;  /* movq %rdx, %r9 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%rcx), %rax */
    r11 = rdx;  /* movq %rdx, %r11 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8*1)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1(%rcx) */
    ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rax, %r9 */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rax, %r9 */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %rax, %r9 */
    r11 = rdx;  /* movq %rdx, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = r10;  /* movq %r10, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r8 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %rax, %r8 */
    ns_w = (ns_u128)r9 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %rdx, %r9 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r8 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %rax, %r8 */
    ns_w = (ns_u128)r9 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %rdx, %r9 */
    r11 = (uint64_t)(0);  /* movq $0, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r11 */
    ns_w = (ns_u128)r8 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %r11, %r8 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %r8, 8*0(%rdi) */
    ns_w = (ns_u128)r9 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0, %r9 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %r9, 8*1(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

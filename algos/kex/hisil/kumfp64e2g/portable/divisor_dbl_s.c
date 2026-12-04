#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_kum_fp_dbl_2e064mce2_g_x8664_asm;
typedef void * ns_ty1_kum_fp_dbl_2e064mce2_g_x8664_asm;
typedef void * ns_ty2_kum_fp_dbl_2e064mce2_g_x8664_asm;
typedef uni ns_ty3_kum_fp_dbl_2e064mce2_g_x8664_asm;
typedef void * ns_ty4_kum_fp_dbl_2e064mce2_g_x8664_asm;
typedef uni ns_ty5_kum_fp_dbl_2e064mce2_g_x8664_asm;
void kum_fp_dbl_2e064mce2_g_x8664_asm(ns_ty0_kum_fp_dbl_2e064mce2_g_x8664_asm a0, ns_ty1_kum_fp_dbl_2e064mce2_g_x8664_asm a1, ns_ty2_kum_fp_dbl_2e064mce2_g_x8664_asm a2, ns_ty3_kum_fp_dbl_2e064mce2_g_x8664_asm a3, ns_ty4_kum_fp_dbl_2e064mce2_g_x8664_asm a4, ns_ty5_kum_fp_dbl_2e064mce2_g_x8664_asm a5)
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
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = r14;  /* pushq %r14 */
    ns_stack[ns_sp++] = r15;  /* pushq %r15 */
    rsi = NS_LD(r9 + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%r9), %rsi */
    r10 = NS_LD(rcx);  /* movq (%rcx), %r10 */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 16(%rcx), %r10 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r10 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rax, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r11 */
    ns_w = (ns_u128)r11 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rsi, %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 24(%rcx), %r11 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r11 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq %rax, %r11 */
    r14 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r14 */
    ns_w = (ns_u128)r14 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %rsi, %r14 */
    ns_w = (ns_u128)r14 + NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq 48(%rcx), %r14 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r14 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq %rax, %r14 */
    r15 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r15 */
    ns_w = (ns_u128)r15 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* addq %rsi, %r15 */
    ns_w = (ns_u128)r15 + NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* addq 56(%rcx), %r15 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r15 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* subq %rax, %r15 */
    r12 = NS_LD(rcx);  /* movq (%rcx), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r12 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rax, %r12 */
    r12 = r12;  /* movq %r12, %r12 */
    r13 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r13 */
    ns_w = (ns_u128)r13 - NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* subq 24(%rcx), %r13 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r13 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* subq %rax, %r13 */
    rdx = r10;  /* movq %r10, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r14, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx) = rdx;  /* movq %rdx, (%rcx) */
    rdx = r11;  /* movq %r11, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r15; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r15, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rdx;  /* movq %rdx, 8(%rcx) */
    rdx = r10;  /* movq %r10, %rdx */
    ns_w = (ns_u128)rdx - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r14, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = rdx;  /* movq %rdx, 16(%rcx) */
    rdx = r11;  /* movq %r11, %rdx */
    ns_w = (ns_u128)rdx - r15; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r15, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = rdx;  /* movq %rdx, 24(%rcx) */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 48(%rcx), %r10 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r10 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rax, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 56(%rcx), %r11 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r11 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq %rax, %r11 */
    rdx = r12;  /* movq %r12, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r10, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = rdx;  /* movq %rdx, 32(%rcx) */
    rdx = r13;  /* movq %r13, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r11, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = rdx;  /* movq %rdx, 40(%rcx) */
    rdx = r12;  /* movq %r12, %rdx */
    ns_w = (ns_u128)rdx - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r10, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = rdx;  /* movq %rdx, 48(%rcx) */
    rdx = r13;  /* movq %r13, %rdx */
    ns_w = (ns_u128)rdx - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r11, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = rdx;  /* movq %rdx, 56(%rcx) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx);  /* movq (%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 8(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx) = r10;  /* movq %r10, (%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 24(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 24(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 40(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 40(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 56(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 56(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    r10 = NS_LD(rcx);  /* movq (%rcx), %r10 */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 16(%rcx), %r10 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r10 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rax, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r11 */
    ns_w = (ns_u128)r11 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rsi, %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 24(%rcx), %r11 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r11 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq %rax, %r11 */
    r14 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r14 */
    ns_w = (ns_u128)r14 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %rsi, %r14 */
    ns_w = (ns_u128)r14 + NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq 48(%rcx), %r14 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r14 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* subq %rax, %r14 */
    r15 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r15 */
    ns_w = (ns_u128)r15 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* addq %rsi, %r15 */
    ns_w = (ns_u128)r15 + NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* addq 56(%rcx), %r15 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)r15 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* subq %rax, %r15 */
    r12 = NS_LD(rcx);  /* movq (%rcx), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r12 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rax, %r12 */
    r12 = r12;  /* movq %r12, %r12 */
    r13 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r13 */
    ns_w = (ns_u128)r13 - NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* subq 24(%rcx), %r13 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r13 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* subq %rax, %r13 */
    rdx = r10;  /* movq %r10, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r14, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx) = rdx;  /* movq %rdx, (%rcx) */
    rdx = r11;  /* movq %r11, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r15; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r15, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rdx;  /* movq %rdx, 8(%rcx) */
    rdx = r10;  /* movq %r10, %rdx */
    ns_w = (ns_u128)rdx - r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r14, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = rdx;  /* movq %rdx, 16(%rcx) */
    rdx = r11;  /* movq %r11, %rdx */
    ns_w = (ns_u128)rdx - r15; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r15, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = rdx;  /* movq %rdx, 24(%rcx) */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 48(%rcx), %r10 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r10 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rax, %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 56(%rcx), %r11 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)r11 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq %rax, %r11 */
    rdx = r12;  /* movq %r12, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r10, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = rdx;  /* movq %rdx, 32(%rcx) */
    rdx = r13;  /* movq %r13, %rdx */
    ns_w = (ns_u128)rdx + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %rsi, %rdx */
    ns_w = (ns_u128)rdx + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r11, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = rdx;  /* movq %rdx, 40(%rcx) */
    rdx = r12;  /* movq %r12, %rdx */
    ns_w = (ns_u128)rdx - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r10, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = rdx;  /* movq %rdx, 48(%rcx) */
    rdx = r13;  /* movq %r13, %rdx */
    ns_w = (ns_u128)rdx - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r11, %rdx */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = rax; rax = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rax */
    ns_w = (ns_u128)rdx - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rax, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = rdx;  /* movq %rdx, 56(%rcx) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx);  /* movq (%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 8(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx) = r10;  /* movq %r10, (%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 24(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 24(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 40(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 40(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r11 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rbx, %r11 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 56(%rcx), %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rbx, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rsi, %rax */
    ns_w = (ns_u128)rax + NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 56(%rcx), %rax */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rbx */
    ns_w = (ns_u128)rax - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx) = r10;  /* movq %r10, (%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %r12 */
    rax = (uint64_t)(0);  /* movq $0, %rax */
    ns_w = (ns_u128)rax - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r12, %rax */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)rax - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r9) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    r12 = (uint64_t)(0);  /* movq $0, %r12 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %r12 */
    rax = rbx;  /* movq %rbx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)rdx + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* addq %r12, %rdx */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    rax = rdx;  /* movq %rdx, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    rbx = (uint64_t)(0);  /* movq $0, %rbx */
    ns_s = 0 - (uint64_t)(cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rbx */
    ns_w = (ns_u128)r10 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rbx, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    r15 = ns_stack[--ns_sp];  /* popq %r15 */
    r14 = ns_stack[--ns_sp];  /* popq %r14 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    rbx = ns_stack[--ns_sp];  /* popq %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

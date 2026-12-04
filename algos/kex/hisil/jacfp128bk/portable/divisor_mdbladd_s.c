#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef TEMP_hec_fp_2e128mc ns_ty0_hec_fp_mdbladd_2e128mc_g2i_jac_x8664_asm;
typedef DIV_hec_fp_2e128mc ns_ty1_hec_fp_mdbladd_2e128mc_g2i_jac_x8664_asm;
void hec_fp_mdbladd_2e128mc_g2i_jac_x8664_asm(ns_ty0_hec_fp_mdbladd_2e128mc_g2i_jac_x8664_asm a0, ns_ty1_hec_fp_mdbladd_2e128mc_g2i_jac_x8664_asm a1)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
#define NS_RETURN return
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = rbx;  /* pushq %rbx */
    ns_stack[ns_sp++] = rbp;  /* pushq %rbp */
    rbp = rsi;  /* movq %rsi, %rbp */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(8*84));  /* movq 8*84(%rdi), %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)) = r10;  /* movq %r10, 8*0+8*62(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) = r11;  /* movq %r11, 8*1+8*62(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)) = r10;  /* movq %r10, 8*0+8*58(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) = r11;  /* movq %r11, 8*1+8*58(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62));  /* movq 8*0+8*62(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62));  /* movq 8*1+8*62(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62));  /* movq 8*0+8*62(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)) = r10;  /* movq %r10, 8*0+8*60(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)) = r11;  /* movq %r11, 8*1+8*60(%rdi) */
    rax = NS_LD(rbp);  /* movq (%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(8));  /* movq 8(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rbp);  /* movq (%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(8));  /* movq 8(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)) = r10;  /* movq %r10, 8*0+8*64(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)) = r11;  /* movq %r11, 8*1+8*64(%rdi) */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(16));  /* movq 16(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(24));  /* movq 24(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(16));  /* movq 16(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(24));  /* movq 24(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)) = r10;  /* movq %r10, 8*0+8*66(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)) = r11;  /* movq %r11, 8*1+8*66(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)) = r10;  /* movq %r10, 8*0+8*56(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)) = r11;  /* movq %r11, 8*1+8*56(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)) = r10;  /* movq %r10, 8*0+8*54(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)) = r11;  /* movq %r11, 8*1+8*54(%rdi) */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(32));  /* movq 32(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(40));  /* movq 40(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(32));  /* movq 32(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(40));  /* movq 40(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68)) = r10;  /* movq %r10, 8*0+8*68(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68)) = r11;  /* movq %r11, 8*1+8*68(%rdi) */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(48));  /* movq 48(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*54(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(56));  /* movq 56(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*54(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(48));  /* movq 48(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*54(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(56));  /* movq 56(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*54(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*70)) = r10;  /* movq %r10, 8*0+8*70(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*70)) = r11;  /* movq %r11, 8*1+8*70(%rdi) */
    r10 = NS_LD(rdi);  /* movq (%rdi), %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*64(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*64(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r10;  /* movq %r10, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = r11;  /* movq %r11, 8*1+8*32(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*66(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*66(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r10;  /* movq %r10, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = r11;  /* movq %r11, 8*1+8*34(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*68(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*68(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r10;  /* movq %r10, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = r11;  /* movq %r11, 8*1+8*36(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*70)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*70(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*70)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*70(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)) = r10;  /* movq %r10, 8*0+8*38(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) = r11;  /* movq %r11, 8*1+8*38(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*64(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*64(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*64(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*64(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r10;  /* movq %r10, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = r11;  /* movq %r11, 8*1+8*40(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*34(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*34(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r10;  /* movq %r10, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = r11;  /* movq %r11, 8*1+8*42(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*66(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*66(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*66(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*66(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r10;  /* movq %r10, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = r11;  /* movq %r11, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r10;  /* movq %r10, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = r11;  /* movq %r11, 8*1+8*46(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r10;  /* movq %r10, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = r11;  /* movq %r11, 8*1+8*48(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*46(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*46(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)) = r10;  /* movq %r10, 8*0+8*50(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)) = r11;  /* movq %r11, 8*1+8*50(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)) = r10;  /* movq %r10, 8*0+8*52(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) = r11;  /* movq %r11, 8*1+8*52(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)) = r10;  /* movq %r10, 8*0+8*54(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)) = r11;  /* movq %r11, 8*1+8*54(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*52(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*52(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)) = r10;  /* movq %r10, 8*0+8*56(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)) = r11;  /* movq %r11, 8*1+8*56(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)) = r10;  /* movq %r10, 8*0+8*58(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) = r11;  /* movq %r11, 8*1+8*58(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*34(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*34(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*34(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*34(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)) = r10;  /* movq %r10, 8*0+8*60(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)) = r11;  /* movq %r11, 8*1+8*60(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*58(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*58(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)) = r10;  /* movq %r10, 8*0+8*62(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) = r11;  /* movq %r11, 8*1+8*62(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r10;  /* movq %r10, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = r11;  /* movq %r11, 8*1+8*32(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r10;  /* movq %r10, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = r11;  /* movq %r11, 8*1+8*34(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r10;  /* movq %r10, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = r11;  /* movq %r11, 8*1+8*36(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56));  /* movq 8*0+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56));  /* movq 8*1+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56));  /* movq 8*0+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56));  /* movq 8*1+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)) = r10;  /* movq %r10, 8*0+8*38(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) = r11;  /* movq %r11, 8*1+8*38(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r10;  /* movq %r10, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = r11;  /* movq %r11, 8*1+8*40(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64));  /* movq 8*0+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64));  /* movq 8*1+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64));  /* movq 8*0+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64));  /* movq 8*1+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r10;  /* movq %r10, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = r11;  /* movq %r11, 8*1+8*42(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*38(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*38(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r10;  /* movq %r10, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = r11;  /* movq %r11, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)) = r10;  /* movq %r10, 8*0+8*64(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)) = r11;  /* movq %r11, 8*1+8*64(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*42(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*42(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r10;  /* movq %r10, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = r11;  /* movq %r11, 8*1+8*46(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)) = r10;  /* movq %r10, 8*0+8*66(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)) = r11;  /* movq %r11, 8*1+8*66(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68));  /* movq 8*0+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68));  /* movq 8*1+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68));  /* movq 8*0+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68));  /* movq 8*1+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r10;  /* movq %r10, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = r11;  /* movq %r11, 8*1+8*48(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68)) = r10;  /* movq %r10, 8*0+8*68(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68)) = r11;  /* movq %r11, 8*1+8*68(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*48(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*48(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)) = r10;  /* movq %r10, 8*0+8*52(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) = r11;  /* movq %r11, 8*1+8*52(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)) = r10;  /* movq %r10, 8*0+8*54(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)) = r11;  /* movq %r11, 8*1+8*54(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = r10;  /* movq %r10, 80(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54));  /* movq 8*0+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54));  /* movq 8*1+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54));  /* movq 8*0+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54));  /* movq 8*1+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*70)) = r10;  /* movq %r10, 8*0+8*70(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*70)) = r11;  /* movq %r11, 8*1+8*70(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = r10;  /* movq %r10, 64(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = r10;  /* movq %r10, 96(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = r11;  /* movq %r11, 104(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64));  /* movq 8*0+8*64(%rdi), %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*44(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64));  /* movq 8*1+8*64(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*44(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)) = r10;  /* movq %r10, 8*0+8*56(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)) = r11;  /* movq %r11, 8*1+8*56(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(96)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 96(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(104)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 104(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)) = r10;  /* movq %r10, 8*0+8*58(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) = r11;  /* movq %r11, 8*1+8*58(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*38(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*38(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi) = r10;  /* movq %r10, (%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*64(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*64(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)) = r10;  /* movq %r10, 8*0+8*60(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)) = r11;  /* movq %r11, 8*1+8*60(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38));  /* movq 8*1+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38));  /* movq 8*1+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)) = r10;  /* movq %r10, 8*0+8*62(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) = r11;  /* movq %r11, 8*1+8*62(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*46(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*46(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*46(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*46(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r10;  /* movq %r10, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = r11;  /* movq %r11, 8*1+8*32(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*62(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*62(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r10;  /* movq %r10, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = r11;  /* movq %r11, 8*1+8*34(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*52(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*52(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*66(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*66(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r10;  /* movq %r10, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = r11;  /* movq %r11, 8*1+8*34(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r10;  /* movq %r10, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = r11;  /* movq %r11, 8*1+8*40(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*68(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*68(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r10;  /* movq %r10, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = r11;  /* movq %r11, 8*1+8*42(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*34(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*34(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*68(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*68(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r10;  /* movq %r10, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = r11;  /* movq %r11, 8*1+8*36(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r10;  /* movq %r10, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = r11;  /* movq %r11, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r10;  /* movq %r10, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = r11;  /* movq %r11, 8*1+8*46(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*44(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*44(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r10;  /* movq %r10, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = r11;  /* movq %r11, 8*1+8*48(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*70)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*70(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*70)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*70(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*70)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*70(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*70)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*70(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)) = r10;  /* movq %r10, 8*0+8*38(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) = r11;  /* movq %r11, 8*1+8*38(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*64(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60));  /* movq 8*1+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*64(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*64(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60));  /* movq 8*1+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*64(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r10;  /* movq %r10, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = r11;  /* movq %r11, 8*1+8*40(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*34(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*34(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r10;  /* movq %r10, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = r11;  /* movq %r11, 8*1+8*42(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*66(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60));  /* movq 8*1+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*66(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*66(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60));  /* movq 8*1+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*66(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r10;  /* movq %r10, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = r11;  /* movq %r11, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r10;  /* movq %r10, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = r11;  /* movq %r11, 8*1+8*46(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60));  /* movq 8*1+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60));  /* movq 8*1+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r10;  /* movq %r10, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = r11;  /* movq %r11, 8*1+8*48(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*46(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*46(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)) = r10;  /* movq %r10, 8*0+8*50(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)) = r11;  /* movq %r11, 8*1+8*50(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)) = r10;  /* movq %r10, 8*0+8*52(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) = r11;  /* movq %r11, 8*1+8*52(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)) = r10;  /* movq %r10, 8*0+8*54(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)) = r11;  /* movq %r11, 8*1+8*54(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*52(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*52(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)) = r10;  /* movq %r10, 8*0+8*56(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)) = r11;  /* movq %r11, 8*1+8*56(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)) = r10;  /* movq %r10, 8*0+8*58(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) = r11;  /* movq %r11, 8*1+8*58(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*34(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*34(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*34(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*34(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)) = r10;  /* movq %r10, 8*0+8*60(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)) = r11;  /* movq %r11, 8*1+8*60(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*58(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*58(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)) = r10;  /* movq %r10, 8*0+8*62(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) = r11;  /* movq %r11, 8*1+8*62(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r10;  /* movq %r10, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = r11;  /* movq %r11, 8*1+8*32(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r10;  /* movq %r10, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = r11;  /* movq %r11, 8*1+8*34(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r10;  /* movq %r10, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = r11;  /* movq %r11, 8*1+8*36(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56));  /* movq 8*0+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56));  /* movq 8*1+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56));  /* movq 8*0+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56));  /* movq 8*1+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)) = r10;  /* movq %r10, 8*0+8*38(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) = r11;  /* movq %r11, 8*1+8*38(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r10;  /* movq %r10, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = r11;  /* movq %r11, 8*1+8*40(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64));  /* movq 8*0+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64));  /* movq 8*1+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64));  /* movq 8*0+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64));  /* movq 8*1+8*64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r10;  /* movq %r10, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = r11;  /* movq %r11, 8*1+8*42(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*38(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*38(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r10;  /* movq %r10, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = r11;  /* movq %r11, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)) = r10;  /* movq %r10, 8*0+8*64(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)) = r11;  /* movq %r11, 8*1+8*64(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*42(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*42(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r10;  /* movq %r10, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = r11;  /* movq %r11, 8*1+8*46(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)) = r10;  /* movq %r10, 8*0+8*66(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)) = r11;  /* movq %r11, 8*1+8*66(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68));  /* movq 8*0+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68));  /* movq 8*1+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68));  /* movq 8*0+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68));  /* movq 8*1+8*68(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r10;  /* movq %r10, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = r11;  /* movq %r11, 8*1+8*48(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68)) = r10;  /* movq %r10, 8*0+8*68(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68)) = r11;  /* movq %r11, 8*1+8*68(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*48(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*48(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)) = r10;  /* movq %r10, 8*0+8*52(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) = r11;  /* movq %r11, 8*1+8*52(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)) = r10;  /* movq %r10, 8*0+8*54(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)) = r11;  /* movq %r11, 8*1+8*54(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = r10;  /* movq %r10, 80(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54));  /* movq 8*0+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54));  /* movq 8*1+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54));  /* movq 8*0+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54));  /* movq 8*1+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*70)) = r10;  /* movq %r10, 8*0+8*70(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*70)) = r11;  /* movq %r11, 8*1+8*70(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = r10;  /* movq %r10, 64(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = r10;  /* movq %r10, 96(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = r11;  /* movq %r11, 104(%rdi) */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64));  /* movq 8*0+8*64(%rdi), %r10 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*44(%rdi), %r10 */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64));  /* movq 8*1+8*64(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*44(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)) = r10;  /* movq %r10, 8*0+8*56(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)) = r11;  /* movq %r11, 8*1+8*56(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(96)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 96(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(104)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 104(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)) = r10;  /* movq %r10, 8*0+8*58(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) = r11;  /* movq %r11, 8*1+8*58(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*38(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*38(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi) = r10;  /* movq %r10, (%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*64)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*64(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*64)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*64(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)) = r10;  /* movq %r10, 8*0+8*60(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)) = r11;  /* movq %r11, 8*1+8*60(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38));  /* movq 8*1+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38));  /* movq 8*1+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)) = r10;  /* movq %r10, 8*0+8*62(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) = r11;  /* movq %r11, 8*1+8*62(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*46(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*46(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*46(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*46(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r10;  /* movq %r10, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = r11;  /* movq %r11, 8*1+8*32(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*62(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*62(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r10;  /* movq %r10, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = r11;  /* movq %r11, 8*1+8*34(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*52(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*52(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*66)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*66(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*66)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*66(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r10;  /* movq %r10, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = r11;  /* movq %r11, 8*1+8*36(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r10;  /* movq %r10, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = r11;  /* movq %r11, 8*1+8*40(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*68)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*68(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*68)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*68(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r10;  /* movq %r10, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = r11;  /* movq %r11, 8*1+8*42(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*36(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*36(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(32)) = r10;  /* movq %r10, 32(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36));  /* movq 8*0+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36));  /* movq 8*1+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36));  /* movq 8*0+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36));  /* movq 8*1+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r10;  /* movq %r10, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = r11;  /* movq %r11, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r12 = rax;  /* movq %rax, %r12 */
    r13 = rdx;  /* movq %rdx, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rdx, %r12 */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r10;  /* movq %r10, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = r11;  /* movq %r11, 8*1+8*46(%rdi) */
    ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rsi, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8*0+8*44(%rdi), %r10 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*1+8*44(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(!cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovnc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r10;  /* movq %r10, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = r11;  /* movq %r11, 8*1+8*48(%rdi) */
    rdx = (uint64_t)(0);  /* movq $0, %rdx */
    ns_w = (ns_u128)r10 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*70)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*70(%rdi), %r10 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*70)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*1+8*70(%rdi), %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = rdx; rdx = (ns_t & ~ns_s) | (rsi & ns_s);  /* cmovc %rsi, %rdx */
    ns_w = (ns_u128)r10 - rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %rdx, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = r10;  /* movq %r10, 48(%rdi) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rbp = ns_stack[--ns_sp];  /* popq %rbp */
    rbx = ns_stack[--ns_sp];  /* popq %rbx */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

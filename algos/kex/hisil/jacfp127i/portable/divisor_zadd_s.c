#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef TEMP_hec_fp_2e127m1 ns_ty0_hec_fp_zadd_2e127m1_g2i_jac_x8664_asm;
typedef DIV_hec_fp_2e127m1 ns_ty1_hec_fp_zadd_2e127m1_g2i_jac_x8664_asm;
void hec_fp_zadd_2e127m1_g2i_jac_x8664_asm(ns_ty0_hec_fp_zadd_2e127m1_g2i_jac_x8664_asm a0, ns_ty1_hec_fp_zadd_2e127m1_g2i_jac_x8664_asm a1)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
#define NS_RETURN return
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    ns_stack[ns_sp++] = rbp;  /* pushq %rbp */
    rbp = rsi;  /* movq %rsi, %rbp */
    r12 = NS_LD(rdi);  /* movq (%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rbp); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq (%rbp), %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rbp + (uint64_t)(int64_t)(8)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8(%rbp), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r12;  /* movq %r12, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = rsi;  /* movq %rsi, 8*1+8*32(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rbp + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rbp), %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rbp + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 24(%rbp), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r12;  /* movq %r12, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = rsi;  /* movq %rsi, 8*1+8*34(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rbp + (uint64_t)(int64_t)(32)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 32(%rbp), %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rbp + (uint64_t)(int64_t)(40)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 40(%rbp), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r12;  /* movq %r12, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = rsi;  /* movq %rsi, 8*1+8*36(%rdi) */
    r12 = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rbp + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 48(%rbp), %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rbp + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 56(%rbp), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)) = r12;  /* movq %r12, 8*0+8*38(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) = rsi;  /* movq %rsi, 8*1+8*38(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rbp) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rbp) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rbp);  /* movq (%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rbp) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r12;  /* movq %r12, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = rsi;  /* movq %rsi, 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*34(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*34(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r12;  /* movq %r12, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = rsi;  /* movq %rsi, 8*1+8*42(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rbp) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rbp) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(16));  /* movq 16(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rbp) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r12;  /* movq %r12, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = rsi;  /* movq %rsi, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36));  /* movq 8*0+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*34(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r12;  /* movq %r12, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = rsi;  /* movq %rsi, 8*1+8*46(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r12;  /* movq %r12, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = rsi;  /* movq %rsi, 8*1+8*48(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*46(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*46(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)) = r12;  /* movq %r12, 8*0+8*50(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)) = rsi;  /* movq %rsi, 8*1+8*50(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*42(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)) = r12;  /* movq %r12, 8*0+8*52(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) = rsi;  /* movq %rsi, 8*1+8*52(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36));  /* movq 8*0+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*44(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)) = r12;  /* movq %r12, 8*0+8*54(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)) = rsi;  /* movq %rsi, 8*1+8*54(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*52(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*52(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)) = r12;  /* movq %r12, 8*0+8*56(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)) = rsi;  /* movq %rsi, 8*1+8*56(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44));  /* movq 8*0+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*44(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44));  /* movq 8*1+8*44(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)) = r12;  /* movq %r12, 8*0+8*58(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) = rsi;  /* movq %rsi, 8*1+8*58(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42));  /* movq 8*0+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*34(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*34(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*42(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42));  /* movq 8*1+8*42(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*34(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)) = r12;  /* movq %r12, 8*0+8*60(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)) = rsi;  /* movq %rsi, 8*1+8*60(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*58(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*58(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)) = r12;  /* movq %r12, 8*0+8*62(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) = rsi;  /* movq %rsi, 8*1+8*62(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r12;  /* movq %r12, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = rsi;  /* movq %rsi, 8*1+8*32(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50));  /* movq 8*1+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r12;  /* movq %r12, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = rsi;  /* movq %rsi, 8*1+8*34(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32));  /* movq 8*1+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r12;  /* movq %r12, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = rsi;  /* movq %rsi, 8*1+8*36(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56));  /* movq 8*0+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56));  /* movq 8*1+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56));  /* movq 8*1+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)) = r12;  /* movq %r12, 8*0+8*38(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) = rsi;  /* movq %rsi, 8*1+8*38(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34));  /* movq 8*0+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62));  /* movq 8*0+8*62(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*34(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34));  /* movq 8*1+8*34(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r12;  /* movq %r12, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = rsi;  /* movq %rsi, 8*1+8*40(%rdi) */
    rax = NS_LD(rbp);  /* movq (%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(8));  /* movq 8(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rbp) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(8));  /* movq 8(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r12;  /* movq %r12, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = rsi;  /* movq %rsi, 8*1+8*42(%rdi) */
    ns_w = (ns_u128)r12 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq 8*0+8*38(%rdi), %r12 */
    ns_w = (ns_u128)rsi + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq 8*1+8*38(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r12;  /* movq %r12, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = rsi;  /* movq %rsi, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi) = r12;  /* movq %r12, (%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%rdi) */
    ns_w = (ns_u128)r12 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq 8*0+8*42(%rdi), %r12 */
    ns_w = (ns_u128)rsi + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq 8*1+8*42(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r12;  /* movq %r12, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = rsi;  /* movq %rsi, 8*1+8*46(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36));  /* movq 8*0+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*36(%rdi) */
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
    rax = NS_LD(rbp + (uint64_t)(int64_t)(32));  /* movq 32(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(40));  /* movq 40(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40));  /* movq 8*0+8*40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rbp + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rbp) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rbp + (uint64_t)(int64_t)(40));  /* movq 40(%rbp), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r12;  /* movq %r12, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = rsi;  /* movq %rsi, 8*1+8*48(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40));  /* movq 8*0+8*40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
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
    ns_w = (ns_u128)r12 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq 8*0+8*48(%rdi), %r12 */
    ns_w = (ns_u128)rsi + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq 8*1+8*48(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)) = r12;  /* movq %r12, 8*0+8*52(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) = rsi;  /* movq %rsi, 8*1+8*52(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32));  /* movq 8*0+8*32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*32(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)) = r12;  /* movq %r12, 8*0+8*54(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54)) = rsi;  /* movq %rsi, 8*1+8*54(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(80));  /* movq 80(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*62(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62));  /* movq 8*0+8*62(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(88));  /* movq 88(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*62(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(208)) = r12;  /* movq %r12, 208(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(216)) = rsi;  /* movq %rsi, 216(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54));  /* movq 8*0+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54));  /* movq 8*1+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*40(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40));  /* movq 8*0+8*40(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*54)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*54(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*54));  /* movq 8*1+8*54(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*40(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = rsi;  /* movq %rsi, 56(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*50(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*50));  /* movq 8*0+8*50(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*50)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*50(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(192)) = r12;  /* movq %r12, 192(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(200)) = rsi;  /* movq %rsi, 200(%rdi) */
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
    NS_LD(rdi + (uint64_t)(int64_t)(224)) = r12;  /* movq %r12, 224(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(232)) = rsi;  /* movq %rsi, 232(%rdi) */
    r12 = NS_LD(rdi);  /* movq (%rdi), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*44(%rdi), %r12 */
    rsi = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*44(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)) = r12;  /* movq %r12, 8*0+8*56(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)) = rsi;  /* movq %rsi, 8*1+8*56(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(224)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 224(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(232)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 232(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)) = r12;  /* movq %r12, 8*0+8*58(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58)) = rsi;  /* movq %rsi, 8*1+8*58(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*38(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*38(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = r12;  /* movq %r12, 128(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = rsi;  /* movq %rsi, 136(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq (%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)) = r12;  /* movq %r12, 8*0+8*60(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)) = rsi;  /* movq %rsi, 8*1+8*60(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38));  /* movq 8*1+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*56(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*56));  /* movq 8*0+8*56(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38));  /* movq 8*1+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*56(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)) = r12;  /* movq %r12, 8*0+8*62(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) = rsi;  /* movq %rsi, 8*1+8*62(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(224));  /* movq 224(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*46(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(232));  /* movq 232(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*46(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46));  /* movq 8*0+8*46(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(224)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 224(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(232));  /* movq 232(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*46(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*32)) = r12;  /* movq %r12, 8*0+8*32(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*32)) = rsi;  /* movq %rsi, 8*1+8*32(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*62)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*62(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*62)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*62(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*34)) = r12;  /* movq %r12, 8*0+8*34(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*34)) = rsi;  /* movq %rsi, 8*1+8*34(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*52)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*52(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*52)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*52(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = r12;  /* movq %r12, 144(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = rsi;  /* movq %rsi, 152(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 24(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)) = r12;  /* movq %r12, 8*0+8*36(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) = rsi;  /* movq %rsi, 8*1+8*36(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58));  /* movq 8*0+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*58)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*58(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*58));  /* movq 8*1+8*58(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*40)) = r12;  /* movq %r12, 8*0+8*40(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*40)) = rsi;  /* movq %rsi, 8*1+8*40(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(32)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 32(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(40)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 40(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*42)) = r12;  /* movq %r12, 8*0+8*42(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*42)) = rsi;  /* movq %rsi, 8*1+8*42(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 8*0+8*36(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 8*1+8*36(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = r12;  /* movq %r12, 160(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = rsi;  /* movq %rsi, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36));  /* movq 8*0+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36));  /* movq 8*1+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*38(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*38));  /* movq 8*0+8*38(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*36)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*36(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*36));  /* movq 8*1+8*36(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*38)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*38(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)) = r12;  /* movq %r12, 8*0+8*44(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) = rsi;  /* movq %rsi, 8*1+8*44(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(144));  /* movq 144(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*60(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*60));  /* movq 8*0+8*60(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%rdi) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*60)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*60(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*46)) = r12;  /* movq %r12, 8*0+8*46(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*46)) = rsi;  /* movq %rsi, 8*1+8*46(%rdi) */
    ns_w = (ns_u128)r12 + NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*44)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq 8*0+8*44(%rdi), %r12 */
    ns_w = (ns_u128)rsi + NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*44)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq 8*1+8*44(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*48)) = r12;  /* movq %r12, 8*0+8*48(%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*48)) = rsi;  /* movq %rsi, 8*1+8*48(%rdi) */
    ns_w = (ns_u128)r12 - NS_LD(rdi + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 48(%rdi), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rdi + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 56(%rdi), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = r12;  /* movq %r12, 176(%rdi) */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = rsi;  /* movq %rsi, 184(%rdi) */
    rbp = ns_stack[--ns_sp];  /* popq %rbp */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_kum_fp_dbladd_2e127m1_g_ym_x8664_asm;
typedef uni ns_ty1_kum_fp_dbladd_2e127m1_g_ym_x8664_asm;
typedef uni_t ns_ty2_kum_fp_dbladd_2e127m1_g_ym_x8664_asm;
typedef uni ns_ty3_kum_fp_dbladd_2e127m1_g_ym_x8664_asm;
typedef uni ns_ty4_kum_fp_dbladd_2e127m1_g_ym_x8664_asm;
typedef uni ns_ty5_kum_fp_dbladd_2e127m1_g_ym_x8664_asm;
void kum_fp_dbladd_2e127m1_g_ym_x8664_asm(ns_ty0_kum_fp_dbladd_2e127m1_g_ym_x8664_asm a0, ns_ty1_kum_fp_dbladd_2e127m1_g_ym_x8664_asm a1, ns_ty2_kum_fp_dbladd_2e127m1_g_ym_x8664_asm a2, ns_ty3_kum_fp_dbladd_2e127m1_g_ym_x8664_asm a3, ns_ty4_kum_fp_dbladd_2e127m1_g_ym_x8664_asm a4, ns_ty5_kum_fp_dbladd_2e127m1_g_ym_x8664_asm a5)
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
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_n = (unsigned)((uint64_t)(6)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $6, %r10 */
    r11 = r10;  /* movq %r10, %r11 */
    ns_n = (unsigned)((uint64_t)(6)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r11 = ns_t;  /* shlq $6, %r11 */
    ns_w = (ns_u128)rdx - r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %r11, %rdx */
    r11 = NS_LD(rsi + r10 * 8);  /* movq (%rsi,%r10,8), %r11 */
    ns_n = (unsigned)(rdx) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1;  /* btq  %rdx, %r11 */
    r11 = rcx;  /* movq %rcx, %r11 */
    r10 = r8;  /* movq %r8, %r10 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rcx & ns_s);  /* cmovc %rcx, %r10 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r8 & ns_s);  /* cmovc %r8, %r11 */
    r8 = r11;  /* movq %r11, %r8 */
    rcx = r10;  /* movq %r10, %rcx */
    r12 = NS_LD(rcx);  /* movq (%rcx), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rcx), %r12 */
    rsi = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(rcx + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 24(%rcx), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(rcx);  /* movq (%rcx), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(rcx + (uint64_t)(int64_t)(16)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 16(%rcx), %rdx */
    r13 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(rcx + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 24(%rcx), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(48)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 48(%rcx), %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 56(%rcx), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rcx) = rbx;  /* movq %rbx, (%rcx) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rax;  /* movq %rax, 8(%rcx) */
    rbx = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 48(%rcx), %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 56(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%rcx) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = rdx;  /* movq %rdx, 48(%rcx) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%rcx) */
    r12 = NS_LD(r8);  /* movq (%r8), %r12 */
    ns_w = (ns_u128)r12 - NS_LD(r8 + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%r8), %r12 */
    rsi = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %rsi */
    ns_w = (ns_u128)rsi - NS_LD(r8 + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 24(%r8), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(r8);  /* movq (%r8), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(r8 + (uint64_t)(int64_t)(16)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 16(%r8), %rdx */
    r13 = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(r8 + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 24(%r8), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(r8 + (uint64_t)(int64_t)(48)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 48(%r8), %r10 */
    r11 = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(r8 + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 56(%r8), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(r8) = rbx;  /* movq %rbx, (%r8) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = rax;  /* movq %rax, 8(%r8) */
    rbx = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(r8 + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 48(%r8), %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax - NS_LD(r8 + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 56(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%r8) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%r8) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%r8) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = rdx;  /* movq %rdx, 48(%r8) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%r8) */
    r12 = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %r12 */
    ns_w = (ns_u128)r12 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %r12, %r12 */
    rsi = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rsi */
    ns_w = (ns_u128)rsi + rsi + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rsi, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    ns_w = (ns_u128)r12 + NS_LD(rcx + (uint64_t)(int64_t)(16)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq 16(%rcx), %r12 */
    ns_w = (ns_u128)rsi + NS_LD(rcx + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq 24(%rcx), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi) = r12;  /* movq %r12, (%rdi) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%rdi) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r9) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r9) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(16));  /* movq 16(%r9), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r9) */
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
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r9) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r9) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(32));  /* movq 32(%r9), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r9) */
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
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r12;  /* movq %r12, 16(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = rsi;  /* movq %rsi, 24(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = rsi;  /* movq %rsi, 56(%r8) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%r8) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r8);  /* movq (%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8) = r12;  /* movq %r12, (%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%r8) */
    ns_w = (ns_u128)r12 - NS_LD(r8 + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%r8), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(r8 + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 24(%r8), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(r8);  /* movq (%r8), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(r8 + (uint64_t)(int64_t)(16)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 16(%r8), %rdx */
    r13 = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(r8 + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 24(%r8), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(r8 + (uint64_t)(int64_t)(48)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 48(%r8), %r10 */
    r11 = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(r8 + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 56(%r8), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(r8) = rbx;  /* movq %rbx, (%r8) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = rax;  /* movq %rax, 8(%r8) */
    rbx = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(r8 + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 48(%r8), %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax - NS_LD(r8 + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 56(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%r8) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%r8) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%r8) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = rdx;  /* movq %rdx, 48(%r8) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%r8) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r12;  /* movq %r12, 16(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = rsi;  /* movq %rsi, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = rsi;  /* movq %rsi, 56(%rcx) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx) = r12;  /* movq %r12, (%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%rcx) */
    ns_w = (ns_u128)r12 - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq 16(%rcx), %r12 */
    ns_w = (ns_u128)rsi - NS_LD(rcx + (uint64_t)(int64_t)(24)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq 24(%rcx), %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* sbbq $0, %r12 */
    ns_w = (ns_u128)rsi - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* sbbq $0, %rsi */
    rdx = NS_LD(rcx);  /* movq (%rcx), %rdx */
    ns_w = (ns_u128)rdx + NS_LD(rcx + (uint64_t)(int64_t)(16)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq 16(%rcx), %rdx */
    r13 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r13 */
    ns_w = (ns_u128)r13 + NS_LD(rcx + (uint64_t)(int64_t)(24)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq 24(%rcx), %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)r13 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0, %r13 */
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(48)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 48(%rcx), %r10 */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rcx + (uint64_t)(int64_t)(56)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 56(%rcx), %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rbx = r12;  /* movq %r12, %rbx */
    ns_w = (ns_u128)rbx + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %r10, %rbx */
    rax = rsi;  /* movq %rsi, %rax */
    ns_w = (ns_u128)rax + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0, %rbx */
    NS_LD(rcx) = rbx;  /* movq %rbx, (%rcx) */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rax;  /* movq %rax, 8(%rcx) */
    rbx = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rbx */
    ns_w = (ns_u128)rbx - NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* subq 48(%rcx), %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(56)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq 56(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rax */
    ns_w = (ns_u128)rbx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* sbbq $0, %rbx */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_w = (ns_u128)r10 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq %r12, %r10 */
    ns_w = (ns_u128)r11 - rsi - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rsi, %r11 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r11 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rcx) */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    r12 = rdx;  /* movq %rdx, %r12 */
    ns_w = (ns_u128)r12 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rbx, %r12 */
    rsi = r13;  /* movq %r13, %rsi */
    ns_w = (ns_u128)rsi + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rax, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%rcx) */
    ns_w = (ns_u128)rdx - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* subq %rbx, %rdx */
    ns_w = (ns_u128)r13 - rax - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq %rax, %r13 */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = r13; cf = (ns_t >> ns_n) & 1; r13 = ns_t & ~(1ULL << ns_n);  /* btrq $63, %r13 */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = rdx;  /* movq %rdx, 48(%rcx) */
    ns_w = (ns_u128)r13 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* sbbq $0, %r13 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r13;  /* movq %r13, 56(%rcx) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx) = r12;  /* movq %r12, (%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%rcx) */
    ns_w = (ns_u128)r12 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %r12, %r12 */
    ns_w = (ns_u128)rsi + rsi + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rsi, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx) = r12;  /* movq %r12, (%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = r12;  /* movq %r12, 16(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = rsi;  /* movq %rsi, 24(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rcx) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rcx) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%rcx) */
    rax = NS_LD(r8);  /* movq (%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(r8);  /* movq (%r8), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq (%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8) = r12;  /* movq %r12, (%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(8)) = rsi;  /* movq %rsi, 8(%r8) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rcx) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rcx) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = rsi;  /* movq %rsi, 56(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r8) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r12;  /* movq %r12, 16(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = rsi;  /* movq %rsi, 24(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%r8) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(32));  /* movq 32(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r9) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%r9) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(80));  /* movq 80(%r9), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(40));  /* movq 40(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%r9) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r8) */
    rsi = rax;  /* movq %rax, %rsi */
    ns_w = (ns_u128)rsi + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rsi, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    r10 = rdx;  /* movq %rdx, %r10 */
    ns_w = (ns_u128)r10 + r10 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r10, %r10 */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r8) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = rsi;  /* movq %rsi, 56(%r8) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(48));  /* movq 48(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r9) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(96)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 96(%r9) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(96));  /* movq 96(%r9), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rcx) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(56));  /* movq 56(%rcx), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(104)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 104(%r9) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%rcx) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = rsi;  /* movq %rsi, 56(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r9) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%r9) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(112));  /* movq 112(%r9), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%r9) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(16)) = r12;  /* movq %r12, 16(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(24)) = rsi;  /* movq %rsi, 24(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%r9) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(128)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 128(%r9) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(128));  /* movq 128(%r9), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(136)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 136(%r9) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(32)) = r12;  /* movq %r12, 32(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(40)) = rsi;  /* movq %rsi, 40(%r8) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%r9) */
    r10 = rdx;  /* movq %rdx, %r10 */
    rsi = rax;  /* movq %rax, %rsi */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(144)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 144(%r9) */
    ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rax, %rsi */
    ns_w = (ns_u128)r10 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %rdx, %r10 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(144));  /* movq 144(%r9), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r8) */
    ns_w = (ns_u128)rsi + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %rdx, %rsi */
    r12 = rax;  /* movq %rax, %r12 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(152)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 152(%r9) */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    ns_w = (ns_u128)rdx + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0, %rdx */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + rax + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %rax, %r12 */
    ns_w = (ns_u128)rsi + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq %rdx, %rsi */
    ns_n = (unsigned)((uint64_t)(63)) & 63; ns_t = rsi; cf = (ns_t >> ns_n) & 1; rsi = ns_t & ~(1ULL << ns_n);  /* btrq $63, %rsi */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(r8 + (uint64_t)(int64_t)(48)) = r12;  /* movq %r12, 48(%r8) */
    ns_w = (ns_u128)rsi + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0, %rsi */
    NS_LD(r8 + (uint64_t)(int64_t)(56)) = rsi;  /* movq %rsi, 56(%r8) */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    rbx = ns_stack[--ns_sp];  /* popq %rbx */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

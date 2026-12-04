#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_hec_fp_add_2e061m1e2_g2i_x8664_asm;
typedef void * ns_ty1_hec_fp_add_2e061m1e2_g2i_x8664_asm;
typedef void * ns_ty2_hec_fp_add_2e061m1e2_g2i_x8664_asm;
typedef uni ns_ty3_hec_fp_add_2e061m1e2_g2i_x8664_asm;
typedef uni ns_ty4_hec_fp_add_2e061m1e2_g2i_x8664_asm;
typedef uni ns_ty5_hec_fp_add_2e061m1e2_g2i_x8664_asm;
void hec_fp_add_2e061m1e2_g2i_x8664_asm(ns_ty0_hec_fp_add_2e061m1e2_g2i_x8664_asm a0, ns_ty1_hec_fp_add_2e061m1e2_g2i_x8664_asm a1, ns_ty2_hec_fp_add_2e061m1e2_g2i_x8664_asm a2, ns_ty3_hec_fp_add_2e061m1e2_g2i_x8664_asm a3, ns_ty4_hec_fp_add_2e061m1e2_g2i_x8664_asm a4, ns_ty5_hec_fp_add_2e061m1e2_g2i_x8664_asm a5)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
    r9 = (uint64_t)(uintptr_t)a5;
#define NS_RETURN return
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    ns_stack[ns_sp++] = rbx;  /* pushq %rbx */
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    rsi = (uint64_t)(0x1FFFFFFFFFFFFFFF);  /* movq $0x1FFFFFFFFFFFFFFF, %rsi */
    rax = NS_LD(r8);  /* movq (%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8));  /* movq 8(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8);  /* movq (%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx) = rax;  /* movq %rax, (%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(24));  /* movq 24(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(16));  /* movq 16(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(56));  /* movq 56(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(48));  /* movq 48(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi) = rax;  /* movq %rax, (%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(48));  /* movq 48(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(56));  /* movq 56(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(56));  /* movq 56(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(48));  /* movq 48(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 16(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi) = rax;  /* movq %rax, (%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(16));  /* movq 16(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(24));  /* movq 24(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(24));  /* movq 24(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(16));  /* movq 16(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(r9);  /* movq (%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(8));  /* movq 8(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(8));  /* movq 8(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9);  /* movq (%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(32)) = rax;  /* movq %rax, 32(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(40));  /* movq 40(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 16(%rcx), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 24(%rcx), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(32)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 32(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rdi) */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 40(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rcx) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = rax;  /* movq %rax, 80(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(80)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 80(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(88)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 88(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(32));  /* movq 32(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(40));  /* movq 40(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(40));  /* movq 40(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(32));  /* movq 32(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r8) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = rax;  /* movq %rax, 80(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(64));  /* movq 64(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(72));  /* movq 72(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(72));  /* movq 72(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(64));  /* movq 64(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rcx) */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(40));  /* movq 40(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%r9) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(32));  /* movq 32(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r9 + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%r9) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(96)) = rax;  /* movq %rax, 96(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(104)) = r11;  /* movq %r11, 104(%rdi) */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(80)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 80(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = rax;  /* movq %rax, 112(%rdi) */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(88)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 88(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = r11;  /* movq %r11, 120(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(96));  /* movq 96(%rdi), %rax */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(80)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 80(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = rax;  /* movq %rax, 80(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(104));  /* movq 104(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(88)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 88(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rcx) */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rdx; cf = (ns_t >> ns_n) & 1; rdx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rdx */
    ns_w = (ns_u128)rax + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r11 = rax;  /* movq %rax, %r11 */
    r10 = NS_LD(rcx);  /* movq (%rcx), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rcx + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8(%rcx), %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r10 = ns_t;  /* shlq $3, %r10 */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 8(%rcx), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = r10;  /* movq %r10, 128(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = r11;  /* movq %r11, 136(%rdi) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(64));  /* movq 64(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(72));  /* movq 72(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(72));  /* movq 72(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(64));  /* movq 64(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(16)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 16(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = rax;  /* movq %rax, 144(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = r11;  /* movq %r11, 152(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(144)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 144(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(144)) = rax;  /* movq %rax, 144(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(152)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 152(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(152)) = r11;  /* movq %r11, 152(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rdx; cf = (ns_t >> ns_n) & 1; rdx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rdx */
    ns_w = (ns_u128)rax + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r11 = rax;  /* movq %rax, %r11 */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 40(%rdi), %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r10 = ns_t;  /* shlq $3, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(32));  /* movq 32(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 40(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = r10;  /* movq %r10, 160(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = r11;  /* movq %r11, 168(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(32)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 32(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(32)) = rax;  /* movq %rax, 32(%rdi) */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 40(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(144));  /* movq 144(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(160)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 160(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = rax;  /* movq %rax, 176(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(152));  /* movq 152(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(168)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 168(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = r11;  /* movq %r11, 184(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(160)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 160(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = rax;  /* movq %rax, 160(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(168)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 168(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = r11;  /* movq %r11, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = rax;  /* movq %rax, 128(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = r11;  /* movq %r11, 136(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi) = rax;  /* movq %rax, (%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = rax;  /* movq %rax, 112(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = r11;  /* movq %r11, 120(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_w = (ns_u128)rax + NS_LD(rdi); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi) = rax;  /* movq %rax, (%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 8(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(112)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 112(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(120)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 120(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 48(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 56(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(112)) = rax;  /* movq %rax, 112(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(120)) = r11;  /* movq %r11, 120(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(24)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 24(%rdi) */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rdx; cf = (ns_t >> ns_n) & 1; rdx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rdx */
    ns_w = (ns_u128)rax + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r11 = rax;  /* movq %rax, %r11 */
    r10 = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 24(%rdi), %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r10 = ns_t;  /* shlq $3, %r10 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 24(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = r10;  /* movq %r10, 16(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx) = rax;  /* movq %rax, (%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = rax;  /* movq %rax, 128(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %r11 */
    ns_w = (ns_u128)r11 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %r11, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = r11;  /* movq %r11, 136(%rdi) */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 16(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = rax;  /* movq %rax, 128(%rdi) */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = r11;  /* movq %r11, 136(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = rax;  /* movq %rax, 176(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = r11;  /* movq %r11, 184(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(176)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 176(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = rax;  /* movq %rax, 128(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(184)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 184(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = r11;  /* movq %r11, 136(%rdi) */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 16(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = rax;  /* movq %rax, 160(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = r11;  /* movq %r11, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(160)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 160(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(168)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 168(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rbx = (uint64_t)(0x1000000000000000);  /* movq $0x1000000000000000, %rbx */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_n = (unsigned)((uint64_t)(1)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $1, %rax */
    ns_s = 0 - (uint64_t)(cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rbx & ns_s);  /* cmovc %rbx, %r10 */
    ns_w = (ns_u128)rax + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %r10, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_n = (unsigned)((uint64_t)(1)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $1, %r11 */
    ns_s = 0 - (uint64_t)(cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (rbx & ns_s);  /* cmovc %rbx, %r10 */
    ns_w = (ns_u128)r11 + r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %r10, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(64));  /* movq 64(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(72));  /* movq 72(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(72));  /* movq 72(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(64));  /* movq 64(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = rax;  /* movq %rax, 176(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = r11;  /* movq %r11, 184(%rdi) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(176)) = rax;  /* movq %rax, 176(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(184)) = r11;  /* movq %r11, 184(%rdi) */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(64));  /* movq 64(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(72));  /* movq 72(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(72));  /* movq 72(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(r9 + (uint64_t)(int64_t)(64));  /* movq 64(%r9), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = rax;  /* movq %rax, 160(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = r11;  /* movq %r11, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r8) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%r8) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r8) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(40)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 40(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(32)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 32(%r8) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = rax;  /* movq %rax, 32(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(48));  /* movq 48(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(128)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 128(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = rax;  /* movq %rax, 160(%rdi) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(56));  /* movq 56(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(136)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 136(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = r11;  /* movq %r11, 168(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 48(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rdi) */
    r11 = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 56(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(8)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8(%rdi) */
    ns_w = (ns_u128)rax + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rax, %rax */
    ns_w = (ns_u128)rdx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq %rdx, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rdx; cf = (ns_t >> ns_n) & 1; rdx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rdx */
    ns_w = (ns_u128)rax + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r11 = rax;  /* movq %rax, %r11 */
    r10 = NS_LD(rdi);  /* movq (%rdi), %r10 */
    ns_w = (ns_u128)r10 + NS_LD(rdi + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq 8(%rdi), %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r10 = ns_t;  /* shlq $3, %r10 */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(8)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 8(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    NS_LD(rdi) = r10;  /* movq %r10, (%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(120));  /* movq 120(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(88)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 88(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(112));  /* movq 112(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(80)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 80(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = rax;  /* movq %rax, 80(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi) = rax;  /* movq %rax, (%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(80)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 80(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi) = rax;  /* movq %rax, (%rdi) */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(88)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 88(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    ns_w = (ns_u128)rax - NS_LD(rdi + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 16(%rdi), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi) = rax;  /* movq %rax, (%rdi) */
    ns_w = (ns_u128)r11 - NS_LD(rdi + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 24(%rdi), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rdi) */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 16(%rcx), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    ns_w = (ns_u128)r11 - NS_LD(rcx + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 24(%rcx), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(24));  /* movq 24(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(16));  /* movq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rdi) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(168)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 168(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(160)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 160(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = rax;  /* movq %rax, 160(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = r11;  /* movq %r11, 168(%rdi) */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8));  /* movq 8(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx);  /* movq (%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = rax;  /* movq %rax, 80(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(16)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 16(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(80)) = rax;  /* movq %rax, 80(%rdi) */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(24)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 24(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(88)) = r11;  /* movq %r11, 88(%rdi) */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(64)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rdi) */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(72)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 72(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(24));  /* movq 24(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(56)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 56(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(16));  /* movq 16(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(48)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 48(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rdi) */
    ns_w = (ns_u128)rax + NS_LD(rdi + (uint64_t)(int64_t)(160)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq 160(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(160)) = rax;  /* movq %rax, 160(%rdi) */
    ns_w = (ns_u128)r11 + NS_LD(rdi + (uint64_t)(int64_t)(168)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq 168(%rdi), %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    NS_LD(rdi + (uint64_t)(int64_t)(168)) = r11;  /* movq %r11, 168(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(128)) = rax;  /* movq %rax, 128(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(136)) = r11;  /* movq %r11, 136(%rdi) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(136));  /* movq 136(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(128));  /* movq 128(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx) = rax;  /* movq %rax, (%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(8)) = r11;  /* movq %r11, 8(%rcx) */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(8));  /* movq 8(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(120)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 120(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi);  /* movq (%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(112)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 112(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(16)) = rax;  /* movq %rax, 16(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(24)) = r11;  /* movq %r11, 24(%rcx) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(72));  /* movq 72(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(72)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 72(%rcx) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(64));  /* movq 64(%rdi), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rcx + (uint64_t)(int64_t)(64)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 64(%rcx) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rdi + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rdi) */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(32)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 32(%rcx), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(32)) = rax;  /* movq %rax, 32(%rcx) */
    ns_w = (ns_u128)r11 - NS_LD(rcx + (uint64_t)(int64_t)(40)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 40(%rcx), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(40)) = r11;  /* movq %r11, 40(%rcx) */
    rax = NS_LD(rdi + (uint64_t)(int64_t)(160));  /* movq 160(%rdi), %rax */
    ns_w = (ns_u128)rax - NS_LD(rcx + (uint64_t)(int64_t)(48)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq 48(%rcx), %rax */
    ns_w = (ns_u128)rax - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* sbbq $0, %rax */
    ns_t = rax & rsi; cf = 0; zf = ns_t == 0; rax = ns_t;  /* andq %rsi, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(48)) = rax;  /* movq %rax, 48(%rcx) */
    r11 = NS_LD(rdi + (uint64_t)(int64_t)(168));  /* movq 168(%rdi), %r11 */
    ns_w = (ns_u128)r11 - NS_LD(rcx + (uint64_t)(int64_t)(56)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* subq 56(%rcx), %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    ns_t = r11 & rsi; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %rsi, %r11 */
    NS_LD(rcx + (uint64_t)(int64_t)(56)) = r11;  /* movq %r11, 56(%rcx) */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(64));  /* movq 64(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r11 = rax;  /* movq %rax, %r11 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(72));  /* movq 72(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %rax, %r11 */
    ns_w = (ns_u128)rbx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq %rdx, %rbx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $3, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rbx; cf = (ns_t >> ns_n) & 1; rbx = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rbx */
    ns_w = (ns_u128)r11 + rbx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rbx, %r11 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(72));  /* movq 72(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(184)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 184(%rdi) */
    r10 = rax;  /* movq %rax, %r10 */
    rbx = rdx;  /* movq %rdx, %rbx */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(64));  /* movq 64(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(rdi + (uint64_t)(int64_t)(176)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 176(%rdi) */
    ns_w = (ns_u128)rax - r10; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* subq %r10, %rax */
    ns_w = (ns_u128)rdx - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq %rbx, %rdx */
    ns_w = (ns_u128)rdx - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* sbbq $0, %rdx */
    ns_t = rdx & rsi; cf = 0; zf = ns_t == 0; rdx = ns_t;  /* andq %rsi, %rdx */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(64)) = rax;  /* movq %rax, 64(%rcx) */
    NS_LD(rcx + (uint64_t)(int64_t)(72)) = r11;  /* movq %r11, 72(%rcx) */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    rbx = ns_stack[--ns_sp];  /* popq %rbx */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

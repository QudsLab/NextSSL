#include "ns_asm2c.h"
#include "_core.h"
#include "finite128.h"

typedef uni ns_ty0_fp_cpy_2e061m1e2_x8664_asm;
typedef void * ns_ty1_fp_cpy_2e061m1e2_x8664_asm;
typedef void * ns_ty2_fp_cpy_2e061m1e2_x8664_asm;
typedef uni ns_ty3_fp_cpy_2e061m1e2_x8664_asm;
void fp_cpy_2e061m1e2_x8664_asm(ns_ty0_fp_cpy_2e061m1e2_x8664_asm a0, ns_ty1_fp_cpy_2e061m1e2_x8664_asm a1, ns_ty2_fp_cpy_2e061m1e2_x8664_asm a2, ns_ty3_fp_cpy_2e061m1e2_x8664_asm a3)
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

typedef uni ns_ty0_fp_st1_2e061m1e2_x8664_asm;
typedef void * ns_ty1_fp_st1_2e061m1e2_x8664_asm;
typedef void * ns_ty2_fp_st1_2e061m1e2_x8664_asm;
typedef uni_t ns_ty3_fp_st1_2e061m1e2_x8664_asm;
void fp_st1_2e061m1e2_x8664_asm(ns_ty0_fp_st1_2e061m1e2_x8664_asm a0, ns_ty1_fp_st1_2e061m1e2_x8664_asm a1, ns_ty2_fp_st1_2e061m1e2_x8664_asm a2, ns_ty3_fp_st1_2e061m1e2_x8664_asm a3)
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

typedef uni ns_ty0_fp_neg_2e061m1e2_x8664_asm;
typedef void * ns_ty1_fp_neg_2e061m1e2_x8664_asm;
typedef void * ns_ty2_fp_neg_2e061m1e2_x8664_asm;
typedef uni ns_ty3_fp_neg_2e061m1e2_x8664_asm;
void fp_neg_2e061m1e2_x8664_asm(ns_ty0_fp_neg_2e061m1e2_x8664_asm a0, ns_ty1_fp_neg_2e061m1e2_x8664_asm a1, ns_ty2_fp_neg_2e061m1e2_x8664_asm a2, ns_ty3_fp_neg_2e061m1e2_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*0+8*0(%rcx), %r10 */
    ns_n = (unsigned)((uint64_t)(2)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r10 = ns_t;  /* shlq $2, %r10 */
    ns_n = (unsigned)((uint64_t)(2)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $2, %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*0)) = r10;  /* movq %r10, 8*0+8*0(%rdi) */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*1+8*0(%rcx), %r10 */
    ns_n = (unsigned)((uint64_t)(2)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r10 = ns_t;  /* shlq $2, %r10 */
    ns_n = (unsigned)((uint64_t)(2)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $2, %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*0)) = r10;  /* movq %r10, 8*1+8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_cjg_2e061m1e2_x8664_asm;
typedef void * ns_ty1_fp_cjg_2e061m1e2_x8664_asm;
typedef void * ns_ty2_fp_cjg_2e061m1e2_x8664_asm;
typedef uni ns_ty3_fp_cjg_2e061m1e2_x8664_asm;
void fp_cjg_2e061m1e2_x8664_asm(ns_ty0_fp_cjg_2e061m1e2_x8664_asm a0, ns_ty1_fp_cjg_2e061m1e2_x8664_asm a1, ns_ty2_fp_cjg_2e061m1e2_x8664_asm a2, ns_ty3_fp_cjg_2e061m1e2_x8664_asm a3)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
#define NS_RETURN return
    r10 = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*0)) = r10;  /* movq %r10, 8*0+8*0(%rdi) */
    r10 = (uint64_t)(0);  /* movq $0, %r10 */
    ns_w = (ns_u128)r10 - NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* subq 8*1+8*0(%rcx), %r10 */
    ns_n = (unsigned)((uint64_t)(2)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r10 = ns_t;  /* shlq $2, %r10 */
    ns_n = (unsigned)((uint64_t)(2)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $2, %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0, %r10 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*0)) = r10;  /* movq %r10, 8*1+8*0(%rdi) */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mld_2e061m1e2_x8664_asm;
typedef void * ns_ty1_fp_mld_2e061m1e2_x8664_asm;
typedef void * ns_ty2_fp_mld_2e061m1e2_x8664_asm;
typedef uni ns_ty3_fp_mld_2e061m1e2_x8664_asm;
typedef uni ns_ty4_fp_mld_2e061m1e2_x8664_asm;
void fp_mld_2e061m1e2_x8664_asm(ns_ty0_fp_mld_2e061m1e2_x8664_asm a0, ns_ty1_fp_mld_2e061m1e2_x8664_asm a1, ns_ty2_fp_mld_2e061m1e2_x8664_asm a2, ns_ty3_fp_mld_2e061m1e2_x8664_asm a3, ns_ty4_fp_mld_2e061m1e2_x8664_asm a4)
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
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $3, %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r10 + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r11, %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    r11 = rdx;  /* movq %rdx, %r11 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r12; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r12 = ns_t;  /* shrq $3, %r12 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r12 + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %r11, %r12 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r12; cf = (ns_t >> ns_n) & 1; r12 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r12 */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*0)) = r12;  /* movq %r12, 8*0+8*0(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*0)) = r10;  /* movq %r10, 8*1+8*0(%rdi) */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

typedef uni ns_ty0_fp_mul_2e061m1e2_x8664_asm;
typedef void * ns_ty1_fp_mul_2e061m1e2_x8664_asm;
typedef void * ns_ty2_fp_mul_2e061m1e2_x8664_asm;
typedef uni ns_ty3_fp_mul_2e061m1e2_x8664_asm;
typedef uni ns_ty4_fp_mul_2e061m1e2_x8664_asm;
void fp_mul_2e061m1e2_x8664_asm(ns_ty0_fp_mul_2e061m1e2_x8664_asm a0, ns_ty1_fp_mul_2e061m1e2_x8664_asm a1, ns_ty2_fp_mul_2e061m1e2_x8664_asm a2, ns_ty3_fp_mul_2e061m1e2_x8664_asm a3, ns_ty4_fp_mul_2e061m1e2_x8664_asm a4)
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
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%r8) */
    r10 = rax;  /* movq %rax, %r10 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%r8) */
    ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %rax, %r10 */
    ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %rdx, %r11 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r10; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r10 = ns_t;  /* shrq $3, %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r10 + r11 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %r11, %r10 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r10; cf = (ns_t >> ns_n) & 1; r10 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r10 */
    ns_w = (ns_u128)r10 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0, %r10 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*0+8*0));  /* movq 8*0+8*0(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0+8*0(%r8) */
    r12 = rax;  /* movq %rax, %r12 */
    r11 = rdx;  /* movq %rdx, %r11 */
    rax = NS_LD(rcx + (uint64_t)(int64_t)(8*1+8*0));  /* movq 8*1+8*0(%rcx), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*1+8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*1+8*0(%r8) */
    ns_w = (ns_u128)r12 - rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* subq %rax, %r12 */
    ns_w = (ns_u128)r11 - rdx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %rdx, %r11 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = r12; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r12 = ns_t;  /* shrq $3, %r12 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r11; cf = (ns_t >> ns_n) & 1; r11 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r11 */
    ns_w = (ns_u128)r11 - (uint64_t)(0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0, %r11 */
    r13 = (uint64_t)(0x1FFFFFFFFFFFFFFF);  /* movq $0x1FFFFFFFFFFFFFFF, %r13 */
    ns_t = r11 & r13; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* andq %r13, %r11 */
    ns_w = (ns_u128)r12 + r11; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %r11, %r12 */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = r12; cf = (ns_t >> ns_n) & 1; r12 = ns_t & ~(1ULL << ns_n);  /* btrq $61, %r12 */
    ns_w = (ns_u128)r12 + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq $0, %r12 */
    NS_LD(rdi + (uint64_t)(int64_t)(8*0+8*0)) = r12;  /* movq %r12, 8*0+8*0(%rdi) */
    NS_LD(rdi + (uint64_t)(int64_t)(8*1+8*0)) = r10;  /* movq %r10, 8*1+8*0(%rdi) */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

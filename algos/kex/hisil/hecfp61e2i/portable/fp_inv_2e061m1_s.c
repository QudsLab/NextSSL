#include "ns_asm2c.h"
#include "_core.h"
#include "finite064.h"

typedef TEMP_INV_fp_2e061m1_t ns_ty0_fp_inv_2e061m1_x8664_asm;
typedef void * ns_ty1_fp_inv_2e061m1_x8664_asm;
typedef void * ns_ty2_fp_inv_2e061m1_x8664_asm;
typedef uni ns_ty3_fp_inv_2e061m1_x8664_asm;
typedef uni ns_ty4_fp_inv_2e061m1_x8664_asm;
void fp_inv_2e061m1_x8664_asm(ns_ty0_fp_inv_2e061m1_x8664_asm a0, ns_ty1_fp_inv_2e061m1_x8664_asm a1, ns_ty2_fp_inv_2e061m1_x8664_asm a2, ns_ty3_fp_inv_2e061m1_x8664_asm a3, ns_ty4_fp_inv_2e061m1_x8664_asm a4)
{
    NS_REGS;
    rdi = (uint64_t)(uintptr_t)a0;
    rsi = (uint64_t)(uintptr_t)a1;
    rdx = (uint64_t)(uintptr_t)a2;
    rcx = (uint64_t)(uintptr_t)a3;
    r8 = (uint64_t)(uintptr_t)a4;
#define NS_RETURN return
    ns_stack[ns_sp++] = r14;  /* pushq %r14 */
    ns_stack[ns_sp++] = r13;  /* pushq %r13 */
    ns_stack[ns_sp++] = r12;  /* pushq %r12 */
    rax = NS_LD(r8 + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%r8), %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r11 = rax;  /* movq %rax, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r11 = rax;  /* movq %rax, %r11 */
    rax = r11;  /* movq %r11, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r11; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r11 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    rsi = rax;  /* movq %rax, %rsi */
    rax = rsi;  /* movq %rsi, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    rsi = rax;  /* movq %rax, %rsi */
    rax = rsi;  /* movq %rsi, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r11; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r11 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    rsi = rax;  /* movq %rax, %rsi */
    rax = rsi;  /* movq %rsi, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r12 = rax;  /* movq %rax, %r12 */
    rax = r12;  /* movq %r12, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r12; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r12 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r12 = rax;  /* movq %rax, %r12 */
    rax = r12;  /* movq %r12, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r12; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r12 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r12 = rax;  /* movq %rax, %r12 */
    rax = r12;  /* movq %r12, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r12; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r12 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r12 = rax;  /* movq %rax, %r12 */
    rax = r12;  /* movq %r12, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %rsi */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r12 = rax;  /* movq %rax, %r12 */
    rax = r12;  /* movq %r12, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r12; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r12 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r12; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r12 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r13 = rax;  /* movq %rax, %r13 */
    rax = r13;  /* movq %r13, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r14 = rax;  /* movq %rax, %r14 */
    rax = r14;  /* movq %r14, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r14; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r14 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r13; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r13 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r12; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r12 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r11; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r11 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)r10; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %r10 */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    r10 = rax;  /* movq %rax, %r10 */
    rax = r10;  /* movq %r10, %rax */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } rax = ns_t;  /* shlq $3, %rax */
    ns_w = (ns_u128)rax * (ns_u128)NS_LD(r8 + (uint64_t)(int64_t)(8*0)); rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq 8*0(%r8) */
    ns_n = (unsigned)((uint64_t)(3)) & 63; ns_t = rax; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rax = ns_t;  /* shrq $3, %rax */
    ns_w = (ns_u128)rax + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %rdx, %rax */
    ns_n = (unsigned)((uint64_t)(61)) & 63; ns_t = rax; cf = (ns_t >> ns_n) & 1; rax = ns_t & ~(1ULL << ns_n);  /* btrq $61, %rax */
    ns_w = (ns_u128)rax + (uint64_t)(0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* adcq $0, %rax */
    NS_LD(rcx + (uint64_t)(int64_t)(8*0)) = rax;  /* movq %rax, 8*0(%rcx) */
    r12 = ns_stack[--ns_sp];  /* popq %r12 */
    r13 = ns_stack[--ns_sp];  /* popq %r13 */
    r14 = ns_stack[--ns_sp];  /* popq %r14 */
    NS_RETURN;  /* ret */
#undef NS_RETURN
}

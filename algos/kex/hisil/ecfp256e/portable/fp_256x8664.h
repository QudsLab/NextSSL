#include "ns_asm2c.h"
/**
 * Finite field arithmetic for field with 2^256 - c elements.
 * For this implementation c = 587.
 *
 * Huseyin Hisil.
 * 2009-2010.
 **/
#define VOLATILE volatile
#define INLINE /*inline*/

#define _PRM_ 587 /*p = 2^256 - c with c = 587.*/

static INLINE unsigned int fp_is0_256(uni an){
	return (an[0] == 0) && (an[1] == 0) && (an[2] == 0) && (an[3] == 0);
}

static INLINE void fp_mld_256(uni zn, uni_t a, uni bn){
#ifdef COUNT_OPERATIONS
	COUNT_MLD++;
#endif
	{
NS_REGS;
rcx = (uint64_t)(zn);
uint64_t ns_op2 = (uint64_t)(a);
rbx = (uint64_t)(bn);
#define NS_RETURN return
rsi = ns_op2;  /* movq %2, %%rsi */
rax = NS_LD(rbx + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rbx), %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
r8 = rax;  /* movq %%rax, %%r8 */
rdi = rdx;  /* movq %%rdx, %%rdi */
rax = NS_LD(rbx + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rbx), %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)rax + rdi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rdi, %%rax */
r9 = rax;  /* movq %%rax, %%r9 */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rdi = rdx;  /* movq %%rdx, %%rdi */
rax = NS_LD(rbx + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rbx), %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)rax + rdi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rdi, %%rax */
r10 = rax;  /* movq %%rax, %%r10 */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rdi = rdx;  /* movq %%rdx, %%rdi */
rax = NS_LD(rbx + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rbx), %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)rax + rdi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rdi, %%rax */
r11 = rax;  /* movq %%rax, %%r11 */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rax = (uint64_t)(_PRM_);  /* movq %0, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rdx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rdx */
ns_w = (ns_u128)r8 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%rax, %%r8 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
rsi = (rsi & ~0xffffULL) | (((uint64_t)(0x0)) & 0xffffULL);  /* mov $0x0, %%si */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rsi & 0xffffULL) + ((uint64_t)(0x0) & 0xffffULL) + cf; cf = (unsigned)(ns_w >> 16) & 1; zf = ((uint64_t)ns_w & 0xffffULL) == 0; rsi = (rsi & ~0xffffULL) | ((((uint64_t)ns_w & 0xffffULL)) & 0xffffULL);  /* adc $0x0, %%si */
r12 = r8;  /* movq %%r8, %%r12 */
ns_w = (ns_u128)r8 + (uint64_t)(_PRM_); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %0, %%r8 */
r13 = r9;  /* movq %%r9, %%r13 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
r14 = r10;  /* movq %%r10, %%r14 */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
r15 = r11;  /* movq %%r11, %%r15 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rsi & 0xffffULL) + ((uint64_t)(0x1) & 0xffffULL) + cf; cf = (unsigned)(ns_w >> 16) & 1; zf = ((uint64_t)ns_w & 0xffffULL) == 0; rsi = (rsi & ~0xffffULL) | ((((uint64_t)ns_w & 0xffffULL)) & 0xffffULL);  /* adc $0x1, %%si */
ns_n = (unsigned)((uint64_t)(0x2)) & 31; ns_t = (rsi & 0xffffULL); if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rsi = (rsi & ~0xffffULL) | ((ns_t) & 0xffffULL);  /* shr $0x2, %%si */
ns_s = 0 - (uint64_t)(!cf); ns_t = r8; r8 = (ns_t & ~ns_s) | (r12 & ns_s);  /* cmovnc %%r12, %%r8 */
NS_LD(rcx + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rcx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r9; r9 = (ns_t & ~ns_s) | (r13 & ns_s);  /* cmovnc %%r13, %%r9 */
NS_LD(rcx + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rcx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (r14 & ns_s);  /* cmovnc %%r14, %%r10 */
NS_LD(rcx + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rcx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r15 & ns_s);  /* cmovnc %%r15, %%r11 */
NS_LD(rcx + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rcx) */
#undef NS_RETURN
}
}

static INLINE void fp_ml2_256(uni zn, uni an){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(an);
#define NS_RETURN return
rcx = (rcx & ~0xffULL) | (((uint64_t)(0x0)) & 0xffULL);  /* mov $0x0, %%cl */
r8 = NS_LD(rax + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rax), %%r8 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r8; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r8 = ns_t;  /* shlq $0x1, %%r8 */
r9 = NS_LD(rax + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rax), %%r9 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r9; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r9 = ns_t;  /* rclq $0x1, %%r9 */
r10 = NS_LD(rax + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rax), %%r10 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r10; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r10 = ns_t;  /* rclq $0x1, %%r10 */
r11 = NS_LD(rax + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rax), %%r11 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r11; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r11 = ns_t;  /* rclq $0x1, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x0) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x0, %%cl */
r12 = r8;  /* movq %%r8, %%r12 */
ns_w = (ns_u128)r8 + (uint64_t)(_PRM_); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %0, %%r8 */
r13 = r9;  /* movq %%r9, %%r13 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
r14 = r10;  /* movq %%r10, %%r14 */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
r15 = r11;  /* movq %%r11, %%r15 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x1) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x1, %%cl */
ns_n = (unsigned)((uint64_t)(0x2)) & 31; ns_t = (rcx & 0xffULL); if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rcx = (rcx & ~0xffULL) | ((ns_t) & 0xffULL);  /* shr $0x2, %%cl */
ns_s = 0 - (uint64_t)(!cf); ns_t = r8; r8 = (ns_t & ~ns_s) | (r12 & ns_s);  /* cmovnc %%r12, %%r8 */
NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r9; r9 = (ns_t & ~ns_s) | (r13 & ns_s);  /* cmovnc %%r13, %%r9 */
NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (r14 & ns_s);  /* cmovnc %%r14, %%r10 */
NS_LD(rdx + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r15 & ns_s);  /* cmovnc %%r15, %%r11 */
NS_LD(rdx + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_dv2_256(uni zn, uni an){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(an);
#define NS_RETURN return
r11 = NS_LD(rax + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rax), %%r11 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r11; if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } r11 = ns_t;  /* shrq $0x1, %%r11 */
r10 = NS_LD(rax + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rax), %%r10 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r10; if (ns_n) { while (ns_n--) { ns_s = ns_t & 1; ns_t = (ns_t >> 1) | ((uint64_t)cf << 63); cf = (unsigned)ns_s; } } r10 = ns_t;  /* rcrq $0x1, %%r10 */
r9 = NS_LD(rax + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rax), %%r9 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r9; if (ns_n) { while (ns_n--) { ns_s = ns_t & 1; ns_t = (ns_t >> 1) | ((uint64_t)cf << 63); cf = (unsigned)ns_s; } } r9 = ns_t;  /* rcrq $0x1, %%r9 */
r8 = NS_LD(rax + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rax), %%r8 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r8; if (ns_n) { while (ns_n--) { ns_s = ns_t & 1; ns_t = (ns_t >> 1) | ((uint64_t)cf << 63); cf = (unsigned)ns_s; } } r8 = ns_t;  /* rcrq $0x1, %%r8 */
r12 = (uint64_t)(((_PRM_ - 1) >> 1));  /* movq %0, %%r12 */
rcx = (uint64_t)(0x0);  /* movq $0x0, %%rcx */
ns_s = 0 - (uint64_t)(!cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rcx & ns_s);  /* cmovnc %%rcx, %%r12 */
rbx = (uint64_t)(0x8000000000000000);  /* movq $0x8000000000000000, %%rbx */
ns_s = 0 - (uint64_t)(!cf); ns_t = rbx; rbx = (ns_t & ~ns_s) | (rcx & ns_s);  /* cmovnc %%rcx, %%rbx */
ns_w = (ns_u128)r8 - r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %%r12, %%r8 */
NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rdx) */
ns_w = (ns_u128)r9 - (uint64_t)(0x0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0x0, %%r9 */
NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rdx) */
ns_w = (ns_u128)r10 - (uint64_t)(0x0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0x0, %%r10 */
NS_LD(rdx + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rdx) */
ns_w = (ns_u128)r11 - rbx - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq %%rbx, %%r11 */
NS_LD(rdx + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_cpy_256(uni zn, uni an){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(an);
#define NS_RETURN return
rbx = NS_LD(rax + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rax), %%rbx */
NS_LD(rdx + (uint64_t)(int64_t)(8*3)) = rbx;  /* movq %%rbx, 8*3(%%rdx) */
rbx = NS_LD(rax + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rax), %%rbx */
NS_LD(rdx + (uint64_t)(int64_t)(8*2)) = rbx;  /* movq %%rbx, 8*2(%%rdx) */
rbx = NS_LD(rax + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rax), %%rbx */
NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = rbx;  /* movq %%rbx, 8*1(%%rdx) */
rbx = NS_LD(rax + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rax), %%rbx */
NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = rbx;  /* movq %%rbx, 8*0(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_set_1_256(uni zn, uni_t a){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(a);
#define NS_RETURN return
NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = rax;  /* movq %%rax, 8*0(%%rdx) */
NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = (uint64_t)(0x0);  /* movq $0x0, 8*1(%%rdx) */
NS_LD(rdx + (uint64_t)(int64_t)(8*2)) = (uint64_t)(0x0);  /* movq $0x0, 8*2(%%rdx) */
NS_LD(rdx + (uint64_t)(int64_t)(8*3)) = (uint64_t)(0x0);  /* movq $0x0, 8*3(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_add_1_256(uni zn, uni an, uni_t b){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(an);
rbx = (uint64_t)(b);
#define NS_RETURN return
rcx = (rcx & ~0xffULL) | (((uint64_t)(0x0)) & 0xffULL);  /* mov $0x0, %%cl */
r8 = NS_LD(rax + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rax), %%r8 */
ns_w = (ns_u128)r8 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%rbx, %%r8 */
r9 = NS_LD(rax + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rax), %%r9 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
r10 = NS_LD(rax + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rax), %%r10 */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
r11 = NS_LD(rax + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rax), %%r11 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x0) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x0, %%cl */
r12 = r8;  /* movq %%r8, %%r12 */
ns_w = (ns_u128)r8 + (uint64_t)(_PRM_); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %0, %%r8 */
r13 = r9;  /* movq %%r9, %%r13 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
r14 = r10;  /* movq %%r10, %%r14 */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
r15 = r11;  /* movq %%r11, %%r15 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x1) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x1, %%cl */
ns_n = (unsigned)((uint64_t)(0x2)) & 31; ns_t = (rcx & 0xffULL); if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rcx = (rcx & ~0xffULL) | ((ns_t) & 0xffULL);  /* shr $0x2, %%cl */
ns_s = 0 - (uint64_t)(!cf); ns_t = r8; r8 = (ns_t & ~ns_s) | (r12 & ns_s);  /* cmovnc %%r12, %%r8 */
NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r9; r9 = (ns_t & ~ns_s) | (r13 & ns_s);  /* cmovnc %%r13, %%r9 */
NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (r14 & ns_s);  /* cmovnc %%r14, %%r10 */
NS_LD(rdx + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r15 & ns_s);  /* cmovnc %%r15, %%r11 */
NS_LD(rdx + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_sub_1_256(uni zn, uni an, uni_t b){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(an);
rbx = (uint64_t)(b);
#define NS_RETURN return
r8 = NS_LD(rax + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rax), %%r8 */
r12 = (uint64_t)(0x0);  /* movq $0x0, %%r12 */
rcx = (uint64_t)(0 - _PRM_);  /* movq %0, %%rcx */
ns_w = (ns_u128)r8 - rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq %%rbx, %%r8 */
r9 = NS_LD(rax + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rax), %%r9 */
r13 = (uint64_t)(0x0);  /* movq $0x0, %%r13 */
ns_w = (ns_u128)r9 - (uint64_t)(0x0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq $0x0, %%r9 */
r10 = NS_LD(rax + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rax), %%r10 */
r14 = (uint64_t)(0x0);  /* movq $0x0, %%r14 */
ns_w = (ns_u128)r10 - (uint64_t)(0x0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq $0x0, %%r10 */
r11 = NS_LD(rax + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rax), %%r11 */
r15 = (uint64_t)(0x0);  /* movq $0x0, %%r15 */
rdi = (uint64_t)(0x0-0x1);  /* movq $0x0-0x1, %%rdi */
ns_w = (ns_u128)r11 - (uint64_t)(0x0) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq $0x0, %%r11 */
ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r13 */
ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rcx & ns_s);  /* cmovc %%rcx, %%r12 */
ns_s = 0 - (uint64_t)(cf); ns_t = r14; r14 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r14 */
ns_s = 0 - (uint64_t)(cf); ns_t = r15; r15 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r15 */
ns_w = (ns_u128)r8 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%r12, %%r8 */
rdx = rdx;  /* movq %1, %%rdx */
NS_LD(rdx) = r8;  /* movq %%r8, (%%rdx) */
ns_w = (ns_u128)r9 + r13 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %%r13, %%r9 */
NS_LD(rdx + (uint64_t)(int64_t)(8)) = r9;  /* movq %%r9, 8(%%rdx) */
ns_w = (ns_u128)r10 + r14 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %%r14, %%r10 */
NS_LD(rdx + (uint64_t)(int64_t)(16)) = r10;  /* movq %%r10, 16(%%rdx) */
ns_w = (ns_u128)r11 + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %%r15, %%r11 */
NS_LD(rdx + (uint64_t)(int64_t)(24)) = r11;  /* movq %%r11, 24(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_sub_2_256(uni zn, uni_t a, uni bn){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
uint64_t ns_op2 = (uint64_t)(a);
rbx = (uint64_t)(bn);
#define NS_RETURN return
r8 = ns_op2;  /* movq %2, %%r8 */
r12 = (uint64_t)(0x0);  /* movq $0x0, %%r12 */
rcx = (uint64_t)(0 - _PRM_);  /* movq %0, %%rcx */
ns_w = (ns_u128)r8 - NS_LD(rbx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq 8*0(%%rbx), %%r8 */
r9 = (uint64_t)(0x0);  /* movq $0x0, %%r9 */
r13 = (uint64_t)(0x0);  /* movq $0x0, %%r13 */
ns_w = (ns_u128)r9 - NS_LD(rbx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq 8*1(%%rbx), %%r9 */
r10 = (uint64_t)(0x0);  /* movq $0x0, %%r10 */
r14 = (uint64_t)(0x0);  /* movq $0x0, %%r14 */
rdi = (uint64_t)(0x0-0x1);  /* movq $0x0-0x1, %%rdi */
ns_w = (ns_u128)r10 - NS_LD(rbx + (uint64_t)(int64_t)(8*2)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq 8*2(%%rbx), %%r10 */
r11 = (uint64_t)(0x0);  /* movq $0x0, %%r11 */
r15 = (uint64_t)(0x0);  /* movq $0x0, %%r15 */
ns_w = (ns_u128)r11 - NS_LD(rbx + (uint64_t)(int64_t)(8*3)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*3(%%rbx), %%r11 */
ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r13 */
ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rcx & ns_s);  /* cmovc %%rcx, %%r12 */
ns_s = 0 - (uint64_t)(cf); ns_t = r14; r14 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r14 */
ns_s = 0 - (uint64_t)(cf); ns_t = r15; r15 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r15 */
ns_w = (ns_u128)r8 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%r12, %%r8 */
NS_LD(rdx) = r8;  /* movq %%r8, (%%rdx) */
ns_w = (ns_u128)r9 + r13 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %%r13, %%r9 */
NS_LD(rdx + (uint64_t)(int64_t)(8)) = r9;  /* movq %%r9, 8(%%rdx) */
ns_w = (ns_u128)r10 + r14 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %%r14, %%r10 */
NS_LD(rdx + (uint64_t)(int64_t)(16)) = r10;  /* movq %%r10, 16(%%rdx) */
ns_w = (ns_u128)r11 + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %%r15, %%r11 */
NS_LD(rdx + (uint64_t)(int64_t)(24)) = r11;  /* movq %%r11, 24(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_add_256(uni zn, uni an, uni bn){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(an);
rbx = (uint64_t)(bn);
#define NS_RETURN return
rcx = (rcx & ~0xffULL) | (((uint64_t)(0x0)) & 0xffULL);  /* mov $0x0, %%cl */
r8 = NS_LD(rax + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rax), %%r8 */
ns_w = (ns_u128)r8 + NS_LD(rbx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq 8*0(%%rbx), %%r8 */
r9 = NS_LD(rax + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rax), %%r9 */
ns_w = (ns_u128)r9 + NS_LD(rbx + (uint64_t)(int64_t)(8*1)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq 8*1(%%rbx), %%r9 */
r10 = NS_LD(rax + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rax), %%r10 */
ns_w = (ns_u128)r10 + NS_LD(rbx + (uint64_t)(int64_t)(8*2)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq 8*2(%%rbx), %%r10 */
r11 = NS_LD(rax + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rax), %%r11 */
ns_w = (ns_u128)r11 + NS_LD(rbx + (uint64_t)(int64_t)(8*3)) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq 8*3(%%rbx), %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x0) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x0, %%cl */
r12 = r8;  /* movq %%r8, %%r12 */
ns_w = (ns_u128)r8 + (uint64_t)(_PRM_); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %0, %%r8 */
r13 = r9;  /* movq %%r9, %%r13 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
r14 = r10;  /* movq %%r10, %%r14 */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
r15 = r11;  /* movq %%r11, %%r15 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x1) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x1, %%cl */
ns_n = (unsigned)((uint64_t)(0x2)) & 31; ns_t = (rcx & 0xffULL); if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rcx = (rcx & ~0xffULL) | ((ns_t) & 0xffULL);  /* shr $0x2, %%cl */
ns_s = 0 - (uint64_t)(!cf); ns_t = r8; r8 = (ns_t & ~ns_s) | (r12 & ns_s);  /* cmovnc %%r12, %%r8 */
NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r9; r9 = (ns_t & ~ns_s) | (r13 & ns_s);  /* cmovnc %%r13, %%r9 */
NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (r14 & ns_s);  /* cmovnc %%r14, %%r10 */
NS_LD(rdx + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rdx) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r15 & ns_s);  /* cmovnc %%r15, %%r11 */
NS_LD(rdx + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_sub_256(uni zn, uni an, uni bn){
#ifdef COUNT_OPERATIONS
	COUNT_ADD++;
#endif
	{
NS_REGS;
rdx = (uint64_t)(zn);
rax = (uint64_t)(an);
rbx = (uint64_t)(bn);
#define NS_RETURN return
r8 = NS_LD(rax + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rax), %%r8 */
r12 = (uint64_t)(0x0);  /* movq $0x0, %%r12 */
rcx = (uint64_t)(0 - _PRM_);  /* movq %0, %%rcx */
ns_w = (ns_u128)r8 - NS_LD(rbx + (uint64_t)(int64_t)(8*0)); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* subq 8*0(%%rbx), %%r8 */
r9 = NS_LD(rax + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rax), %%r9 */
r13 = (uint64_t)(0x0);  /* movq $0x0, %%r13 */
rdi = (uint64_t)(0x0-0x1);  /* movq $0x0-0x1, %%rdi */
ns_w = (ns_u128)r9 - NS_LD(rbx + (uint64_t)(int64_t)(8*1)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* sbbq 8*1(%%rbx), %%r9 */
r10 = NS_LD(rax + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rax), %%r10 */
r14 = (uint64_t)(0x0);  /* movq $0x0, %%r14 */
ns_w = (ns_u128)r10 - NS_LD(rbx + (uint64_t)(int64_t)(8*2)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* sbbq 8*2(%%rbx), %%r10 */
r11 = NS_LD(rax + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rax), %%r11 */
r15 = (uint64_t)(0x0);  /* movq $0x0, %%r15 */
ns_w = (ns_u128)r11 - NS_LD(rbx + (uint64_t)(int64_t)(8*3)) - cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* sbbq 8*3(%%rbx), %%r11 */
ns_s = 0 - (uint64_t)(cf); ns_t = r13; r13 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r13 */
ns_s = 0 - (uint64_t)(cf); ns_t = r12; r12 = (ns_t & ~ns_s) | (rcx & ns_s);  /* cmovc %%rcx, %%r12 */
ns_s = 0 - (uint64_t)(cf); ns_t = r14; r14 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r14 */
ns_s = 0 - (uint64_t)(cf); ns_t = r15; r15 = (ns_t & ~ns_s) | (rdi & ns_s);  /* cmovc %%rdi, %%r15 */
ns_w = (ns_u128)r8 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%r12, %%r8 */
NS_LD(rdx + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rdx) */
ns_w = (ns_u128)r9 + r13 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq %%r13, %%r9 */
NS_LD(rdx + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rdx) */
ns_w = (ns_u128)r10 + r14 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq %%r14, %%r10 */
NS_LD(rdx + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rdx) */
ns_w = (ns_u128)r11 + r15 + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %%r15, %%r11 */
NS_LD(rdx + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rdx) */
#undef NS_RETURN
}
}

static INLINE void fp_mul_256(uni zn, uni an, uni bn){
#ifdef COUNT_OPERATIONS
	COUNT_MUL++;
#endif
	{
NS_REGS;
#define NS_RETURN return
rdi = NS_LD((uintptr_t)&(an));  /* movq %2, %%rdi */
rsi = NS_LD((uintptr_t)&(bn));  /* movq %3, %%rsi */
rbx = NS_LD(rdi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rdi), %%rbx */
xmm0 = NS_LD(rsi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rsi), %%xmm0 */
rax = xmm0;  /* movq %%xmm0, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
r8 = rax;  /* movq %%rax, %%r8 */
rcx = rdx;  /* movq %%rdx, %%rcx */
xmm1 = NS_LD(rsi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rsi), %%xmm1 */
rax = xmm1;  /* movq %%xmm1, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
xmm2 = NS_LD(rsi + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rsi), %%xmm2 */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
rcx = (uint64_t)(0x0);  /* movq $0x0, %%rcx */
ns_w = (ns_u128)rcx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rcx = (uint64_t)ns_w;  /* adcq %%rdx, %%rcx */
r9 = rax;  /* movq %%rax, %%r9 */
rax = xmm2;  /* movq %%xmm2, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
rsi = NS_LD(rsi + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rsi), %%rsi */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
rcx = (uint64_t)(0x0);  /* movq $0x0, %%rcx */
ns_w = (ns_u128)rcx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rcx = (uint64_t)ns_w;  /* adcq %%rdx, %%rcx */
r10 = rax;  /* movq %%rax, %%r10 */
rax = rsi;  /* movq %%rsi, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
r12 = (uint64_t)(0x0);  /* movq $0x0, %%r12 */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %%rdx, %%r12 */
r11 = rax;  /* movq %%rax, %%r11 */
rbx = NS_LD(rdi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rdi), %%rbx */
rax = xmm0;  /* movq %%xmm0, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %%rax, %%r9 */
rcx = (uint64_t)(0x0);  /* movq $0x0, %%rcx */
ns_w = (ns_u128)rcx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rcx = (uint64_t)ns_w;  /* adcq %%rdx, %%rcx */
rax = xmm1;  /* movq %%xmm1, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
rcx = (uint64_t)(0x0);  /* movq $0x0, %%rcx */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%rax, %%r10 */
rax = xmm2;  /* movq %%xmm2, %%rax */
ns_w = (ns_u128)rcx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rcx = (uint64_t)ns_w;  /* adcq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
rcx = (uint64_t)(0x0);  /* movq $0x0, %%rcx */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%rax, %%r11 */
rax = rsi;  /* movq %%rsi, %%rax */
ns_w = (ns_u128)rcx + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rcx = (uint64_t)ns_w;  /* adcq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
r13 = (uint64_t)(0x0);  /* movq $0x0, %%r13 */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rbx = NS_LD(rdi + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rdi), %%rbx */
ns_w = (ns_u128)r12 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %%rax, %%r12 */
rax = xmm0;  /* movq %%xmm0, %%rax */
ns_w = (ns_u128)r13 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq %%rdx, %%r13 */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%rax, %%r10 */
rax = xmm1;  /* movq %%xmm1, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rcx = rdx;  /* movq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%rax, %%r11 */
rax = xmm2;  /* movq %%xmm2, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rcx = rdx;  /* movq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r12 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %%rax, %%r12 */
rax = rsi;  /* movq %%rsi, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rcx = rdx;  /* movq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
r14 = (uint64_t)(0x0);  /* movq $0x0, %%r14 */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rbx = NS_LD(rdi + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rdi), %%rbx */
ns_w = (ns_u128)r13 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* addq %%rax, %%r13 */
rax = xmm0;  /* movq %%xmm0, %%rax */
ns_w = (ns_u128)r14 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* adcq %%rdx, %%r14 */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%rax, %%r11 */
rax = xmm1;  /* movq %%xmm1, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rcx = rdx;  /* movq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r12 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %%rax, %%r12 */
rax = xmm2;  /* movq %%xmm2, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rcx = rdx;  /* movq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r13 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* addq %%rax, %%r13 */
rax = rsi;  /* movq %%rsi, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rcx = rdx;  /* movq %%rdx, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rbx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rbx */
ns_w = (ns_u128)rax + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rax = (uint64_t)ns_w;  /* addq %%rcx, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
r15 = (uint64_t)(0x0);  /* movq $0x0, %%r15 */
ns_w = (ns_u128)r14 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %%rax, %%r14 */
ns_w = (ns_u128)r15 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq %%rdx, %%r15 */
rsi = (uint64_t)(_PRM_);  /* movq %0, %%rsi */
rax = r12;  /* movq %%r12, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r8 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%rax, %%r8 */
r12 = (uint64_t)(0x0);  /* movq $0x0, %%r12 */
ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %%rdx, %%r12 */
rax = r13;  /* movq %%r13, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %%rax, %%r9 */
r13 = (uint64_t)(0x0);  /* movq $0x0, %%r13 */
ns_w = (ns_u128)r13 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq %%rdx, %%r13 */
ns_w = (ns_u128)r9 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %%r12, %%r9 */
rax = r14;  /* movq %%r14, %%rax */
ns_w = (ns_u128)r13 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0x0, %%r13 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%rax, %%r10 */
r14 = (uint64_t)(0x0);  /* movq $0x0, %%r14 */
ns_w = (ns_u128)r14 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* adcq %%rdx, %%r14 */
ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%r13, %%r10 */
rax = r15;  /* movq %%r15, %%rax */
ns_w = (ns_u128)r14 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* adcq $0x0, %%r14 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%rax, %%r11 */
r15 = (uint64_t)(0x0);  /* movq $0x0, %%r15 */
ns_w = (ns_u128)r15 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq %%rdx, %%r15 */
ns_w = (ns_u128)r11 + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%r14, %%r11 */
rax = r15;  /* movq %%r15, %%rax */
ns_w = (ns_u128)r15 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq $0x0, %%r15 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
rbx = NS_LD((uintptr_t)&(zn));  /* movq %1, %%rbx */
ns_w = (ns_u128)r8 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%rax, %%r8 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
rcx = (rcx & ~0xffULL) | (((uint64_t)(0x0)) & 0xffULL);  /* mov $0x0, %%cl */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x0) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x0, %%cl */
r12 = r8;  /* movq %%r8, %%r12 */
ns_w = (ns_u128)r8 + (uint64_t)(_PRM_); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %0, %%r8 */
r13 = r9;  /* movq %%r9, %%r13 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
r14 = r10;  /* movq %%r10, %%r14 */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
r15 = r11;  /* movq %%r11, %%r15 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x1) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x1, %%cl */
ns_n = (unsigned)((uint64_t)(0x2)) & 31; ns_t = (rcx & 0xffULL); if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rcx = (rcx & ~0xffULL) | ((ns_t) & 0xffULL);  /* shr $0x2, %%cl */
rax = NS_LD((uintptr_t)&(zn));  /* movq %1, %%rax */
ns_s = 0 - (uint64_t)(!cf); ns_t = r8; r8 = (ns_t & ~ns_s) | (r12 & ns_s);  /* cmovnc %%r12, %%r8 */
NS_LD(rax + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rax) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r9; r9 = (ns_t & ~ns_s) | (r13 & ns_s);  /* cmovnc %%r13, %%r9 */
NS_LD(rax + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rax) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (r14 & ns_s);  /* cmovnc %%r14, %%r10 */
NS_LD(rax + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rax) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r15 & ns_s);  /* cmovnc %%r15, %%r11 */
NS_LD(rax + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rax) */
#undef NS_RETURN
}
}

static INLINE void fp_sqr_256(uni zn, uni an){
#ifdef COUNT_OPERATIONS
	COUNT_SQR++;
#endif
	{
NS_REGS;
#define NS_RETURN return
rdi = NS_LD((uintptr_t)&(an));  /* movq %2, %%rdi */
ns_t = r11 ^ r11; cf = 0; zf = ns_t == 0; r11 = ns_t;  /* xorq %%r11, %%r11 */
r12 = (uint64_t)(0x0);  /* movq $0x0, %%r12 */
r8 = NS_LD(rdi + (uint64_t)(int64_t)(8*0));  /* movq 8*0(%%rdi), %%r8 */
ns_t = r13 ^ r13; cf = 0; zf = ns_t == 0; r13 = ns_t;  /* xorq %%r13, %%r13 */
r14 = (uint64_t)(0x0);  /* movq $0x0, %%r14 */
rsi = NS_LD(rdi + (uint64_t)(int64_t)(8*1));  /* movq 8*1(%%rdi), %%rsi */
rax = rsi;  /* movq %%rsi, %%rax */
ns_w = (ns_u128)rax * (ns_u128)r8; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%r8 */
r9 = rax;  /* movq %%rax, %%r9 */
rcx = NS_LD(rdi + (uint64_t)(int64_t)(8*2));  /* movq 8*2(%%rdi), %%rcx */
r10 = rdx;  /* movq %%rdx, %%r10 */
rax = rcx;  /* movq %%rcx, %%rax */
ns_w = (ns_u128)rax * (ns_u128)r8; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%r8 */
ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%rax, %%r10 */
rbx = NS_LD(rdi + (uint64_t)(int64_t)(8*3));  /* movq 8*3(%%rdi), %%rbx */
ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %%rdx, %%r11 */
rax = rbx;  /* movq %%rbx, %%rax */
ns_w = (ns_u128)rax * (ns_u128)r8; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%r8 */
ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%rax, %%r11 */
rax = rcx;  /* movq %%rcx, %%rax */
ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %%rdx, %%r12 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%rax, %%r11 */
rax = rbx;  /* movq %%rbx, %%rax */
ns_w = (ns_u128)r13 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq %%rdx, %%r13 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r13 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* addq %%rax, %%r13 */
rax = rbx;  /* movq %%rbx, %%rax */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r12 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %%r13, %%r12 */
r13 = (uint64_t)(0x0);  /* movq $0x0, %%r13 */
ns_w = (ns_u128)r13 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq %%rdx, %%r13 */
ns_w = (ns_u128)rax * (ns_u128)rcx; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rcx */
ns_w = (ns_u128)r13 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* addq %%rax, %%r13 */
ns_w = (ns_u128)r14 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* adcq %%rdx, %%r14 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r9; if (ns_n) { cf = (ns_t >> (64 - ns_n)) & 1; ns_t = (ns_t << ns_n) & 0xffffffffffffffffULL; zf = ns_t == 0; } r9 = ns_t;  /* shlq $0x1, %%r9 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r10; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r10 = ns_t;  /* rclq $0x1, %%r10 */
r15 = (uint64_t)(0x0);  /* movq $0x0, %%r15 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r11; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r11 = ns_t;  /* rclq $0x1, %%r11 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r12; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r12 = ns_t;  /* rclq $0x1, %%r12 */
rax = r8;  /* movq %%r8, %%rax */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r13; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r13 = ns_t;  /* rclq $0x1, %%r13 */
ns_n = (unsigned)((uint64_t)(0x1)) & 63; ns_t = r14; if (ns_n) { while (ns_n--) { ns_s = ns_t >> 63; ns_t = (ns_t << 1) | cf; cf = (unsigned)ns_s; } } r14 = ns_t;  /* rclq $0x1, %%r14 */
ns_w = (ns_u128)r15 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq $0x0, %%r15 */
ns_w = (ns_u128)rax * (ns_u128)rax; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rax */
r8 = rax;  /* movq %%rax, %%r8 */
rax = rsi;  /* movq %%rsi, %%rax */
ns_w = (ns_u128)r9 + rdx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %%rdx, %%r9 */
rsi = (uint64_t)(0x0);  /* movq $0x0, %%rsi */
ns_w = (ns_u128)rsi + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* adcq $0x0, %%rsi */
ns_w = (ns_u128)rax * (ns_u128)rax; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rax */
ns_w = (ns_u128)rsi + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rsi = (uint64_t)ns_w;  /* addq %%rax, %%rsi */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rax = rcx;  /* movq %%rcx, %%rax */
ns_w = (ns_u128)r10 + rsi; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%rsi, %%r10 */
ns_w = (ns_u128)r11 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq %%rdx, %%r11 */
rcx = (uint64_t)(0x0);  /* movq $0x0, %%rcx */
ns_w = (ns_u128)rcx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rcx = (uint64_t)ns_w;  /* adcq $0x0, %%rcx */
ns_w = (ns_u128)rax * (ns_u128)rax; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rax */
ns_w = (ns_u128)rcx + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rcx = (uint64_t)ns_w;  /* addq %%rax, %%rcx */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
rax = rbx;  /* movq %%rbx, %%rax */
ns_w = (ns_u128)r12 + rcx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* addq %%rcx, %%r12 */
ns_w = (ns_u128)r13 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq %%rdx, %%r13 */
rbx = (uint64_t)(0x0);  /* movq $0x0, %%rbx */
ns_w = (ns_u128)rbx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* adcq $0x0, %%rbx */
ns_w = (ns_u128)rax * (ns_u128)rax; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rax */
ns_w = (ns_u128)rbx + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rbx = (uint64_t)ns_w;  /* addq %%rax, %%rbx */
ns_w = (ns_u128)rdx + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; rdx = (uint64_t)ns_w;  /* adcq $0x0, %%rdx */
ns_w = (ns_u128)r14 + rbx; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* addq %%rbx, %%r14 */
ns_w = (ns_u128)r15 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq %%rdx, %%r15 */
rsi = (uint64_t)(_PRM_);  /* movq %0, %%rsi */
rax = r12;  /* movq %%r12, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r8 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%rax, %%r8 */
r12 = (uint64_t)(0x0);  /* movq $0x0, %%r12 */
ns_w = (ns_u128)r12 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r12 = (uint64_t)ns_w;  /* adcq %%rdx, %%r12 */
rax = r13;  /* movq %%r13, %%rax */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r9 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %%rax, %%r9 */
r13 = (uint64_t)(0x0);  /* movq $0x0, %%r13 */
ns_w = (ns_u128)r13 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq %%rdx, %%r13 */
ns_w = (ns_u128)r9 + r12; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* addq %%r12, %%r9 */
rax = r14;  /* movq %%r14, %%rax */
ns_w = (ns_u128)r13 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r13 = (uint64_t)ns_w;  /* adcq $0x0, %%r13 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r10 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%rax, %%r10 */
r14 = (uint64_t)(0x0);  /* movq $0x0, %%r14 */
ns_w = (ns_u128)r14 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* adcq %%rdx, %%r14 */
ns_w = (ns_u128)r10 + r13; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* addq %%r13, %%r10 */
rax = r15;  /* movq %%r15, %%rax */
ns_w = (ns_u128)r14 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r14 = (uint64_t)ns_w;  /* adcq $0x0, %%r14 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
ns_w = (ns_u128)r11 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%rax, %%r11 */
r15 = (uint64_t)(0x0);  /* movq $0x0, %%r15 */
ns_w = (ns_u128)r15 + rdx + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq %%rdx, %%r15 */
ns_w = (ns_u128)r11 + r14; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* addq %%r14, %%r11 */
rax = r15;  /* movq %%r15, %%rax */
ns_w = (ns_u128)r15 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r15 = (uint64_t)ns_w;  /* adcq $0x0, %%r15 */
ns_w = (ns_u128)rax * (ns_u128)rsi; rax = (uint64_t)ns_w; rdx = (uint64_t)(ns_w >> 64); cf = rdx != 0;  /* mulq %%rsi */
rbx = NS_LD((uintptr_t)&(zn));  /* movq %1, %%rbx */
ns_w = (ns_u128)r8 + rax; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %%rax, %%r8 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
rcx = (rcx & ~0xffULL) | (((uint64_t)(0x0)) & 0xffULL);  /* mov $0x0, %%cl */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x0) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x0, %%cl */
r12 = r8;  /* movq %%r8, %%r12 */
ns_w = (ns_u128)r8 + (uint64_t)(_PRM_); cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r8 = (uint64_t)ns_w;  /* addq %0, %%r8 */
r13 = r9;  /* movq %%r9, %%r13 */
ns_w = (ns_u128)r9 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r9 = (uint64_t)ns_w;  /* adcq $0x0, %%r9 */
r14 = r10;  /* movq %%r10, %%r14 */
ns_w = (ns_u128)r10 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r10 = (uint64_t)ns_w;  /* adcq $0x0, %%r10 */
r15 = r11;  /* movq %%r11, %%r15 */
ns_w = (ns_u128)r11 + (uint64_t)(0x0) + cf; cf = (unsigned)(ns_w >> 64) & 1; zf = (uint64_t)ns_w == 0; r11 = (uint64_t)ns_w;  /* adcq $0x0, %%r11 */
ns_w = (ns_u128)(rcx & 0xffULL) + ((uint64_t)(0x1) & 0xffULL) + cf; cf = (unsigned)(ns_w >> 8) & 1; zf = ((uint64_t)ns_w & 0xffULL) == 0; rcx = (rcx & ~0xffULL) | ((((uint64_t)ns_w & 0xffULL)) & 0xffULL);  /* adc $0x1, %%cl */
ns_n = (unsigned)((uint64_t)(0x2)) & 31; ns_t = (rcx & 0xffULL); if (ns_n) { cf = (ns_t >> (ns_n - 1)) & 1; ns_t >>= ns_n; zf = ns_t == 0; } rcx = (rcx & ~0xffULL) | ((ns_t) & 0xffULL);  /* shr $0x2, %%cl */
rax = NS_LD((uintptr_t)&(zn));  /* movq %1, %%rax */
ns_s = 0 - (uint64_t)(!cf); ns_t = r8; r8 = (ns_t & ~ns_s) | (r12 & ns_s);  /* cmovnc %%r12, %%r8 */
NS_LD(rax + (uint64_t)(int64_t)(8*0)) = r8;  /* movq %%r8, 8*0(%%rax) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r9; r9 = (ns_t & ~ns_s) | (r13 & ns_s);  /* cmovnc %%r13, %%r9 */
NS_LD(rax + (uint64_t)(int64_t)(8*1)) = r9;  /* movq %%r9, 8*1(%%rax) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r10; r10 = (ns_t & ~ns_s) | (r14 & ns_s);  /* cmovnc %%r14, %%r10 */
NS_LD(rax + (uint64_t)(int64_t)(8*2)) = r10;  /* movq %%r10, 8*2(%%rax) */
ns_s = 0 - (uint64_t)(!cf); ns_t = r11; r11 = (ns_t & ~ns_s) | (r15 & ns_s);  /* cmovnc %%r15, %%r11 */
NS_LD(rax + (uint64_t)(int64_t)(8*3)) = r11;  /* movq %%r11, 8*3(%%rax) */
#undef NS_RETURN
}
}

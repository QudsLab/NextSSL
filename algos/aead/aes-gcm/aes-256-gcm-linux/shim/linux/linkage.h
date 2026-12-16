/* NextSSL: the three macros of the Linux kernel's <linux/linkage.h> that the assembly uses. */
#define SYM_FUNC_START(name) .globl name; .p2align 4; name:
#define SYM_FUNC_END(name)
#define RET ret

/* NextSSL compat (not upstream code): selects the machine description and renames the namespace for every unit that uses NTL. */
#ifndef NS_NTL_MACH_DESC
#define NS_NTL_MACH_DESC
/* every exported name of the library lives in a namespace with the project prefix */
#define NTL nextssl__NTL
/* long double differs between the targets and is not used */
/* C++11 type traits (what upstream's configure detects on every current compiler). */
#define NTL_HAVE_COPY_TRAITS1 1
#define NTL_DISABLE_LONGDOUBLE
#if defined(__LP64__) || defined(_LP64)
#include <NTL/mach_desc_lp64.h>
#else
#include <NTL/mach_desc_32.h>
#if defined(_WIN64)
#undef NTL_BITS_PER_SIZE_T
#define NTL_BITS_PER_SIZE_T (64)
#endif
#endif
#endif

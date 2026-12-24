/* NextSSL compat (not upstream code): GMP is served by GNU mini-gmp. */
#ifndef NS_COMPAT_GMP
#define NS_COMPAT_GMP
#include "mini-gmp.h"
#include "mini-mpq.h"
#include "mini-gmp-extra.h"
/* GMP's own definitions (gmp.h) that mini-gmp leaves out. */
#define mpz_div_2exp mpz_fdiv_q_2exp
#ifndef GMP_LIMB_MAX
#define GMP_LIMB_MAX ((mp_limb_t) ~ (mp_limb_t) 0)
#endif
int gmp_printf(const char *fmt, ...);
int mpz_kronecker(const mpz_t a, const mpz_t b);
int mpz_jacobi(const mpz_t a, const mpz_t b);
#endif

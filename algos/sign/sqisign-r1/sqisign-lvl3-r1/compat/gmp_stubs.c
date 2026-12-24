/* NextSSL compat (not upstream code): mini-gmp has no Kronecker/Jacobi symbol. The upstream wrappers ibz_kronecker and
 * ibz_jacobi have no caller in the signing, verification or key generation code (the one inline use of mpz_jacobi, with a
 * prime modulus, is patched to mpz_legendre), so these only satisfy the linker and stop the process if ever reached. */
#include <stdlib.h>
#include "gmp.h"
int mpz_kronecker(const mpz_t a, const mpz_t b) { (void)a; (void)b; abort(); }
int mpz_jacobi(const mpz_t a, const mpz_t b) { (void)a; (void)b; abort(); }
/* only the upstream's debug printers call this; they have no caller */
int gmp_printf(const char *fmt, ...) { (void)fmt; abort(); }

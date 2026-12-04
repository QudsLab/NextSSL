/* NextSSL compat (not upstream code): explicit_bzero is glibc/BSD only. The volatile function pointer keeps the compiler from
 * removing the zeroisation, as the library function does. */
#include <string.h>
void explicit_bzero(void *p, size_t n) {
    static void *(*volatile fill)(void *, int, size_t) = memset;
    fill(p, 0, n);
}

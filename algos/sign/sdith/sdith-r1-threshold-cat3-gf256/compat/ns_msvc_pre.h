/* NextSSL compat (not upstream), force-included on MSVC targets only. */
#include <stdlib.h>
#define aligned_alloc(a, n) malloc(n)
static __inline int posix_memalign(void **p, size_t a, size_t n) {
    (void)a;
    *p = malloc(n);
    return *p ? 0 : 12; /* ENOMEM */
}

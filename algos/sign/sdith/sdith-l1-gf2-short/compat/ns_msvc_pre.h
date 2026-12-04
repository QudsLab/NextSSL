/* NextSSL compat (not upstream), force-included on MSVC targets only. */
#include <stdlib.h>
#define aligned_alloc(a, n) malloc(n)

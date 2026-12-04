/* NextSSL compat (not upstream code): compile-time check of the sizes the adapter states. */
#include "types.h"
_Static_assert(sizeof(sk_t) == 4670, "sk");
_Static_assert(sizeof(pk_t) == 2542, "pk");
_Static_assert(sizeof(ct_t) == 2542, "ct");
_Static_assert(sizeof(ss_t) == 32, "ss");

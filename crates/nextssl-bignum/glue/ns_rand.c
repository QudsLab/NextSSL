/* NextSSL compat layer, routes to libtommath.
 * Random source hook: forwards to libtommath's mp_rand_source. No generator is implemented here.
 */
#include "nextssl_ltm_rename.h"

#include <stddef.h>

#include "tommath.h"

#include "../include/nextssl_bignum.h"

/* Per-thread hook: two threads running different algorithms must never draw from each other's
 * EntropySource. libtommath's mp_rand_source is process-wide, so it always points at adapter_,
 * which reads this thread's hook and fails closed when none is set (never falls back to the OS). */
#if defined(_MSC_VER) && !defined(__clang__)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif
static NS_TLS int (*g_fn)(unsigned char *, size_t) = NULL;

static mp_err adapter_(void *out, size_t n)
{
    if (g_fn == NULL || g_fn((unsigned char *)out, n) != 1) {
        return MP_ERR;
    }
    return MP_OKAY;
}

void nextssl_bignum_rand_set(int (*fn)(unsigned char *buf, size_t len))
{
    g_fn = fn;
    mp_rand_source(adapter_);
}

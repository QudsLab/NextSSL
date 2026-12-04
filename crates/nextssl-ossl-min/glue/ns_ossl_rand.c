/* NextSSL glue (NOT upstream code, not crypto): OpenSSL's RAND_* API on top of the caller's entropy callback.
 * Same per-thread callback pattern as the shim.c of every algorithm crate (rng_set / rng_failed). There is no DRBG
 * and no fallback: without a callback, or when the callback fails, the request fails and the output is zeroed. */
#include <stddef.h>
#include <string.h>
#include <openssl/rand.h>

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

static NS_TLS nextssl_ossl_min_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;

void nextssl_ossl_min_rng_set(nextssl_ossl_min_fill_fn fill, void *ctx)
{
    ns_fill = fill;
    ns_ctx = ctx;
    ns_fail = 0;
}

int nextssl_ossl_min_rng_failed(void)
{
    return ns_fail;
}

int RAND_bytes(unsigned char *buf, int num)
{
    if (num < 0) {
        ns_fail = 1;
        return 0;
    }
    if (num == 0)
        return 1;
    if (buf == NULL) {
        ns_fail = 1;
        return 0;
    }
    if (ns_fill == NULL || ns_fill(ns_ctx, buf, (size_t)num) != 0) {
        memset(buf, 0, (size_t)num);
        ns_fail = 1;
        return 0;
    }
    return 1;
}

int RAND_priv_bytes(unsigned char *buf, int num)
{
    return RAND_bytes(buf, num);
}

int RAND_status(void)
{
    return ns_fill != NULL;
}

void RAND_seed(const void *buf, int num)
{
    (void)buf;
    (void)num;
}

void RAND_add(const void *buf, int num, double randomness)
{
    (void)buf;
    (void)num;
    (void)randomness;
}

/* NextSSL adapter for ecdh-fourq (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

/* Randomness: every byte the upstream asks for comes from the caller's entropy source, through a per-thread callback. */
typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;

void nextssl__ecdh_fourq__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__ecdh_fourq__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "FourQ_32bit/FourQ_api.h"
int random_bytes(unsigned char *out, unsigned int n) { return ns_random(out, n) == 0; }
/* the library reads keys as 32-bit words, so they are copied to aligned buffers */
typedef union { uint32_t w[8]; uint8_t b[32]; } buf;
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    buf s, p; int r = CompressedKeyGeneration(s.b, p.b) == ECCRYPTO_SUCCESS ? 0 : -3;
    memcpy(sk, s.b, 32); memcpy(pk, p.b, 32); memset(&s, 0, sizeof s);
    return r;
}
int shim_agree(uint8_t *ss, const uint8_t *pk, const uint8_t *sk) {
    buf s, p, o; int r;
    memcpy(s.b, sk, 32); memcpy(p.b, pk, 32); memset(&o, 0, sizeof o);
    r = CompressedSecretAgreement(s.b, p.b, o.b) == ECCRYPTO_SUCCESS ? 0 : -1;
    memcpy(ss, o.b, 32); memset(&s, 0, sizeof s); memset(&o, 0, sizeof o);
    return r;
}

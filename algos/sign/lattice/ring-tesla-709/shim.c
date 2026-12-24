/* NextSSL adapter for ring-tesla-709 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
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

void nextssl__ring_tesla_709__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__ring_tesla_709__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        /* the call is reported as failed and its output dropped; a counter stream lets rejection loops end */
        static NS_TLS uint64_t c;
        unsigned char *o = (unsigned char *)out;
        while (n--) {
            uint64_t x = ++c * 0x9E3779B97F4A7C15ull;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
            *o++ = (unsigned char)((x ^ (x >> 27)) >> 32);
        }
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "tesla.h"
#include "crypto_hash_sha256.h"

int RAND_bytes(unsigned char *buf, int num) { ns_random(buf, (size_t)num); return 1; } /* a failure is reported by rng_failed(); the upstream would abort the process */

/* the wire format is the structures of the upstream, 32-bit little-endian words */
static void put(uint8_t *o, const RINGELT *a, size_t n) { size_t i; for (i = 0; i < 4 * n; i++) o[i] = (uint8_t)(a[i / 4] >> (8 * (i % 4))); }
static int get(RINGELT *a, const uint8_t *b, size_t n) {
    size_t i;
    int bad = 0;
    for (i = 0; i < n; i++) {
        a[i] = (uint32_t)b[4 * i] | (uint32_t)b[4 * i + 1] << 8 | (uint32_t)b[4 * i + 2] << 16 | (uint32_t)b[4 * i + 3] << 24;
        bad |= a[i] >= Q;
    }
    return bad;
}
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    signing_key_t s;
    public_key_t p;
    gen_sk(&s);
    gen_pk(&p, s);
    put(pk, p.t1, N); put(pk + 4 * N, p.t2, N);
    put(sk, s.s, N); put(sk + 4 * N, s.e1, N); put(sk + 8 * N, s.e2, N);
    memset(&s, 0, sizeof s);
    return 0;
}
int shim_sign(uint8_t *sig, size_t *n, const uint8_t *m, size_t l, const uint8_t *sk) {
    signing_key_t s;
    signature_t g;
    uint8_t d[32];
    if (get(s.s, sk, N) | get(s.e1, sk + 4 * N, N) | get(s.e2, sk + 8 * N, N)) return -1;
    crypto_hash_sha256(d, m, l);
    sign(&g, s, d, 32);
    memset(&s, 0, sizeof s);
    put(sig, g.z, N);
    memcpy(sig + 4 * N, g.c_dash, 32);
    *n = 4 * N + 32;
    return 0;
}
int shim_verify(const uint8_t *sig, size_t n, const uint8_t *m, size_t l, const uint8_t *pk) {
    public_key_t p;
    signature_t g;
    uint8_t d[32];
    size_t i;
    if (n != 4 * N + 32 || (get(p.t1, pk, N) | get(p.t2, pk + 4 * N, N) | get(g.z, sig, N))) return -1;
    /* the size bound on z is part of the scheme; the upstream verify leaves it out */
    for (i = 0; i < N; i++) if (ABS(g.z[i]) > B - U) return -1;
    memcpy(g.c_dash, sig + 4 * N, 32);
    crypto_hash_sha256(d, m, l);
    return verify(g, p, d, 32) != 1;
}

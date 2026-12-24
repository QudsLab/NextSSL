/* NextSSL adapter for bcns15 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__bcns15__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__bcns15__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "fft.h"
#include "rlwe_a.h"
#include "rlwe_kex.h"
#include "rlwe_rand.h"

void *(*volatile rlwe_memset_volatile)(void *, int, size_t) = memset;

/* The random-number interface of rlwe_rand.h, answered by the caller's entropy source. */
int dev_urandom_init(int *c) { *c = 0; return 1; }
int RAND_CHOICE_init(int *c) { *c = 0; return 1; }
void dev_urandom_cleanup(int *c) { (void)c; }
void RAND_CHOICE_cleanup(int *c) { (void)c; }
uint8_t RANDOM8(int *c) { uint8_t v; (void)c; (void)ns_random(&v, 1); return v; }
uint32_t RANDOM32(int *c) { uint32_t v; (void)c; (void)ns_random(&v, 4); return v; }
uint64_t RANDOM64(int *c) { uint64_t v; (void)c; (void)ns_random(&v, 8); return v; }
void RANDOM192(uint64_t r[3], int *c) { (void)c; (void)ns_random(r, 24); }

static void put(uint8_t *o, const uint32_t *x) {
    size_t i;
    for (i = 0; i < 4096; i++) o[i] = (uint8_t)(x[i / 4] >> 8 * (i % 4));
}
static void get(uint32_t *x, const uint8_t *o) {
    size_t i;
    memset(x, 0, 4096);
    for (i = 0; i < 4096; i++) x[i / 4] |= (uint32_t)o[i] << 8 * (i % 4);
}
static void put64(uint8_t *o, const uint64_t *x) {
    size_t i;
    for (i = 0; i < 128; i++) o[i] = (uint8_t)(x[i / 8] >> 8 * (i % 8));
}

/* pk = b, sk = s, ciphertext = b' || c (cross-rounding bits), secret = 1024 bits; all words little-endian. */
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    uint32_t s[1024], b[1024];
    FFT_CTX x;
    if (!FFT_CTX_init(&x)) return 1;
    int r = rlwe_kex_generate_keypair(rlwe_a, s, b, &x);
    put(pk, b);
    put(sk, s);
    memset(s, 0, sizeof s);
    FFT_CTX_clear(&x);
    FFT_CTX_free(&x);
    return r != 1;
}

int shim_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    uint32_t s[1024], b[1024], a[1024];
    uint64_t c[16], k[16];
    FFT_CTX x;
    if (!FFT_CTX_init(&x)) return 1;
    int r = rlwe_kex_generate_keypair(rlwe_a, s, b, &x);
    get(a, pk);
    if (r == 1) r = rlwe_kex_compute_key_bob(a, s, c, k, &x);
    put(ct, b);
    put64(ct + 4096, c);
    put64(ss, k);
    memset(s, 0, sizeof s);
    memset(k, 0, sizeof k);
    FFT_CTX_clear(&x);
    FFT_CTX_free(&x);
    return r != 1;
}

int shim_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    uint32_t s[1024], b[1024];
    uint64_t c[16], k[16];
    size_t i;
    FFT_CTX x;
    if (!FFT_CTX_init(&x)) return 1;
    get(s, sk);
    get(b, ct);
    memset(c, 0, sizeof c);
    for (i = 0; i < 128; i++) c[i / 8] |= (uint64_t)ct[4096 + i] << 8 * (i % 8);
    int r = rlwe_kex_compute_key_alice(b, s, c, k, &x);
    put64(ss, k);
    memset(s, 0, sizeof s);
    memset(k, 0, sizeof k);
    FFT_CTX_clear(&x);
    FFT_CTX_free(&x);
    return r != 1;
}

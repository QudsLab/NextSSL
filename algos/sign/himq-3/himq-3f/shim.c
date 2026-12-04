/* Generated shim (not crypto): routes the upstream's randombytes() to the caller's entropy
 * source through a per-thread callback, so every random byte comes from the nextssl EntropySource. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;

void nextssl__himq_3f__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__himq_3f__rng_failed(void) { return ns_fail; }

int randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        memset(output, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

/* The upstream draws its secret matrices with libc random() (unseeded, so predictable keys). build.rs maps that call
 * here: one byte from the caller's entropy source (the upstream reduces it mod 256). randombytes zeroes the buffer and
 * latches the failure the Rust glue reports; a zero matrix is never invertible, so on failure return a varying filler
 * to let the upstream's retry loop end. */
long nextssl_himq_random(void) {
    static NS_TLS unsigned long long filler;
    unsigned char b = 0;
    if (randombytes(&b, 1) == 0) return (long)b;
    filler += 0x9E3779B97F4A7C15ull;
    return (long)(filler >> 56);
}

/* The upstream also uses rand() (seeded with time(NULL)) for secret values: build.rs maps rand() here and srand() to
 * nothing. Same range as rand() (non-negative int); the failure handling is that of nextssl_himq_random. */
int nextssl_himq_rand(void) {
    unsigned long v = 0;
    int i;
    for (i = 0; i < 4; i++) v = (v << 8) | (unsigned long)(nextssl_himq_random() & 0xff);
    return (int)(v & 0x7fffffffUL);
}

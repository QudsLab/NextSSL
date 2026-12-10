/* Shim (not crypto): routes the upstream's random-byte function to the caller's entropy source through a
 * per-thread callback (upstream OS/NIST-DRBG random code is not compiled), and exposes thin one-shot wrappers
 * with fixed names over the upstream kem API. */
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

void nextssl__nts_kem_13_136__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__nts_kem_13_136__rng_failed(void) { return ns_fail; }

#if defined(__wasm__)
/* wasm32 has no setjmp/longjmp: setjmp is a no-op and a failed entropy source is handled in randombytes below. */
typedef int jmp_buf[1];
#define setjmp(b) 0
#else
#include <setjmp.h>
#endif
static NS_TLS jmp_buf ns_jb;
static NS_TLS int ns_jb_set;

static int ns_get(unsigned char *output, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        memset(output, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

/* The upstream ignores randombytes() errors and retries forever (rejection sampling), so an entropy failure must leave the C code:
 * jump back to the wrapper below, which reports it (ns_fail stays set). */
int randombytes(unsigned char *x, unsigned long long xlen) {
    if (ns_get(x, (size_t)xlen) == 0) return 0;
#if 1 /* every target (ASan: a longjmp out of nts_kem_create leaked its allocations) */
    /* Entropy failed: ns_fail stays set, so the Rust glue returns an error and discards every output. The upstream
     * ignores the error and retries its rejection sampling forever, so hand it distinct filler bytes to let it end. */
    { static NS_TLS uint64_t ns_filler; unsigned long long i;
      for (i = 0; i < xlen; i++) { ns_filler += 0x9E3779B97F4A7C15u; x[i] = (unsigned char)(ns_filler >> 56); } }
#else
    if (ns_jb_set) longjmp(ns_jb, 1);
#endif
    return -1;
}
void randombytes_init(const unsigned char *e, const unsigned char *p, int s) { (void)e; (void)p; (void)s; }


extern int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);
extern int crypto_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
extern int crypto_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
int nsw_keypair(uint8_t *pk, uint8_t *sk) { int rc; if (setjmp(ns_jb) != 0) { ns_jb_set = 0; return -1; } ns_jb_set = 1; rc = crypto_kem_keypair(pk, sk) == 0 ? 0 : -1; ns_jb_set = 0; return rc; }
int nsw_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) { int rc; if (setjmp(ns_jb) != 0) { ns_jb_set = 0; return -1; } ns_jb_set = 1; rc = crypto_kem_enc(ct, ss, pk) == 0 ? 0 : -1; ns_jb_set = 0; return rc; }
int nsw_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { int rc; if (setjmp(ns_jb) != 0) { ns_jb_set = 0; return -1; } ns_jb_set = 1; rc = crypto_kem_dec(ss, ct, sk); ns_jb_set = 0; return rc; }


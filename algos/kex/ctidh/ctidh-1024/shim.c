/* NextSSL shim (not crypto). Routes every random byte of the upstream to the caller's entropy
 * source through a per-thread callback, and wraps the upstream key/group-action calls. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "csidh.h"
#include "random.h"

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

typedef char ns_check_pk[(sizeof(public_key) == 128) ? 1 : -1];
typedef char ns_check_sk[(sizeof(private_key) == 130) ? 1 : -1];

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;
static NS_TLS uint64_t ns_dead;

void nextssl__ctidh_1024__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *v = p;
    while (n--) *v++ = 0;
}

/* The upstream's randombytes() cannot report failure and its rejection loops never end on constant
 * bytes. After a failure the buffer is filled with a counter sequence so the loops terminate; the
 * failure flag is sticky and every result of that call is discarded with an error. */
void randombytes(void *x, size_t n) {
    unsigned char *out = x;
    size_t i;
    if (n == 0) return;
    if (!ns_fail && ns_fill != NULL && ns_fill(ns_ctx, out, n) == 0) return;
    ns_fail = 1;
    for (i = 0; i < n; i++) {
        uint64_t z = (ns_dead += UINT64_C(0x9E3779B97F4A7C15));
        z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
        out[i] = (unsigned char)(z ^ (z >> 31));
    }
}

/* 0 ok, -1 group action rejected its input, -3 entropy failure. */
int nextssl__ctidh_1024__keypair(unsigned char *pk, unsigned char *sk) {
    private_key s;
    public_key p;
    int rc = 0;
    csidh_private_withrng_bytes(&s, 0, ctidh_fillrandom_default);
    if (!ns_fail && !csidh(&p, &base, &s)) rc = -1;
    if (ns_fail) rc = -3;
    if (rc == 0) {
        public_key_to_bytes((char *)pk, &p);
        memcpy(sk, &s, sizeof s);
    }
    ns_wipe(&s, sizeof s);
    return rc;
}

/* 0 ok, -1 invalid peer public key, -2 invalid private key, -3 entropy failure. */
int nextssl__ctidh_1024__agree(unsigned char *ss, const unsigned char *pk, const unsigned char *sk) {
    private_key s;
    public_key in, out;
    int rc = 0;
    memcpy(&s, sk, sizeof s);
    public_key_from_bytes(&in, (const char *)pk);
    if (!csidh_private_valid(&s)) rc = -2;
    else if (!csidh(&out, &in, &s)) rc = -1;
    if (ns_fail) rc = -3;
    if (rc == 0) public_key_to_bytes((char *)ss, &out);
    ns_wipe(&s, sizeof s);
    ns_wipe(&out, sizeof out);
    return rc;
}

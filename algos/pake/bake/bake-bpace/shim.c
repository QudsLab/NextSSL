/* Shim (not crypto): holds the bee2 BPACE state, the settings it keeps pointers to and the caller's random octets in
   one buffer provided by the caller (it must not move). Both key confirmations are on. */
#include <stddef.h>
#include <string.h>
#include "bee2/core/err.h"
#include "bee2/crypto/bake.h"
#include "bee2/crypto/bign.h"

#define NS_RND 4096
#define NS_HELLO 1024

typedef struct {
    unsigned char rnd[NS_RND];
    unsigned char hello[NS_HELLO];
    size_t used;
    int exhausted;
    union { unsigned long long align; unsigned char b[1]; } state;
} ns_ctx;

static void ns_rng(void *buf, size_t count, void *p) {
    ns_ctx *c = (ns_ctx *)p;
    if (count > NS_RND - c->used) {
        c->exhausted = 1;
        memset(buf, 0, count);
        return;
    }
    memcpy(buf, c->rnd + c->used, count);
    c->used += count;
}

size_t shim_size(void) { return offsetof(ns_ctx, state) + bakeBPACE_keep(128); }

int shim_start(void *mem, size_t cap, const unsigned char *rnd, size_t rndlen, const unsigned char *pwd, size_t pwdlen,
               const unsigned char *hello, size_t hellolen) {
    ns_ctx *c = (ns_ctx *)mem;
    bign_params params;
    bake_settings settings;
    if (cap < shim_size() || rndlen != NS_RND || hellolen > NS_HELLO) return -1;
    memcpy(c->rnd, rnd, NS_RND);
    if (hellolen) memcpy(c->hello, hello, hellolen);
    c->used = 0;
    c->exhausted = 0;
    if (bignParamsStd(&params, "1.2.112.0.2.0.34.101.45.3.1") != ERR_OK) return -1;
    memset(&settings, 0, sizeof settings);
    settings.kca = settings.kcb = TRUE;
    settings.helloa = hellolen ? c->hello : 0;
    settings.helloa_len = hellolen;
    settings.rng = ns_rng;
    settings.rng_state = c;
    return bakeBPACEStart(c->state.b, &params, &settings, pwd, pwdlen) == ERR_OK ? 0 : -1;
}

/* step 2 .. 6 of the protocol; 0 = ok */
int shim_step(void *mem, int step, const unsigned char *in, unsigned char *out) {
    ns_ctx *c = (ns_ctx *)mem;
    err_t e;
    switch (step) {
    case 2: e = bakeBPACEStep2(out, c->state.b); break;
    case 3: e = bakeBPACEStep3(out, in, c->state.b); break;
    case 4: e = bakeBPACEStep4(out, in, c->state.b); break;
    case 5: e = bakeBPACEStep5(out, in, c->state.b); break;
    case 6: e = bakeBPACEStep6(in, c->state.b); break;
    default: return -1;
    }
    return e == ERR_OK && !c->exhausted ? 0 : -1;
}

int shim_key(void *mem, unsigned char *key) {
    ns_ctx *c = (ns_ctx *)mem;
    return bakeBPACEStepG(key, c->state.b) == ERR_OK ? 0 : -1;
}

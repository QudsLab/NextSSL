/*
 * NextSSL glue for OpenSSL's HMAC (crypto/hmac/hmac.c, verbatim) over OpenSSL's SHA3-256 (crypto/sha/sha3.c and
 * the x86_64 Keccak-f[1600] assembly) (not cryptographic code).
 *
 * The EVP digest functions hmac.c calls are given here for the one digest this crate builds: an EVP_MD_CTX is a
 * KECCAK1600_CTX plus its EVP_MD, DigestInit/Update/Final call ossl_sha3_init (pad 0x06, 256 bits) /
 * ossl_sha3_update / ossl_sha3_final, copy_ex copies the context (what OpenSSL's SHA-3 provider does, without
 * providers). EVP_Q_mac (used only by the one-shot HMAC(), which
 * this crate never calls) returns NULL. The nextssl_hmac_* functions drive hmac.c the way OpenSSL's HMAC provider
 * does: the key is set once (HMAC_Init_ex), every message starts from a copy of that keyed context (the state
 * HMAC_Init_ex with a NULL key gives), then HMAC_Update and HMAC_Final.
 *
 * OPENSSL_ia32cap_P and OPENSSL_cpuid_setup are what crypto/cpuid.c of OpenSSL 3.5.6 defines for x86_64 (the
 * OPENSSL_ia32cap environment override is left out: NextSSL takes no settings from the environment); the body of
 * OPENSSL_cpuid_setup is OpenSSL's path without that variable, copied line by line. The CPU
 * probe is kept for OPENSSL_cleanse (x86_64cpuid.pl), which the HMAC code uses. Every global here and in the
 * assembly is renamed by build.rs to nextssl__hmac_sha3_256_ossl__<name>.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "internal/sha3.h"
#include <openssl/hmac.h>
#include "hmac_local.h"

#define OPENSSL_IA32CAP_P_MAX_INDEXES 10
typedef uint64_t IA32CAP;

unsigned int OPENSSL_ia32cap_P[OPENSSL_IA32CAP_P_MAX_INDEXES];

IA32CAP OPENSSL_ia32_cpuid(unsigned int *);

void OPENSSL_cpuid_setup(void)
{
    static int trigger = 0;
    IA32CAP vec;

    if (trigger)
        return;

    trigger = 1;
    vec = OPENSSL_ia32_cpuid(OPENSSL_ia32cap_P);

    /*
     * |(1<<10) sets a reserved bit to signal that variable
     * was initialized already... This is to avoid interference
     * with cpuid snippets in ELF .init segment.
     */
    OPENSSL_ia32cap_P[0] = (unsigned int)vec | (1 << 10);
    OPENSSL_ia32cap_P[1] = (unsigned int)(vec >> 32);
}

/* ---- EVP digest layer for SHA3-256 (shapes from include/openssl/evp.h) ---- */

struct evp_md_st {
    int md_size;
    int block_size;
};

struct evp_md_ctx_st {
    const EVP_MD *md;
    KECCAK1600_CTX sha;
};

static const EVP_MD nextssl_sha3_md = { 32, 136 };

int EVP_MD_get_size(const EVP_MD *md)
{
    return md == NULL ? -1 : md->md_size;
}

int EVP_MD_get_block_size(const EVP_MD *md)
{
    return md == NULL ? -1 : md->block_size;
}

int EVP_MD_xof(const EVP_MD *md)
{
    (void)md;
    return 0;
}

const char *EVP_MD_get0_name(const EVP_MD *md)
{
    return md == NULL ? NULL : "SHA3-256";
}

EVP_MD_CTX *EVP_MD_CTX_new(void)
{
    return OPENSSL_zalloc(sizeof(EVP_MD_CTX));
}

int EVP_MD_CTX_reset(EVP_MD_CTX *ctx)
{
    if (ctx != NULL)
        OPENSSL_cleanse(ctx, sizeof(*ctx));
    return 1;
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx)
{
    if (ctx == NULL)
        return;
    EVP_MD_CTX_reset(ctx);
    OPENSSL_free(ctx);
}

void EVP_MD_CTX_set_flags(EVP_MD_CTX *ctx, int flags)
{
    (void)ctx;
    (void)flags;
}

int EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in)
{
    if (out == NULL || in == NULL || in->md == NULL)
        return 0;
    if (out != in)
        memcpy(out, in, sizeof(*out));
    return 1;
}

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl)
{
    (void)impl;
    if (ctx == NULL || type != &nextssl_sha3_md)
        return 0;
    ctx->md = type;
    return ossl_sha3_init(&ctx->sha, '\x06', 256);
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt)
{
    if (ctx == NULL || ctx->md == NULL)
        return 0;
    return ossl_sha3_update(&ctx->sha, d, cnt);
}

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s)
{
    if (ctx == NULL || ctx->md == NULL)
        return 0;
    if (!ossl_sha3_final(&ctx->sha, md, 32))
        return 0;
    if (s != NULL)
        *s = 32;
    return 1;
}

unsigned char *EVP_Q_mac(OSSL_LIB_CTX *libctx, const char *name, const char *propq, const char *subalg,
    const OSSL_PARAM *params, const void *key, size_t keylen, const unsigned char *data, size_t datalen,
    unsigned char *out, size_t outsize, size_t *outlen)
{
    (void)libctx, (void)name, (void)propq, (void)subalg, (void)params, (void)key, (void)keylen;
    (void)data, (void)datalen, (void)out, (void)outsize;
    if (outlen != NULL)
        *outlen = 0;
    return NULL;
}

/* ---- NextSSL entry points ---- */

/* A keyed HMAC-SHA3-256 context (HMAC_CTX_new + HMAC_Init_ex), or NULL. keylen >= 0. */
HMAC_CTX *nextssl_hmac_new(const unsigned char *key, int keylen)
{
    HMAC_CTX *c = HMAC_CTX_new();

    if (c == NULL)
        return NULL;
    if (!HMAC_Init_ex(c, key, keylen, &nextssl_sha3_md, NULL)) {
        HMAC_CTX_free(c);
        return NULL;
    }
    return c;
}

/* A heap copy of a keyed context, ready for HMAC_Update (incremental use), or NULL. */
HMAC_CTX *nextssl_hmac_dup(HMAC_CTX *keyed)
{
    HMAC_CTX *c = HMAC_CTX_new();

    if (c == NULL)
        return NULL;
    if (!HMAC_CTX_copy(c, keyed) || !HMAC_Init_ex(c, NULL, 0, NULL, NULL)) {
        HMAC_CTX_free(c);
        return NULL;
    }
    return c;
}

/*
 * The 32-byte HMAC of one message under `keyed`, which is only read. The message runs on a context whose digest
 * contexts live on this stack frame: md_ctx starts as a copy of the keyed inner context and o_ctx is a copy of the
 * keyed outer context, which is the state HMAC_Init_ex(ctx, NULL, 0, NULL, NULL) leaves (it copies i_ctx into
 * md_ctx); i_ctx is not read by HMAC_Update / HMAC_Final. Then HMAC_Update and HMAC_Final; the copies are wiped
 * before returning. 1 on success.
 */
int nextssl_hmac_oneshot(HMAC_CTX *keyed, const unsigned char *data, size_t len, unsigned char out[32])
{
    EVP_MD_CTX o, m;
    HMAC_CTX c;
    unsigned int n = 0;
    int ok;

    memset(&c, 0, sizeof(c));
    c.md = keyed->md;
    c.o_ctx = &o;
    c.md_ctx = &m;
    ok = EVP_MD_CTX_copy_ex(&m, keyed->i_ctx)
        && EVP_MD_CTX_copy_ex(&o, keyed->o_ctx)
        && HMAC_Update(&c, data, len)
        && HMAC_Final(&c, out, &n)
        && n == 32;
    OPENSSL_cleanse(&o, sizeof(o));
    OPENSSL_cleanse(&m, sizeof(m));
    return ok;
}

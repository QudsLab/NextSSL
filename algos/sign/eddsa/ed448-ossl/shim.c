/*
 * NextSSL glue (not cryptographic code): the EVP digest calls of OpenSSL's crypto/ec/curve448/eddsa.c, for the one
 * digest it uses, over OpenSSL's SHA-3 driver (crypto/sha/sha3.c, crypto/sha/keccak1600.c). Every global here is
 * renamed by build.rs.
 */
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include "internal/sha3.h"

struct evp_md_st {
    int unused;
};
struct evp_md_ctx_st {
    KECCAK1600_CTX k;
};

static struct evp_md_st shake256;

EVP_MD_CTX *EVP_MD_CTX_new(void)
{
    return calloc(1, sizeof(EVP_MD_CTX));
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx)
{
    if (ctx == NULL)
        return;
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    free(ctx);
}

EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *libctx, const char *name, const char *propq)
{
    (void)libctx;
    (void)propq;
    return strcmp(name, "SHAKE256") == 0 ? &shake256 : NULL;
}

void EVP_MD_free(EVP_MD *md)
{
    (void)md;
}

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *md, void *engine)
{
    (void)md;
    (void)engine;
    /* SHAKE256: capacity 512 bits (as for SHA3-256), padding 0x1f (FIPS 202). */
    return ossl_sha3_init(&ctx->k, 0x1f, 256);
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t len)
{
    return len == 0 || ossl_sha3_update(&ctx->k, data, len);
}

int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *out, size_t len)
{
    return ossl_sha3_final(&ctx->k, out, len);
}

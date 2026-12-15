/*
 * NextSSL glue for OpenSSL's ChaCha20-Poly1305 (not cryptographic code).
 *
 * The AEAD itself is OpenSSL's provider code, verbatim: upstream/providers/implementations/ciphers/
 * cipher_chacha20_poly1305_hw.c (RFC 8439 framing: Poly1305 key from block 0, AAD and text padding, length
 * block, tag check) over cipher_chacha20_hw.c (ChaCha20 with a 32-bit block counter), crypto/poly1305/poly1305.c
 * and the x86_64 assembly (generated/). This file only does what OpenSSL's provider dispatch layer does around
 * those hw functions, copied from OpenSSL 3.5.6:
 *   - OPENSSL_ia32cap_P / OPENSSL_cpuid_setup: crypto/cpuid.c (x86_64 path, without the OPENSSL_ia32cap
 *     environment override; NextSSL takes no settings from the environment);
 *   - generic_init: providers/implementations/ciphers/ciphercommon.c cipher_generic_init_internal and
 *     ossl_cipher_generic_initiv (key and iv length checks, iv copy, hw->init), without OSSL_PARAM handling;
 *   - ossl_chacha20_einit/dinit: cipher_chacha20.c (generic init, then hw->initiv when an iv is given);
 *   - nextssl_ossl_chacha20_poly1305: the call sequence of cipher_chacha20_poly1305.c (newctx, einit/dinit,
 *     update with out == NULL for the AAD, update for the text, final, then the AEAD tag param).
 * Every global here and in the assembly is renamed by build.rs to nextssl__chacha20_poly1305_ossl__<name>.
 */
#include <stdint.h>
#include <string.h>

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

#include "cipher_chacha20_poly1305.h"

/* ciphercommon.c: cipher_generic_init_internal + ossl_cipher_generic_initiv (no OSSL_PARAMs). */
static int generic_init(PROV_CIPHER_CTX *ctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, int enc)
{
    ctx->enc = enc ? 1 : 0;

    if (iv != NULL) {
        if (ivlen != ctx->ivlen || ivlen > sizeof(ctx->iv))
            return 0;
        ctx->iv_set = 1;
        memcpy(ctx->iv, iv, ivlen);
        memcpy(ctx->oiv, iv, ivlen);
    }
    if (key != NULL) {
        if (keylen != ctx->keylen)
            return 0;
        if (!ctx->hw->init(ctx, key, ctx->keylen))
            return 0;
        ctx->key_set = 1;
    }
    return 1;
}

/* cipher_chacha20.c */
int ossl_chacha20_einit(void *vctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[])
{
    int ret;

    (void)params;
    ret = generic_init((PROV_CIPHER_CTX *)vctx, key, keylen, iv, ivlen, 1);
    if (ret && iv != NULL) {
        PROV_CIPHER_CTX *ctx = (PROV_CIPHER_CTX *)vctx;
        PROV_CIPHER_HW_CHACHA20 *hw = (PROV_CIPHER_HW_CHACHA20 *)ctx->hw;

        hw->initiv(ctx);
    }
    return ret;
}

int ossl_chacha20_dinit(void *vctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[])
{
    int ret;

    (void)params;
    ret = generic_init((PROV_CIPHER_CTX *)vctx, key, keylen, iv, ivlen, 0);
    if (ret && iv != NULL) {
        PROV_CIPHER_CTX *ctx = (PROV_CIPHER_CTX *)vctx;
        PROV_CIPHER_HW_CHACHA20 *hw = (PROV_CIPHER_HW_CHACHA20 *)ctx->hw;

        hw->initiv(ctx);
    }
    return ret;
}

/*
 * One whole AEAD operation. enc = 1: out = ChaCha20(in), tag written. enc = 0: out = plaintext and the
 * return value is 1 only when the tag matches (out is wiped by the caller on 0). Lengths: key 32, nonce 12,
 * tag 16 (checked by the Rust glue, which also enforces RFC 8439's 2^38 - 64 byte text limit).
 */
int nextssl_ossl_chacha20_poly1305(int enc, const unsigned char key[32], const unsigned char nonce[12],
    const unsigned char *aad, size_t aadlen, const unsigned char *in, unsigned char *out, size_t len,
    unsigned char tag[16])
{
    PROV_CHACHA20_POLY1305_CTX ctx;
    const PROV_CIPHER_HW_CHACHA20_POLY1305 *hw;
    size_t outl;
    int ok = 0;

    OPENSSL_cpuid_setup();
    memset(&ctx, 0, sizeof(ctx));
    /* chacha20_poly1305_newctx: ossl_cipher_generic_initkey + ossl_chacha20_initctx */
    ctx.base.keylen = CHACHA_KEY_SIZE;
    ctx.base.ivlen = CHACHA20_POLY1305_IVLEN;
    ctx.base.hw = ossl_prov_cipher_hw_chacha20_poly1305(CHACHA_KEY_SIZE * 8);
    ctx.tls_payload_length = NO_TLS_PAYLOAD_LENGTH;
    ctx.chacha.base.keylen = CHACHA_KEY_SIZE;
    ctx.chacha.base.ivlen = CHACHA_CTR_SIZE;
    ctx.chacha.base.hw = ossl_prov_cipher_hw_chacha20(CHACHA_KEY_SIZE * 8);
    hw = (const PROV_CIPHER_HW_CHACHA20_POLY1305 *)ctx.base.hw;

    /* chacha20_poly1305_einit / _dinit */
    if (!generic_init(&ctx.base, key, CHACHA_KEY_SIZE, nonce, CHACHA20_POLY1305_IVLEN, enc))
        goto end;
    hw->initiv(&ctx.base);
    if (!enc) { /* OSSL_CIPHER_PARAM_AEAD_TAG on a decrypt context */
        memcpy(ctx.tag, tag, POLY1305_BLOCK_SIZE);
        ctx.tag_len = POLY1305_BLOCK_SIZE;
    }
    /* chacha20_poly1305_cipher: update(out == NULL) for the AAD, update for the text; both skip inl == 0 */
    if (aadlen != 0 && !hw->aead_cipher(&ctx.base, NULL, &outl, aad, aadlen))
        goto end;
    if (len != 0 && !hw->aead_cipher(&ctx.base, out, &outl, in, len))
        goto end;
    /* chacha20_poly1305_final */
    if (hw->aead_cipher(&ctx.base, NULL, &outl, NULL, 0) <= 0)
        goto end;
    if (enc) /* OSSL_CIPHER_PARAM_AEAD_TAG on an encrypt context */
        memcpy(tag, ctx.tag, POLY1305_BLOCK_SIZE);
    ok = 1;
end:
    OPENSSL_cleanse(&ctx, sizeof(ctx));
    return ok;
}

/*
 * Streaming form: one context for a whole message, as OpenSSL's provider keeps it between EVP_EncryptUpdate /
 * EVP_DecryptUpdate calls (chacha20_poly1305_newctx + _einit/_dinit + AAD update, then text updates, then
 * chacha20_poly1305_final with the tag). The steps are those of nextssl_ossl_chacha20_poly1305 above, split.
 */
#include <stdlib.h>

static void nextssl_cp_setup(PROV_CHACHA20_POLY1305_CTX *ctx)
{
    ctx->base.keylen = CHACHA_KEY_SIZE;
    ctx->base.ivlen = CHACHA20_POLY1305_IVLEN;
    ctx->base.hw = ossl_prov_cipher_hw_chacha20_poly1305(CHACHA_KEY_SIZE * 8);
    ctx->tls_payload_length = NO_TLS_PAYLOAD_LENGTH;
    ctx->chacha.base.keylen = CHACHA_KEY_SIZE;
    ctx->chacha.base.ivlen = CHACHA_CTR_SIZE;
    ctx->chacha.base.hw = ossl_prov_cipher_hw_chacha20(CHACHA_KEY_SIZE * 8);
}

/* NULL on failure (allocation, or the provider's init). The caller frees with nextssl_ossl_cp_free. */
void *nextssl_ossl_cp_new(int enc, const unsigned char key[32], const unsigned char nonce[12],
    const unsigned char *aad, size_t aadlen)
{
    PROV_CHACHA20_POLY1305_CTX *ctx;
    const PROV_CIPHER_HW_CHACHA20_POLY1305 *hw;
    size_t outl;

    OPENSSL_cpuid_setup();
    ctx = calloc(1, sizeof(*ctx));
    if (ctx == NULL)
        return NULL;
    nextssl_cp_setup(ctx);
    hw = (const PROV_CIPHER_HW_CHACHA20_POLY1305 *)ctx->base.hw;
    if (!generic_init(&ctx->base, key, CHACHA_KEY_SIZE, nonce, CHACHA20_POLY1305_IVLEN, enc))
        goto fail;
    hw->initiv(&ctx->base);
    if (aadlen != 0 && !hw->aead_cipher(&ctx->base, NULL, &outl, aad, aadlen))
        goto fail;
    return ctx;
fail:
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    free(ctx);
    return NULL;
}

int nextssl_ossl_cp_update(void *vctx, const unsigned char *in, unsigned char *out, size_t len)
{
    PROV_CHACHA20_POLY1305_CTX *ctx = (PROV_CHACHA20_POLY1305_CTX *)vctx;
    const PROV_CIPHER_HW_CHACHA20_POLY1305 *hw = (const PROV_CIPHER_HW_CHACHA20_POLY1305 *)ctx->base.hw;
    size_t outl;

    if (len == 0)
        return 1;
    return hw->aead_cipher(&ctx->base, out, &outl, in, len);
}

/* Encrypt context: writes the tag, returns 1. Decrypt context: returns 1 only when tag matches. */
int nextssl_ossl_cp_final(void *vctx, unsigned char tag[16])
{
    PROV_CHACHA20_POLY1305_CTX *ctx = (PROV_CHACHA20_POLY1305_CTX *)vctx;
    const PROV_CIPHER_HW_CHACHA20_POLY1305 *hw = (const PROV_CIPHER_HW_CHACHA20_POLY1305 *)ctx->base.hw;
    size_t outl;

    if (!ctx->base.enc) { /* OSSL_CIPHER_PARAM_AEAD_TAG on a decrypt context */
        memcpy(ctx->tag, tag, POLY1305_BLOCK_SIZE);
        ctx->tag_len = POLY1305_BLOCK_SIZE;
    }
    if (hw->aead_cipher(&ctx->base, NULL, &outl, NULL, 0) <= 0)
        return 0;
    if (ctx->base.enc)
        memcpy(tag, ctx->tag, POLY1305_BLOCK_SIZE);
    return 1;
}

void nextssl_ossl_cp_free(void *vctx)
{
    if (vctx == NULL)
        return;
    OPENSSL_cleanse(vctx, sizeof(PROV_CHACHA20_POLY1305_CTX));
    free(vctx);
}

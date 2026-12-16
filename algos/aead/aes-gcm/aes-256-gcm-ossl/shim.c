/*
 * NextSSL glue for OpenSSL's AES-GCM with AVX-512 VAES + VPCLMULQDQ (not cryptographic code).
 *
 * The AEAD is OpenSSL's provider code, verbatim: upstream/providers/implementations/ciphers/
 * cipher_aes_gcm_hw_vaes_avx512.inc (key set-up, IV, AAD, en/decryption and tag over the aes-gcm-avx512.pl
 * assembly, AES-NI key schedule from aesni-x86_64.pl). This file adds what OpenSSL's provider layer does around
 * those hw functions, copied from OpenSSL 3.5.6:
 *   - OPENSSL_ia32cap_P / OPENSSL_cpuid_setup (below);
 *   - ossl_gcm_one_shot: providers/implementations/ciphers/ciphercommon_gcm_hw.c, line by line (AAD, text,
 *     final through ctx->hw);
 *   - nextssl_ossl_gcm_*: the provider's order of calls (ossl_gcm_initctx: keylen and hw; setkey once per key;
 *     per message setiv, then the one-shot sequence). A message works on a copy of the keyed context, with the
 *     copy's gcm.key pointing at its own key schedule (vaes_gcm_setkey stores that pointer).
 *
 * OPENSSL_ia32cap_P and OPENSSL_cpuid_setup are what crypto/cpuid.c of OpenSSL 3.5.6 defines for x86_64 (the
 * OPENSSL_ia32cap environment override is left out: NextSSL takes no settings from the environment); the body of
 * OPENSSL_cpuid_setup is OpenSSL's path without that variable, copied line by line. ChaCha20_ctr32 (the
 * assembly) picks its SSSE3 / AVX2 / AVX-512 path from OPENSSL_ia32cap_P. Every global here and in the assembly
 * is renamed by build.rs to nextssl__chacha20_ossl__<name>.
 */
#include <stdint.h>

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

#include "cipher_aes_gcm.h"

/* providers/implementations/ciphers/ciphercommon_gcm_hw.c */
int ossl_gcm_one_shot(PROV_GCM_CTX *ctx, unsigned char *aad, size_t aad_len,
    const unsigned char *in, size_t in_len,
    unsigned char *out, unsigned char *tag, size_t tag_len)
{
    int ret = 0;

    /* Use saved AAD */
    if (!ctx->hw->aadupdate(ctx, aad, aad_len))
        goto err;
    if (!ctx->hw->cipherupdate(ctx, in, in_len, out))
        goto err;
    ctx->taglen = GCM_TAG_MAX_SIZE;
    if (!ctx->hw->cipherfinal(ctx, tag))
        goto err;
    ret = 1;

err:
    return ret;
}

#include "cipher_aes_gcm_hw_vaes_avx512.inc"

/* 1 when the CPU has AVX512F + VAES + VPCLMULQDQ (OpenSSL's own test), the only path this crate runs. */
int nextssl_ossl_gcm_capable(void)
{
    OPENSSL_cpuid_setup();
    return ossl_vaes_vpclmulqdq_capable() != 0;
}

/* Size of the keyed context (PROV_AES_GCM_CTX), for the caller's 64-byte aligned buffer. */
size_t nextssl_ossl_gcm_ctx_size(void)
{
    return sizeof(PROV_AES_GCM_CTX);
}

/* ossl_gcm_initctx (keylen, hw) + hw->setkey. keylen is 16, 24 or 32 (checked by the Rust glue). */
void nextssl_ossl_gcm_setkey(PROV_AES_GCM_CTX *actx, const unsigned char *key, size_t keylen)
{
    memset(actx, 0, sizeof(*actx));
    actx->base.keylen = keylen;
    actx->base.ivlen = GCM_IV_DEFAULT_SIZE;
    actx->base.taglen = UNINITIALISED_SIZET;
    actx->base.hw = &vaes_gcm;
    vaes_gcm.setkey(&actx->base, key, keylen);
}

/*
 * One message with a 12-byte IV on a copy of the keyed context. enc = 1: out = ciphertext, tag written; enc = 0:
 * out = plaintext, returns 1 only when the 16-byte tag matches (the caller wipes out on 0). Length limits
 * (text < 2^36 - 32 bytes, AAD < 2^61 bytes) are checked here by OpenSSL's code and by the Rust glue.
 */
int nextssl_ossl_gcm(const PROV_AES_GCM_CTX *keyed, int enc, const unsigned char iv[12],
    const unsigned char *aad, size_t aadlen, const unsigned char *in, unsigned char *out, size_t len,
    unsigned char tag[16])
{
    PROV_AES_GCM_CTX c;
    int ok = 0;

    memcpy(&c, keyed, sizeof(c));
    c.base.gcm.key = &c.ks.ks;
    c.base.enc = enc ? 1 : 0;
    if (!enc)
        c.base.taglen = GCM_TAG_MAX_SIZE;
    if (!c.base.hw->setiv(&c.base, iv, GCM_IV_DEFAULT_SIZE))
        goto end;
    ok = c.base.hw->oneshot(&c.base, (unsigned char *)aad, aadlen, in, len, out, tag, GCM_TAG_MAX_SIZE);
end:
    OPENSSL_cleanse(&c, sizeof(c));
    return ok;
}

/*
 * One message straight from a 32-byte key, as OpenSSL's provider does when the key is set for each message
 * (EVP_CipherInit_ex with key and IV, then the one-shot): the context lives on this stack frame only, so there is
 * no keyed copy to make and one wipe at the end. Same results as setkey + nextssl_ossl_gcm. 1 on success; for
 * enc = 0, 1 only when the tag matches.
 */
int nextssl_ossl_gcm_with_key(const unsigned char key[32], int enc, const unsigned char iv[12],
    const unsigned char *aad, size_t aadlen, const unsigned char *in, unsigned char *out, size_t len,
    unsigned char tag[16])
{
    PROV_AES_GCM_CTX c;
    int ok = 0;

    nextssl_ossl_gcm_setkey(&c, key, 32);
    c.base.enc = enc ? 1 : 0;
    if (!enc)
        c.base.taglen = GCM_TAG_MAX_SIZE;
    if (!c.base.hw->setiv(&c.base, iv, GCM_IV_DEFAULT_SIZE))
        goto end;
    ok = c.base.hw->oneshot(&c.base, (unsigned char *)aad, aadlen, in, len, out, tag, GCM_TAG_MAX_SIZE);
end:
    OPENSSL_cleanse(&c, sizeof(c));
    return ok;
}

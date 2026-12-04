/* NextSSL compat header (NOT upstream code): the slice of the OpenSSL EVP API that NIST / SUPERCOP / CAESAR code calls.
 * Every function below is a thin router (glue/ns_ossl_evp.c) onto upstream's own verbatim files:
 *   digests : crypto/sha/{sha1dgst,sha256,sha512,sha3,keccak1600}.c, crypto/md5/md5_dgst.c
 *   ciphers : crypto/aes/aes_core.c, crypto/modes/{cbc128,ctr128,gcm128}.c
 * The only logic in the glue is context bookkeeping (block buffering, PKCS#7 padding, GCM tag handling).
 * NOT covered (declared nowhere, so users fail to compile instead of misbehaving): EVP_PKEY*, EVP_MD_fetch /
 * EVP_CIPHER_fetch, OSSL_PARAM based control, engines, CFB/OFB/CCM/XTS/OCB through EVP, stack-allocated contexts
 * (EVP_MD_CTX_init, EVP_CIPHER_CTX_init) and every other cipher/digest. Calls with an ENGINE or an OSSL_PARAM
 * array return 0 (failure); nothing is silently ignored. */
#ifndef OPENSSL_EVP_H
#define OPENSSL_EVP_H
#pragma once

#include <stddef.h>
#include <openssl/opensslconf.h>
#include <openssl/types.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EVP_MAX_MD_SIZE 64
#define EVP_MAX_KEY_LENGTH 64
#define EVP_MAX_IV_LENGTH 16
#define EVP_MAX_BLOCK_LENGTH 32
#define EVP_MAX_AEAD_TAG_LENGTH 16

#define EVP_MD_FLAG_XOF 0x0002
#define EVP_MD_CTRL_XOF_LEN 0x3

#define EVP_MD_CTX_FLAG_ONESHOT 0x0001
#define EVP_MD_CTX_FLAG_CLEANED 0x0002
#define EVP_MD_CTX_FLAG_REUSE 0x0004
#define EVP_MD_CTX_FLAG_NON_FIPS_ALLOW 0x0008
#define EVP_MD_CTX_FLAG_FINALISE 0x0200

#define EVP_CIPH_ECB_MODE 0x1
#define EVP_CIPH_CBC_MODE 0x2
#define EVP_CIPH_CTR_MODE 0x5
#define EVP_CIPH_GCM_MODE 0x6

#define EVP_CTRL_AEAD_SET_IVLEN 0x9
#define EVP_CTRL_AEAD_GET_TAG 0x10
#define EVP_CTRL_AEAD_SET_TAG 0x11
#define EVP_CTRL_GCM_SET_IVLEN EVP_CTRL_AEAD_SET_IVLEN
#define EVP_CTRL_GCM_GET_TAG EVP_CTRL_AEAD_GET_TAG
#define EVP_CTRL_GCM_SET_TAG EVP_CTRL_AEAD_SET_TAG
#define EVP_CTRL_SSL3_MASTER_SECRET 0x1d /* only so upstream sha1dgst.c compiles; EVP ctrl is not offered for digests */

/* ------------------------------------------------------------------ digests */
const EVP_MD *EVP_md5(void);
const EVP_MD *EVP_sha1(void);
const EVP_MD *EVP_sha224(void);
const EVP_MD *EVP_sha256(void);
const EVP_MD *EVP_sha384(void);
const EVP_MD *EVP_sha512(void);
const EVP_MD *EVP_sha3_224(void);
const EVP_MD *EVP_sha3_256(void);
const EVP_MD *EVP_sha3_384(void);
const EVP_MD *EVP_sha3_512(void);
const EVP_MD *EVP_shake128(void);
const EVP_MD *EVP_shake256(void);

const char *EVP_MD_get0_name(const EVP_MD *md);
int EVP_MD_get_size(const EVP_MD *md);       /* digest length; 0 for SHAKE (no default length: use FinalXOF/Squeeze); -1 on NULL */
int EVP_MD_get_block_size(const EVP_MD *md); /* sponge rate for SHA-3/SHAKE; -1 on NULL */
int EVP_MD_xof(const EVP_MD *md);
#define EVP_MD_name EVP_MD_get0_name
#define EVP_MD_size EVP_MD_get_size
#define EVP_MD_block_size EVP_MD_get_block_size

EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
int EVP_MD_CTX_reset(EVP_MD_CTX *ctx);
EVP_MD_CTX *EVP_MD_CTX_dup(const EVP_MD_CTX *in);
int EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in);
int EVP_MD_CTX_copy(EVP_MD_CTX *out, const EVP_MD_CTX *in);
void EVP_MD_CTX_set_flags(EVP_MD_CTX *ctx, int flags);
const EVP_MD *EVP_MD_CTX_get0_md(const EVP_MD_CTX *ctx);
#define EVP_MD_CTX_md EVP_MD_CTX_get0_md
#define EVP_MD_CTX_create EVP_MD_CTX_new
#define EVP_MD_CTX_destroy EVP_MD_CTX_free

/* parameter plumbing OpenSSL 3 callers name; no provider parameters exist here (set_params fails, never ignores) */
OSSL_PARAM OSSL_PARAM_construct_size_t(const char *key, size_t *buf);
OSSL_PARAM OSSL_PARAM_construct_end(void);
int EVP_MD_CTX_set_params(EVP_MD_CTX *ctx, const OSSL_PARAM params[]);
int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl); /* impl must be NULL */
int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *type, const OSSL_PARAM *params); /* params must be NULL */
int EVP_DigestInit(EVP_MD_CTX *ctx, const EVP_MD *type);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
int EVP_DigestFinal(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *md, size_t len); /* SHAKE only, any length */
int EVP_DigestSqueeze(EVP_MD_CTX *ctx, unsigned char *md, size_t len);  /* SHAKE only, repeatable */
int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size, const EVP_MD *type,
    ENGINE *impl);

/* one-shot by algorithm name ("SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA2-256", "SHA3-256", ...), used by
 * upstream sha1_one.c for SHA1() / SHA256() / SHA384() / SHA512(); libctx and propq must be NULL */
int EVP_Q_digest(OSSL_LIB_CTX *libctx, const char *name, const char *propq, const void *data, size_t datalen,
    unsigned char *md, size_t *mdlen);

/* ------------------------------------------------------------------ ciphers */
/* AES-128/192/256 in ECB, CBC, CTR and GCM (96-bit IV default; EVP_CTRL_GCM_SET_IVLEN accepts 1..16). */
const EVP_CIPHER *EVP_aes_128_ecb(void);
const EVP_CIPHER *EVP_aes_192_ecb(void);
const EVP_CIPHER *EVP_aes_256_ecb(void);
const EVP_CIPHER *EVP_aes_128_cbc(void);
const EVP_CIPHER *EVP_aes_192_cbc(void);
const EVP_CIPHER *EVP_aes_256_cbc(void);
const EVP_CIPHER *EVP_aes_128_ctr(void);
const EVP_CIPHER *EVP_aes_192_ctr(void);
const EVP_CIPHER *EVP_aes_256_ctr(void);
const EVP_CIPHER *EVP_aes_128_gcm(void);
const EVP_CIPHER *EVP_aes_192_gcm(void);
const EVP_CIPHER *EVP_aes_256_gcm(void);

EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx);
int EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX *out, const EVP_CIPHER_CTX *in);
int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX *ctx);
int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *ctx, int pad);
int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr); /* GCM only */

int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key,
    const unsigned char *iv);
int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
    const unsigned char *iv, const OSSL_PARAM *params);
int EVP_EncryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv);
int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl);
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);
int EVP_EncryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);

int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key,
    const unsigned char *iv);
int EVP_DecryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
    const unsigned char *iv, const OSSL_PARAM *params);
int EVP_DecryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv);
int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl);
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl);
int EVP_DecryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl);

int EVP_CipherInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key,
    const unsigned char *iv, int enc); /* enc: 1 encrypt, 0 decrypt, -1 keep */
int EVP_CipherUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl);
int EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl);

/* ------------------------------------------------------------------ one-shot MAC used by HMAC() (upstream hmac.c) */
unsigned char *EVP_Q_mac(OSSL_LIB_CTX *libctx, const char *name, const char *propq, const char *subalg,
    const OSSL_PARAM *params, const void *key, size_t keylen, const unsigned char *data, size_t datalen,
    unsigned char *out, size_t outsize, size_t *outlen); /* name must be "HMAC"; libctx/propq/params must be NULL */

/* ------------------------------------------------------------------ legacy init/teardown calls: nothing to do */
static inline void OpenSSL_add_all_algorithms(void) {}
static inline void OpenSSL_add_all_ciphers(void) {}
static inline void OpenSSL_add_all_digests(void) {}
static inline void OPENSSL_add_all_algorithms_noconf(void) {}
static inline void EVP_cleanup(void) {}

#ifdef __cplusplus
}
#endif
#endif

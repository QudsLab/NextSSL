/*
 * NextSSL stub of OpenSSL's providers/common/include/prov/ciphercommon.h (not cryptographic code): only the
 * types the verbatim cipher_chacha20*_hw.c files use. PROV_CIPHER_CTX keeps the fields those files and the
 * init sequence in ../../shim.c touch (OpenSSL's struct has more; nothing here reads them). PROV_CIPHER_HW
 * keeps OpenSSL's member order (init, cipher, copyctx): the hw tables are positional initializers.
 */
#ifndef NEXTSSL_OSSL_PROV_CIPHERCOMMON_H
#define NEXTSSL_OSSL_PROV_CIPHERCOMMON_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/crypto.h>

#define EVP_AEAD_TLS1_AAD_LEN 13
#define EVP_MAX_IV_LENGTH 16

/* include/internal/numbers.h / e_os2.h: alignment members of key unions. */
#define OSSL_UNION_ALIGN \
    double align;        \
    uint64_t align_int;  \
    void *align_ptr

/* include/openssl/core.h (never filled in here: NextSSL passes no OSSL_PARAMs). */
typedef struct ossl_param_st {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
} OSSL_PARAM;
typedef struct prov_cipher_hw_st PROV_CIPHER_HW;
typedef struct prov_cipher_ctx_st PROV_CIPHER_CTX;

typedef int(PROV_CIPHER_HW_FN)(PROV_CIPHER_CTX *dat, unsigned char *out,
    const unsigned char *in, size_t len);

struct prov_cipher_ctx_st {
    unsigned char oiv[EVP_MAX_IV_LENGTH]; /* original iv */
    unsigned char iv[EVP_MAX_IV_LENGTH]; /* working iv */
    size_t keylen; /* key size (in bytes) */
    size_t ivlen;
    unsigned int enc : 1; /* Set to 1 for encrypt, or 0 otherwise */
    unsigned int iv_set : 1; /* Set when the iv is copied to the iv/oiv buffers */
    unsigned int key_set : 1; /* Set when key is set on the context */
    const PROV_CIPHER_HW *hw; /* hardware specific functions */
};

struct prov_cipher_hw_st {
    int (*init)(PROV_CIPHER_CTX *dat, const uint8_t *key, size_t keylen);
    PROV_CIPHER_HW_FN *cipher;
    void (*copyctx)(PROV_CIPHER_CTX *dst, const PROV_CIPHER_CTX *src);
};

/* include/openssl/core_dispatch.h: OSSL_FUNC_cipher_{en,de}crypt_init_fn. */
typedef int(OSSL_FUNC_cipher_encrypt_init_fn)(void *cctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]);
typedef int(OSSL_FUNC_cipher_decrypt_init_fn)(void *cctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]);

#endif

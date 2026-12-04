/* NextSSL compat header (NOT upstream code): only the opaque typedefs the minimal EVP/HMAC layer needs. */
#ifndef OPENSSL_TYPES_H
#define OPENSSL_TYPES_H
#pragma once

#include <limits.h>
#include <openssl/e_os2.h>
#include <openssl/macros.h>

typedef struct evp_md_st EVP_MD;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct hmac_ctx_st HMAC_CTX;
typedef struct engine_st ENGINE;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct ossl_provider_st OSSL_PROVIDER;
typedef void CRYPTO_RWLOCK;

/* OpenSSL's public OSSL_PARAM (include/openssl/core.h), verbatim member order */
struct ossl_param_st {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
};
typedef struct ossl_param_st OSSL_PARAM;

#define OSSL_PARAM_UNSIGNED_INTEGER 2
#define OSSL_PARAM_END { NULL, 0, NULL, 0, 0 }

#endif /* OPENSSL_TYPES_H */

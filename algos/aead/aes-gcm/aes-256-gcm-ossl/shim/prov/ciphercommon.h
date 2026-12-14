/*
 * NextSSL stub of OpenSSL's providers/implementations/include/prov/ciphercommon.h (not cryptographic code): the
 * declarations the verbatim prov/ciphercommon_gcm.h and cipher_aes_gcm.h use, copied from OpenSSL 3.5.6
 * (OSSL_PARAM from core.h, the OSSL_FUNC_cipher_* types from core_dispatch.h, OSSL_UNION_ALIGN, the
 * PROV_CIPHER_FUNC macro), and crypto/modes.h as the real header includes it.
 */
#ifndef NEXTSSL_OSSL_PROV_CIPHERCOMMON_H
#define NEXTSSL_OSSL_PROV_CIPHERCOMMON_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/crypto.h>
#include "crypto/modes.h"

#define OSSL_UNION_ALIGN \
    double align;        \
    uint64_t align_int;  \
    void *align_ptr

typedef struct ossl_param_st {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
} OSSL_PARAM;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;

#define PROV_CIPHER_FUNC(type, name, args) typedef type(*OSSL_##name##_fn) args

typedef int(OSSL_FUNC_cipher_encrypt_init_fn)(void *cctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]);
typedef int(OSSL_FUNC_cipher_decrypt_init_fn)(void *cctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]);
typedef int(OSSL_FUNC_cipher_update_fn)(void *cctx, unsigned char *out, size_t *outl, size_t outsize,
    const unsigned char *in, size_t inl);
typedef int(OSSL_FUNC_cipher_final_fn)(void *cctx, unsigned char *out, size_t *outl, size_t outsize);
typedef int(OSSL_FUNC_cipher_cipher_fn)(void *cctx, unsigned char *out, size_t *outl, size_t outsize,
    const unsigned char *in, size_t inl);
typedef int(OSSL_FUNC_cipher_get_ctx_params_fn)(void *cctx, OSSL_PARAM params[]);
typedef int(OSSL_FUNC_cipher_set_ctx_params_fn)(void *cctx, const OSSL_PARAM params[]);

#endif

/* NextSSL compat header: the digest-provider function-pointer TYPES of OpenSSL 3.1 include/openssl/core_dispatch.h
 * (OSSL_CORE_MAKE_FUNC expansion, copied verbatim as plain typedefs). Declarations only: the minimal build has no
 * provider framework. They exist because upstream code that redeclares OpenSSL's private `struct evp_md_st` (qruov
 * mgf.c, 3.1 layout) names them; they are never called here. */
#ifndef OPENSSL_CORE_DISPATCH_H
#define OPENSSL_CORE_DISPATCH_H
#pragma once
#include <stddef.h>
#include <openssl/types.h>

typedef void *(OSSL_FUNC_digest_newctx_fn)(void *provctx);
typedef int (OSSL_FUNC_digest_init_fn)(void *dctx, const OSSL_PARAM params[]);
typedef int (OSSL_FUNC_digest_update_fn)(void *dctx, const unsigned char *in, size_t inl);
typedef int (OSSL_FUNC_digest_final_fn)(void *dctx, unsigned char *out, size_t *outl, size_t outsz);
typedef int (OSSL_FUNC_digest_digest_fn)(void *provctx, const unsigned char *in, size_t inl, unsigned char *out,
    size_t *outl, size_t outsz);
typedef void (OSSL_FUNC_digest_freectx_fn)(void *dctx);
typedef void *(OSSL_FUNC_digest_dupctx_fn)(void *dctx);
typedef int (OSSL_FUNC_digest_get_params_fn)(OSSL_PARAM params[]);
typedef int (OSSL_FUNC_digest_set_ctx_params_fn)(void *vctx, const OSSL_PARAM params[]);
typedef int (OSSL_FUNC_digest_get_ctx_params_fn)(void *vctx, OSSL_PARAM params[]);
typedef const OSSL_PARAM *(OSSL_FUNC_digest_gettable_params_fn)(void *provctx);
typedef const OSSL_PARAM *(OSSL_FUNC_digest_settable_ctx_params_fn)(void *dctx, void *provctx);
typedef const OSSL_PARAM *(OSSL_FUNC_digest_gettable_ctx_params_fn)(void *dctx, void *provctx);

#endif

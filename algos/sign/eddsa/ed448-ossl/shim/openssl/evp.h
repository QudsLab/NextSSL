/*
 * NextSSL stub of <openssl/evp.h> (not cryptographic code): the few EVP digest calls of crypto/ec/curve448/eddsa.c,
 * which only ever asks for SHAKE256. shim.c maps them to OpenSSL's own SHA-3 driver (crypto/sha/sha3.c).
 */
#ifndef NEXTSSL_OSSL_EVP_H
#define NEXTSSL_OSSL_EVP_H
#include <openssl/crypto.h>
typedef struct evp_md_st EVP_MD;
typedef struct evp_md_ctx_st EVP_MD_CTX;
EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *libctx, const char *name, const char *propq);
void EVP_MD_free(EVP_MD *md);
int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *md, void *engine);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t len);
int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *out, size_t len);
#endif

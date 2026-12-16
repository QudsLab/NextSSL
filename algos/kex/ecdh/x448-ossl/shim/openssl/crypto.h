/* NextSSL stub of <openssl/crypto.h> (not cryptographic code). OPENSSL_cleanse is OpenSSL's own crypto/mem_clr.c. */
#ifndef NEXTSSL_OSSL_CRYPTO_H
#define NEXTSSL_OSSL_CRYPTO_H
#include <openssl/e_os2.h>
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
void OPENSSL_cleanse(void *ptr, size_t len);
#endif

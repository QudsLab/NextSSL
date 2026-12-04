/* NextSSL compat (not upstream code): the memory calls of libcrypto that the compiled files use. */
#ifndef NS_OSSL_CRYPTO
#define NS_OSSL_CRYPTO
#include <stdlib.h>
#include <string.h>
#include <openssl/opensslconf.h>
static inline void ns_cleanse(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}
#define OPENSSL_cleanse(p, n) ns_cleanse((p), (n))
#define OPENSSL_malloc(n) malloc((size_t)(n))
#define OPENSSL_realloc(p, n) realloc((p), (size_t)(n))
#define OPENSSL_free(p) free(p)
/* OpenSSL 1.0 crypto.h without FIPS: how the digests declare their Init functions (sha512.c). */
#define fips_md_init(alg) int alg##_Init(alg##_CTX *c) /* ## operands are not macro-expanded: SHA512 is a rename macro */
#define fips_md_init_ctx(alg, cx) int alg##_Init(cx##_CTX *c)
#endif

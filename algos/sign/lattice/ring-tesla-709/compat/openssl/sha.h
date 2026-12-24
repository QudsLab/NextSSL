/* NextSSL compat header (not upstream code): the context API over SUPERCOP's crypto_hash_sha256. The context collects the message. */
#ifndef NS_OPENSSL_SHA_H
#define NS_OPENSSL_SHA_H
#include <stdlib.h>
#include <string.h>
#include "../crypto_hash_sha256.h"
typedef struct { unsigned char *b; size_t n; } SHA256_CTX;
static inline int SHA256_Init(SHA256_CTX *c) { c->b = NULL; c->n = 0; return 1; }
static inline int SHA256_Update(SHA256_CTX *c, const void *d, size_t n) {
    unsigned char *p = (unsigned char *)realloc(c->b, c->n + n + 1);
    if (p == NULL) return 0;
    if (n) memcpy(p + c->n, d, n);
    c->b = p;
    c->n += n;
    return 1;
}
static inline int SHA256_Final(unsigned char *md, SHA256_CTX *c) {
    if (c->b != NULL) crypto_hash_sha256(md, c->b, c->n);
    free(c->b);
    c->b = NULL;
    return 1;
}
#endif

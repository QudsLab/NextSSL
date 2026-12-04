/* NextSSL compat header (not upstream code): the OpenSSL SHA-2 context API (SHA256_Init/Update/Final, SHA384_*, SHA512_*)
 * that Rainbow's hash code calls. There is no OpenSSL here: the context only collects the message and Final hashes it in
 * one go with liboqs' plain C SHA-2 (copied verbatim under upstream/liboqs/). */
#ifndef NS_OPENSSL_SHA_H
#define NS_OPENSSL_SHA_H
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/sha2.h>

typedef struct { unsigned char *buf; size_t len; size_t cap; } ns_sha_acc;
typedef ns_sha_acc SHA256_CTX;
typedef struct { ns_sha_acc a; int is384; } SHA512_CTX;

static inline void ns_sha_add(ns_sha_acc *c, const void *d, size_t n) {
    if (n == 0) return;
    if (n > ((size_t)-1) / 2 - c->len) abort();
    if (c->len + n > c->cap) {
        size_t nc = c->cap ? c->cap : 256;
        unsigned char *p;
        while (nc < c->len + n) nc *= 2;
        p = (unsigned char *)realloc(c->buf, nc);
        if (p == NULL) abort();
        c->buf = p;
        c->cap = nc;
    }
    memcpy(c->buf + c->len, d, n);
    c->len += n;
}
static inline void ns_sha_free(ns_sha_acc *c) {
    free(c->buf);
    c->buf = NULL;
    c->len = 0;
    c->cap = 0;
}

static inline int SHA256_Init(SHA256_CTX *c) { memset(c, 0, sizeof *c); return 1; }
static inline int SHA256_Update(SHA256_CTX *c, const void *d, size_t n) { ns_sha_add(c, d, n); return 1; }
static inline int SHA256_Final(unsigned char *md, SHA256_CTX *c) {
    static const unsigned char z = 0;
    OQS_SHA2_sha256(md, c->buf ? c->buf : &z, c->len);
    ns_sha_free(c);
    return 1;
}
static inline int SHA384_Init(SHA512_CTX *c) { memset(c, 0, sizeof *c); c->is384 = 1; return 1; }
static inline int SHA384_Update(SHA512_CTX *c, const void *d, size_t n) { ns_sha_add(&c->a, d, n); return 1; }
static inline int SHA384_Final(unsigned char *md, SHA512_CTX *c) {
    static const unsigned char z = 0;
    OQS_SHA2_sha384(md, c->a.buf ? c->a.buf : &z, c->a.len);
    ns_sha_free(&c->a);
    return 1;
}
static inline int SHA512_Init(SHA512_CTX *c) { memset(c, 0, sizeof *c); return 1; }
static inline int SHA512_Update(SHA512_CTX *c, const void *d, size_t n) { ns_sha_add(&c->a, d, n); return 1; }
static inline int SHA512_Final(unsigned char *md, SHA512_CTX *c) {
    static const unsigned char z = 0;
    OQS_SHA2_sha512(md, c->a.buf ? c->a.buf : &z, c->a.len);
    ns_sha_free(&c->a);
    return 1;
}

/* One-shot forms (OpenSSL returns md). */
static inline unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md) { static const unsigned char z = 0; OQS_SHA2_sha256(md, d ? d : &z, n); return md; }
static inline unsigned char *SHA384(const unsigned char *d, size_t n, unsigned char *md) { static const unsigned char z = 0; OQS_SHA2_sha384(md, d ? d : &z, n); return md; }
static inline unsigned char *SHA512(const unsigned char *d, size_t n, unsigned char *md) { static const unsigned char z = 0; OQS_SHA2_sha512(md, d ? d : &z, n); return md; }
#define SHA256_DIGEST_LENGTH 32
#define SHA384_DIGEST_LENGTH 48
#define SHA512_DIGEST_LENGTH 64
#endif

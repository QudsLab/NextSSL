/* NextSSL compat header (not upstream code): SHA-512 over PQClean's sha2.c (compat/sha2.c, verbatim). */
#ifndef NS_OPENSSL_SHA_H
#define NS_OPENSSL_SHA_H
#include "../sha2.h"
typedef struct { const unsigned char *p; size_t n; } SHA512_CTX;
/* the upstream hashes one buffer with one Update call */
#define SHA512_Init(c) ((c)->n = 0)
#define SHA512_Update(c, d, l) ((c)->p = (d), (c)->n = (l))
static inline void ns_sha512_final(unsigned char *o, SHA512_CTX *c) { ns_pq_sha512(o, c->p, c->n); }
#define SHA512_Final ns_sha512_final
#endif

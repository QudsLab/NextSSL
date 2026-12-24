/* NextSSL compat (not upstream, not crypto): MariaDB's my_sha1()/my_sha1_multi() (mysys_ssl/my_sha1.cc, which wraps
   wolfSSL/OpenSSL) as calls into RustCrypto sha1 (glue.rs nextssl__mysql41__sha1). my_sha1_multi hashes the
   concatenation of its (pointer, length) pairs up to a NULL pointer; the pieces are copied into one buffer, which is
   wiped and freed. An allocation failure aborts (never a wrong digest). */
#include <stdarg.h>
#include <stdlib.h>
#include "mariadb.h"

extern void nextssl__mysql41__sha1(const unsigned char *buf, size_t len, unsigned char *digest20);

void my_sha1(uchar *digest, const char *buf, size_t len) {
    nextssl__mysql41__sha1((const unsigned char *)buf, len, digest);
}

void my_sha1_multi(uchar *digest, ...) {
    va_list ap;
    const char *p;
    size_t total = 0, off = 0;
    unsigned char *all;
    va_start(ap, digest);
    for (p = va_arg(ap, const char *); p != NULL; p = va_arg(ap, const char *))
        total += va_arg(ap, size_t);
    va_end(ap);
    all = (unsigned char *)malloc(total ? total : 1);
    if (all == NULL) abort();
    va_start(ap, digest);
    for (p = va_arg(ap, const char *); p != NULL; p = va_arg(ap, const char *)) {
        size_t n = va_arg(ap, size_t);
        memcpy(all + off, p, n);
        off += n;
    }
    va_end(ap);
    nextssl__mysql41__sha1(all, total, digest);
    { volatile unsigned char *v = all; size_t i; for (i = 0; i < total; i++) v[i] = 0; }
    free(all);
}

/* NextSSL portability header (not upstream code): OpenSSH's xmalloc.h API, see compat.c. */
#ifndef NEXTSSL_UMAC_XMALLOC_H
#define NEXTSSL_UMAC_XMALLOC_H
#include <stddef.h>
void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t m);
#endif

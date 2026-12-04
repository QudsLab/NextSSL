/* NextSSL compat (not upstream): the few declarations src/sum.c takes from coreutils' system.h. FILE becomes a cursor over
 * a memory buffer, so the verbatim stream functions read the caller's message. */
#ifndef NEXTSSL_SUM_SYSTEM_H
#define NEXTSSL_SUM_SYSTEM_H
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef ptrdiff_t idx_t;
#define MAYBE_UNUSED

typedef struct ns_stream {
    const unsigned char *p;
    size_t left;
} ns_stream;

static inline size_t ns_fread(void *out, size_t size, size_t count, ns_stream *s) {
    size_t n = size * count;
    if (n > s->left) n = s->left;
    if (n) memcpy(out, s->p, n);
    s->p += n;
    s->left -= n;
    return size ? n / size : 0;
}

/* r = a + b; 1 on overflow (a >= 0) */
static inline int ns_ckd_add(intmax_t *r, intmax_t a, size_t b) {
    if ((uintmax_t)b > (uintmax_t)(INTMAX_MAX - a)) return 1;
    *r = a + (intmax_t)b;
    return 0;
}

#define FILE ns_stream
#define fread ns_fread
#undef ferror
#define ferror(s) 0
#undef feof
#define feof(s) ((s)->left == 0)
#define ckd_add(r, a, b) ns_ckd_add(r, a, b)
#endif

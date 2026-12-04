/* NextSSL compat (not upstream code): the APR types and switches apr_md5.c and apr_md5.h use. */
#ifndef NS_APU_H
#define NS_APU_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define APU_DECLARE(t) t
#define APR_HAS_XLATE 0
#define APR_CHARSET_EBCDIC 0
#define APR_IS_BIGENDIAN 0
#define APR_HAVE_STRING_H 1
typedef uint32_t apr_uint32_t;
typedef uintptr_t apr_uintptr_t;
typedef size_t apr_size_t;
typedef ptrdiff_t apr_ssize_t;
typedef int apr_status_t;
#define APR_SUCCESS 0
#define APR_ENOTIMPL 70023
static inline char *apr_cpystrn(char *d, const char *s, size_t n) {
    if (n == 0) return d;
    while (--n > 0 && (*d = *s) != 0) { d++; s++; }
    *d = 0;
    return d;
}
#endif

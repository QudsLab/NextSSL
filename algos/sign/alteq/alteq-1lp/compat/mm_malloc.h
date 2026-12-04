/* NextSSL compat (not upstream code): aligned allocation for every target (the compiler header is x86 only). */
#ifndef NS_MM_MALLOC
#define NS_MM_MALLOC
#include <stdint.h>
#include <stdlib.h>
static inline void *_mm_malloc(size_t size, size_t align) {
    unsigned char *raw, *p;
    if (size > (size_t)-1 - align - sizeof(void *)) return NULL;
    raw = (unsigned char *)malloc(size + align + sizeof(void *));
    if (raw == NULL) abort();
    p = raw + sizeof(void *);
    p += (align - ((uintptr_t)p % align)) % align;
    ((void **)p)[-1] = raw;
    return p;
}
static inline void _mm_free(void *p) {
    if (p != NULL) free(((void **)p)[-1]);
}
#endif

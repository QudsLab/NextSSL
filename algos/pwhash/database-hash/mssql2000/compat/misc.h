/* NextSSL compat (not upstream, not crypto): the John the Ripper misc.h / memory.h / common.h helpers the format plugins use.
   Memory comes from calloc (an allocation failure aborts: never a silent wrong result). */
#ifndef NSL_JTR_MISC_H
#define NSL_JTR_MISC_H
#include "arch.h"
#include <ctype.h>
#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif
typedef unsigned char UTF8;
typedef uint16_t UTF16;
typedef uint32_t UTF32;

/* ctype-independent (locale-free) ASCII helpers */
char *nsl_strnzcpy(char *dst, const char *src, size_t size);
char *nsl_strlwr(char *s);
char *nsl_strupr(char *s);
int nsl_strnzcpyn(char *dst, const char *src, int size);
#define strnzcpy nsl_strnzcpy
#define strnzcpyn nsl_strnzcpyn
#define strlwr nsl_strlwr
#define strupr nsl_strupr
#define ishex nsl_ishex
int nsl_ishex(const char *q);
void *nsl_mem_alloc(size_t n);
void *nsl_mem_calloc(size_t n, size_t sz);
void *nsl_mem_alloc_tiny(size_t n, size_t align);
char *nsl_str_alloc_copy(const char *s);
#define mem_alloc nsl_mem_alloc
#define mem_calloc nsl_mem_calloc
#define mem_alloc_tiny nsl_mem_alloc_tiny
#define str_alloc_copy nsl_str_alloc_copy
#define mem_calloc_align(n, sz, al) nsl_mem_calloc((n), (sz))
#define MEM_FREE(p) do { free(p); (p) = NULL; } while (0)
#define is_aligned(p, a) ((((size_t)(p)) & ((a) - 1)) == 0)
extern const char nsl_atoi16[0x100];
#define atoi16 nsl_atoi16
#endif

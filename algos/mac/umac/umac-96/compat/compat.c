/* NextSSL portability code for umac.c (not UMAC logic).
   explicit_bzero/freezero: zeroing that the compiler may not remove (volatile function pointer to memset).
   xmalloc/xcalloc: as OpenSSH's, they never return NULL (OpenSSH calls fatal(); here abort()).
   get_u32 .. put_u32_le: copied verbatim from OpenSSH portable misc.c (same commit as umac.c). */
#include "includes.h"
#include "xmalloc.h"
#include "misc.h"

static void *(*const volatile nextssl_memset)(void *, int, size_t) = memset;

void explicit_bzero(void *p, size_t n) {
    if (n != 0) nextssl_memset(p, 0, n);
}

void freezero(void *p, size_t n) {
    if (p == NULL) return;
    explicit_bzero(p, n);
    free(p);
}

void *xmalloc(size_t n) {
    void *p = malloc(n == 0 ? 1 : n);
    if (p == NULL) abort();
    return p;
}

void *xcalloc(size_t n, size_t m) {
    void *p = calloc(n == 0 ? 1 : n, m == 0 ? 1 : m);
    if (p == NULL) abort();
    return p;
}

/* ---- verbatim from OpenSSH misc.c ---- */
u_int32_t
get_u32(const void *vp)
{
	const u_char *p = (const u_char *)vp;
	u_int32_t v;

	v  = (u_int32_t)p[0] << 24;
	v |= (u_int32_t)p[1] << 16;
	v |= (u_int32_t)p[2] << 8;
	v |= (u_int32_t)p[3];

	return (v);
}

u_int32_t
get_u32_le(const void *vp)
{
	const u_char *p = (const u_char *)vp;
	u_int32_t v;

	v  = (u_int32_t)p[0];
	v |= (u_int32_t)p[1] << 8;
	v |= (u_int32_t)p[2] << 16;
	v |= (u_int32_t)p[3] << 24;

	return (v);
}

void
put_u32(void *vp, u_int32_t v)
{
	u_char *p = (u_char *)vp;

	p[0] = (u_char)(v >> 24) & 0xff;
	p[1] = (u_char)(v >> 16) & 0xff;
	p[2] = (u_char)(v >> 8) & 0xff;
	p[3] = (u_char)v & 0xff;
}

void
put_u32_le(void *vp, u_int32_t v)
{
	u_char *p = (u_char *)vp;

	p[0] = (u_char)v & 0xff;
	p[1] = (u_char)(v >> 8) & 0xff;
	p[2] = (u_char)(v >> 16) & 0xff;
	p[3] = (u_char)(v >> 24) & 0xff;
}

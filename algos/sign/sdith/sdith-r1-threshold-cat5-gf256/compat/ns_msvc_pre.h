/* NextSSL compat (not upstream), force-included on MSVC targets only.
 * The upstream allocates with aligned_alloc / posix_memalign (32-byte alignment, which its aligned AVX loads rely on)
 * and releases with free(). The MSVC CRT has neither function and its malloc is only 16-byte aligned, so an aligned
 * load faulted (0xc0000005). Every allocation of these files therefore goes through _aligned_malloc with at least
 * 32-byte alignment and every release through _aligned_free: one heap, so each free() matches its allocation. */
#include <stdlib.h>
#include <string.h>
#include <malloc.h>
static __inline void *ns_msvc_calloc(size_t n, size_t s) {
    void *p;
    if (s != 0 && n > (size_t)-1 / s) return NULL;
    p = _aligned_malloc(n * s ? n * s : 1, 32);
    if (p) memset(p, 0, n * s);
    return p;
}
static __inline int posix_memalign(void **p, size_t a, size_t n) {
    *p = _aligned_malloc(n ? n : 1, a < 32 ? 32 : a);
    return *p ? 0 : 12; /* ENOMEM */
}
#define aligned_alloc(a, n) _aligned_malloc((n) ? (n) : 1, (a) < 32 ? 32 : (a))
#define malloc(n) _aligned_malloc((n) ? (n) : 1, 32)
#define calloc(n, s) ns_msvc_calloc((n), (s))
#define realloc(p, n) _aligned_realloc((p), (n) ? (n) : 1, 32)
#define free(p) _aligned_free(p)

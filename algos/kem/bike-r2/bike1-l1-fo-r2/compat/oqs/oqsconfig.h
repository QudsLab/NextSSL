/* NextSSL compat (not upstream code): nothing of liboqs' configuration is needed. */
/* macOS has no <malloc.h>; liboqs' own CMake detects posix_memalign there (OQS_HAVE_POSIX_MEMALIGN), which also
 * keeps common.c from including <malloc.h>. Only Apple targets see this. */
#if defined(__APPLE__) && !defined(OQS_HAVE_POSIX_MEMALIGN)
#define OQS_HAVE_POSIX_MEMALIGN
#endif

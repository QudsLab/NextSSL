/* NextSSL compat (not upstream), Apple targets only: the upstream's endian_compat.h includes "endian.h" under
 * __APPLE__, which macOS does not have; <machine/endian.h> gives the BYTE_ORDER macros it then tests. */
#ifndef NEXTSSL_COMPAT_APPLE_ENDIAN_H
#define NEXTSSL_COMPAT_APPLE_ENDIAN_H
#include <machine/endian.h>
#endif

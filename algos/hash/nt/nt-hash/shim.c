/* NextSSL shim (not crypto, not upstream): NtPasswordHash (RFC 2759 8.3) via hostap nt_password_hash(). */
#include "includes.h"
#include "common.h"
#include "ms_funcs.h"

int shim_digest(const unsigned char *pw, size_t pwlen, unsigned char *out16) {
    return nt_password_hash(pw, pwlen, out16) == 0 ? 0 : -1;
}

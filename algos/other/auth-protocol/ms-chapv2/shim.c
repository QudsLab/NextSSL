/* NextSSL shim (not crypto, not upstream): RFC 2759 GenerateNTResponse via hostap generate_nt_response(). */
#include "includes.h"
#include "common.h"
#include "ms_funcs.h"

int shim_derive(const unsigned char *challenges32, const unsigned char *user, size_t userlen, const unsigned char *pw,
                size_t pwlen, unsigned char *out24) {
    return generate_nt_response(challenges32, challenges32 + 16, user, userlen, pw, pwlen, out24) == 0 ? 0 : -1;
}

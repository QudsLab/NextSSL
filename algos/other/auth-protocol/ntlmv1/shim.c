/* NextSSL shim (not crypto, not upstream): NTLMv1 / MS-CHAPv1 NT response via hostap nt_challenge_response(). */
#include "includes.h"
#include "common.h"
#include "ms_funcs.h"

int shim_derive(const unsigned char *challenge8, const unsigned char *pw, size_t pwlen, unsigned char *out24) {
    return nt_challenge_response(challenge8, pw, pwlen, out24) == 0 ? 0 : -1;
}

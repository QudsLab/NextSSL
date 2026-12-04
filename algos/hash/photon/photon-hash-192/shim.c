/* Shim (not crypto): PHOTON-192 digest of a byte string via upstream hash(digest, mess, BitLen). */
#include <limits.h>
#include <string.h>
#include "photon.h"
int shim_hash(const unsigned char *msg, size_t msglen, unsigned char *out, size_t outlen) {
    if (outlen != DIGESTSIZE / 8 || msglen > (size_t)(INT_MAX / 8)) return -1;
    hash(out, msg, (int)(msglen * 8));
    return 0;
}

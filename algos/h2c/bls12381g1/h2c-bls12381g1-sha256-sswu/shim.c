/* NextSSL shim (not crypto): hash or encode to the curve, then compress. */
#include <stddef.h>
#include "blst.h"

int shim_h2c(unsigned char *out, const unsigned char *msg, size_t len, const unsigned char *dst, size_t dstlen, int uniform) {
    blst_p1 p;
    if (uniform) blst_hash_to_g1(&p, msg, len, dst, dstlen, NULL, 0);
    else blst_encode_to_g1(&p, msg, len, dst, dstlen, NULL, 0);
    blst_p1_compress(out, &p);
    return 0;
}

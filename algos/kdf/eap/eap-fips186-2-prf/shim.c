/* NextSSL shim (not crypto, not upstream): one call of hostap fips186_2_prf(). */
#include "includes.h"
#include "common.h"
#include "crypto.h"

/* key is XKEY (20 bytes, checked in glue.rs); outlen is a multiple of 40 (checked in glue.rs) */
int shim_derive(unsigned char *out, size_t outlen, const unsigned char *key, size_t keylen) {
    return fips186_2_prf(key, keylen, out, outlen) == 0 ? 0 : -1;
}

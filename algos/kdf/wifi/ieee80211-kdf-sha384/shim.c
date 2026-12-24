/* NextSSL shim (not crypto, not upstream): one call of hostap sha384_prf(). */
#include "includes.h"
#include "common.h"
#include "sha384.h"

/* label must be NUL-free (checked in glue.rs); returns 0 or -1 as hostap does */
int shim_derive(unsigned char *out, size_t outlen, const unsigned char *key, size_t keylen, const char *label,
                const unsigned char *data, size_t datalen) {
    return sha384_prf(key, keylen, label, data, datalen, out, outlen) == 0 ? 0 : -1;
}

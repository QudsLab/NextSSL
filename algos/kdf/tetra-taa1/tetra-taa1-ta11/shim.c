/* Shim (not crypto): TETRA tetra-taa1-ta11 via upstream ta11_ta41(K, RS, KS_out). K 16 bytes, RS 10 bytes, output 16 bytes. */
#include <stdint.h>
#include <string.h>
#include "taa1.h"

int shim_derive(const unsigned char *key, const unsigned char *rs, unsigned char *out) {
    uint8_t k[16], r[10], o[16];
    memcpy(k, key, 16);
    memcpy(r, rs, 10);
    ta11_ta41(k, r, o);
    memcpy(out, o, 16);
    memset(k, 0, sizeof k);
    memset(r, 0, sizeof r);
    memset(o, 0, sizeof o);
    return 0;
}

/* Shim (not crypto): TETRA TA12/TA22 via upstream ta12_ta22(KS, RAND, RES_out, DCK_out). out = RES (4) || DCK (10). */
#include <stdint.h>
#include <string.h>
#include "taa1.h"

int shim_derive(const unsigned char *ks, const unsigned char *rand10, unsigned char *out) {
    uint8_t k[16], r[10], res[4], dck[10];
    memcpy(k, ks, 16);
    memcpy(r, rand10, 10);
    ta12_ta22(k, r, res, dck);
    memcpy(out, res, 4);
    memcpy(out + 4, dck, 10);
    memset(k, 0, sizeof k);
    memset(r, 0, sizeof r);
    memset(res, 0, sizeof res);
    memset(dck, 0, sizeof dck);
    return 0;
}

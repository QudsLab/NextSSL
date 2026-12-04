// NextSSL shim (not crypto): runs the reference keystream over the caller's data.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "SNOWV.h"

extern "C" int nextssl__snow_v__shim_apply(const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, unsigned char *data, size_t len) {
    SnowV32 s;
    u8 k[32], n[16], z[16];
    size_t i, j;
    volatile unsigned char *w;
    if (keylen != 32 || ivlen != 16) return -1;
    memcpy(k, key, 32);
    memcpy(n, iv, 16);
    s.keyiv_setup(k, n, 0);
    for (i = 0; i < len; i += 16) {
        s.keystream(z);
        for (j = 0; j < 16 && i + j < len; j++) data[i + j] ^= z[j];
    }
    w = reinterpret_cast<unsigned char *>(&s);
    for (i = 0; i < sizeof s; i++) w[i] = 0;
    w = k;
    for (i = 0; i < sizeof k; i++) w[i] = 0;
    w = z;
    for (i = 0; i < sizeof z; i++) w[i] = 0;
    return 0;
}

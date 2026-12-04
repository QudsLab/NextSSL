/* NextSSL shim (not crypto, not upstream): one-shot entry for the NIST SHA-3 API of SHAMATA.
 * The upstream Hash() mallocs its state and never frees it (and prints to stdout on a bad length), so this shim drives
 * Init/Update/Final on a stack hashState instead. ns_hash() maps a non-SUCCESS HashReturn to non-zero. ns_max_bits()
 * reports the largest value the upstream DataLength type can hold. */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ShamataReference.h"

int ns_hash(int bits, const unsigned char *data, unsigned long long len_bits, unsigned char *out) {
    hashState st;
    BitSequence tmp[64];
    if (bits < 160 || bits > 512 || bits % 32 != 0) return 1;
    memset(&st, 0, sizeof st);
    memset(tmp, 0, sizeof tmp);
    if (Init(&st, bits) != SUCCESS) return 2;
    if (Update(&st, (const BitSequence *)data, (DataLength)len_bits) != SUCCESS) return 3;
    if (Final(&st, tmp) != SUCCESS) return 4;
    memcpy(out, tmp, (size_t)bits / 8);
    memset(tmp, 0, sizeof tmp);
    return 0;
}

unsigned long long ns_max_bits(void) {
    return (unsigned long long)(DataLength)-1;
}

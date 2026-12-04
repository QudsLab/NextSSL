/* NextSSL shim (not crypto, not upstream): one-shot entry for the SHA-3 style API `Hash()` of Lesamnta-LW.
 * ns_hash() forwards to the upstream Hash() and maps its HashReturn to 0 (SUCCESS) / non-zero. ns_max_bits() reports
 * the largest bit length the upstream DataLength (uint64_t) can hold, so the Rust glue rejects longer inputs instead of
 * letting the bit length wrap. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "lesamnta-LW.h"

int ns_hash(int bits, const unsigned char *data, unsigned long long len_bits, unsigned char *out) {
    BitSequence tmp[LESAMNTALW_HASH_BITLENGTH / 8];
    HashReturn rc;
    if (bits != LESAMNTALW_HASH_BITLENGTH) return 1;
    memset(tmp, 0, sizeof tmp);
    rc = Hash(bits, (const BitSequence *)data, (DataLength)len_bits, tmp);
    if (rc != SUCCESS) return (int)rc + 1;
    memcpy(out, tmp, sizeof tmp);
    memset(tmp, 0, sizeof tmp);
    return 0;
}

unsigned long long ns_max_bits(void) {
    return (unsigned long long)(DataLength)-1;
}

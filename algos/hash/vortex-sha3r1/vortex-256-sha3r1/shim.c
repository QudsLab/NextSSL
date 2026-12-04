/* NextSSL shim (not crypto, not upstream): one-shot entry for the NIST SHA-3 API `Hash()` of Vortex.
 * ns_hash() forwards to the upstream Hash() and maps its HashReturn to 0 (SUCCESS) / non-zero.
 * Upstream Hash() calls generate_constants() on every call, which mallocs the constant tables into globals and never
 * frees them; after each call this shim frees what that call allocated (and nulls the pointers). generate_constants()
 * also overwrites the first ta_tb_* allocation without freeing it: that 96-byte leak per call is upstream's and is
 * not removable without patching the verbatim source.
 * Upstream Hash() casts the byte count to uint32_t, so ns_max_bits() reports 8 * (2^31 - 1) bits.
 * The globals are shared by all callers: the Rust glue serialises calls with a lock. */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SHA3api_ref.h"
#include "vortex_misc.h"

extern uint8_t *a0_b0_32_g;
extern uint8_t *ta_tb_32_g;
extern uint8_t *a0_b0_64_g;
extern uint8_t *ta_tb_64_g;
extern uint8_t *rcon_256_g[MAX_NUMBER_OF_ROUNDS];
extern uint8_t *rcon_512_g[MAX_NUMBER_OF_ROUNDS];

static void release_constants(void) {
    int i;
    free(a0_b0_32_g);
    a0_b0_32_g = NULL;
    free(ta_tb_32_g);
    ta_tb_32_g = NULL;
    free(a0_b0_64_g);
    a0_b0_64_g = NULL;
    free(ta_tb_64_g);
    ta_tb_64_g = NULL;
    for (i = 0; i < MAX_NUMBER_OF_ROUNDS; i++) {
        free(rcon_256_g[i]);
        rcon_256_g[i] = NULL;
        free(rcon_512_g[i]);
        rcon_512_g[i] = NULL;
    }
}

int ns_hash(int bits, const unsigned char *data, unsigned long long len_bits, unsigned char *out) {
    /* Hash() may write up to 64 bytes for any size; use a scratch buffer and copy exactly bits/8. */
    BitSequence tmp[64];
    HashReturn rc;
    if (bits != 224 && bits != 256 && bits != 384 && bits != 512) return 1;
    memset(tmp, 0, sizeof tmp);
    rc = Hash(bits, (const BitSequence *)data, (DataLength)len_bits, tmp);
    release_constants();
    if (rc != SUCCESS) return (int)rc + 1;
    memcpy(out, tmp, (size_t)bits / 8);
    memset(tmp, 0, sizeof tmp);
    return 0;
}

unsigned long long ns_max_bits(void) {
    return 8ULL * 0x7FFFFFFFULL;
}

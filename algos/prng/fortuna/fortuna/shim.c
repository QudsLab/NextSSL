/* NextSSL shim (not crypto, not upstream): deterministic Fortuna run of libtomcrypt (start, update_seed with the
 * caller's seed, ready, one read). The PRNG state is wiped before return. */
#include "tomcrypt.h"

int shim_generate(const unsigned char *seed, unsigned long seedlen, unsigned char *out, unsigned long outlen) {
    prng_state p;
    int rc = -1;
    if (fortuna_start(&p) != CRYPT_OK) return -1;
    if (fortuna_update_seed(seed, seedlen, &p) == CRYPT_OK && fortuna_ready(&p) == CRYPT_OK &&
        fortuna_read(out, outlen, &p) == outlen)
        rc = 0;
    fortuna_done(&p);
    zeromem(&p, sizeof p);
    return rc;
}

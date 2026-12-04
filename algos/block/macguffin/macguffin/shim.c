/* Shim (not crypto): one-shot wrapper over mcg_keyset / mcg_block_encrypt / mcg_block_decrypt (MacGuffin, Matt Blaze, CFS 1.4.1).
 * Key = 16 bytes, block = 8 bytes (the upstream byte order is kept: little endian 16 bit registers). The upstream builds its
 * 64K-entry S-box table lazily inside mcg_keyset (unlocked static), so the Rust side serialises every call with a process-wide lock.
 * The upstream functions are K&R, implicit int, and return nothing useful: their results are not used. */
#include <stdint.h>
#include <string.h>
#include "mcg.h"
int mcg_keyset();
int mcg_block_encrypt();
int mcg_block_decrypt();
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    mcg_key ek;
    unsigned char k[16], blk[8];
    if (keylen != 16) return -1;
    memcpy(k, key, 16);
    memcpy(blk, in, 8);
    mcg_keyset(k, &ek);
    if (enc) mcg_block_encrypt(blk, &ek); else mcg_block_decrypt(blk, &ek);
    memcpy(out, blk, 8);
    memset(&ek, 0, sizeof(ek));
    memset(k, 0, sizeof(k));
    memset(blk, 0, sizeof(blk));
    return 0;
}

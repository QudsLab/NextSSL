/* NextSSL adapter (not upstream code, no cipher logic): SUPERCOP crypto_stream_aes256ctr(out,outlen,n,k)
 * on the verbatim PQClean aes.c (BearSSL-derived, upstream/common/aes.c).
 * SUPERCOP semantics: AES-256 in CTR mode, 16-byte nonce n is the initial counter block, keystream
 * written to out. PQClean aes256_ctr takes a 12-byte nonce and a 32-bit big-endian block counter
 * that starts at 0; that equals the SUPERCOP/OpenSSL stream (128-bit big-endian increment) exactly
 * while n[12..15] == 0 and fewer than 2^32 blocks are produced. Any other input is refused
 * with -1 instead of producing a different stream. NTRU LPRime always passes an all-zero nonce. */
#include <stddef.h>
#include "aes.h"
#include "crypto_stream_aes256ctr.h"

int crypto_stream_aes256ctr(unsigned char *out, unsigned long long outlen,
                            const unsigned char *n, const unsigned char *k) {
    aes256ctx ctx;
    volatile unsigned char *w;
    size_t i;
    if (n[12] != 0 || n[13] != 0 || n[14] != 0 || n[15] != 0) return -1;
    if ((unsigned long long)(size_t)outlen != outlen) return -1;
    if (outlen > ((unsigned long long)1 << 32) * 16 - 16) return -1;
    aes256_ctr_keyexp(&ctx, k);
    aes256_ctr(out, (size_t)outlen, n, &ctx);
    /* wipe the expanded key schedule (PQC_AES256_STATESIZE 64-bit words) before it is freed */
    w = (volatile unsigned char *)ctx.sk_exp;
    for (i = 0; i < PQC_AES256_STATESIZE * sizeof(uint64_t); i++) w[i] = 0;
    aes256_ctx_release(&ctx);
    return 0;
}

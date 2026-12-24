/* NextSSL shim (not crypto, not upstream): calls of openssh-portable chachapoly_new/crypt/free. The packet is
 * the 4-byte length (encrypted with the header key, authenticated) followed by the payload, as in OpenSSH. */
#include "includes.h"
#include "sshbuf.h"
#include "ssherr.h"
#include "cipher-chachapoly.h"

/* out: ptlen + 16 bytes. ptlen >= 4 (checked in glue.rs). */
int shim_seal(unsigned char *out, const unsigned char *key, unsigned int seqnr, const unsigned char *pt,
              unsigned int ptlen) {
    struct chachapoly_ctx *ctx = chachapoly_new(key, 64);
    int r;
    if (ctx == NULL) return -1;
    r = chachapoly_crypt(ctx, seqnr, out, pt, ptlen - 4, 4, POLY1305_TAGLEN, 1);
    chachapoly_free(ctx);
    return r == 0 ? 0 : -1;
}

/* ct: ctlen bytes incl. the tag, ctlen >= 20 (checked in glue.rs); out: ctlen - 16 bytes. -2 = bad tag. */
int shim_open(unsigned char *out, const unsigned char *key, unsigned int seqnr, const unsigned char *ct,
              unsigned int ctlen) {
    struct chachapoly_ctx *ctx = chachapoly_new(key, 64);
    int r;
    if (ctx == NULL) return -1;
    r = chachapoly_crypt(ctx, seqnr, out, ct, ctlen - 4 - POLY1305_TAGLEN, 4, POLY1305_TAGLEN, 0);
    chachapoly_free(ctx);
    return r == 0 ? 0 : (r == SSH_ERR_MAC_INVALID ? -2 : -1);
}

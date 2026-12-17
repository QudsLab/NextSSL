/* NextSSL adapter (not upstream code): one UMAC-128 tag with OpenSSH's umac.c API.
   key 16 bytes, nonce 8 bytes, message fed in pieces of at most 1 MiB (umac_update takes a long). */
#include "includes.h"
#include "umac.h"

int ns_tag(const unsigned char *key, const unsigned char *nonce, const unsigned char *m, size_t len,
           unsigned char *tag) {
    struct umac_ctx *c = umac128_new(key);
    size_t take;
    if (c == NULL) return -1;
    while (len > 0) {
        take = len > 1048576 ? 1048576 : len;
        umac128_update(c, m, (long)take);
        m += take;
        len -= take;
    }
    umac128_final(c, tag, nonce);
    umac128_delete(c);
    return 0;
}

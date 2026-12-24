/* NextSSL shim (not crypto): ACPKM key meshing for Magma through gost-engine gost89.c. The context gets K with
 * magma_key (TC26 Z substitution block, NS_SBOX), then each acpkm_magma_key_meshing() call replaces the key with the
 * next one, read back with magma_get_key. out = K2 || K3 || ... (a prefix of it when outlen is not a multiple of 32).
 * Only upstream functions are called; the context is wiped. */
#include <string.h>
#include "gost89.h"
#include <openssl/crypto.h>

int shim_mesh(const unsigned char *key, unsigned char *out, size_t outlen) {
    gost_ctx c;
    unsigned char k[32];
    size_t done = 0;
    memset(&c, 0, sizeof(c));
    gost_init(&c, &NS_SBOX);
    magma_key(&c, key);
    while (done < outlen) {
        size_t n = outlen - done < 32 ? outlen - done : 32;
        acpkm_magma_key_meshing(&c);
        magma_get_key(&c, k);
        memcpy(out + done, k, n);
        done += n;
    }
    gost_destroy(&c);
    OPENSSL_cleanse(k, sizeof(k));
    return 0;
}

/* Shim (not crypto): one-shot wrappers over libtomcrypt xcbc_memory with AES from the descriptor API.
 * shim_init registers the AES descriptor once (the Rust side calls it under std::sync::Once).
 * shim_tag: XCBC-MAC with a 16-byte AES key, tag truncated by xcbc_done to `taglen` bytes (RFC 3566: 12 for -96).
 * shim_prf: RFC 4434 section 2 key rule (key shorter than 16 bytes: zero-padded; longer: K = AES-XCBC-PRF-128(0^16, key)),
 *           then XCBC-MAC, 16-byte output. Every step is an upstream xcbc_memory call. */
#include "tomcrypt.h"

static int aes_idx = -1;

int shim_init(void) {
    aes_idx = register_cipher(&aes_desc);
    return aes_idx < 0 ? -1 : 0;
}

int shim_tag(const unsigned char *key, const unsigned char *data, unsigned long len, unsigned char *out, unsigned long taglen) {
    unsigned long tl = taglen;
    if (aes_idx < 0) return -1;
    if (xcbc_memory(aes_idx, key, 16, data, len, out, &tl) != CRYPT_OK) return -1;
    return tl == taglen ? 0 : -1;
}

int shim_prf(const unsigned char *key, unsigned long keylen, const unsigned char *data, unsigned long len, unsigned char *out) {
    unsigned char k[16];
    unsigned long tl = 16;
    int rc = -1;
    if (aes_idx < 0) return -1;
    zeromem(k, sizeof(k));
    if (keylen <= 16) {
        if (keylen > 0) XMEMCPY(k, key, keylen);
    } else {
        unsigned char z[16];
        zeromem(z, sizeof(z));
        if (xcbc_memory(aes_idx, z, 16, key, keylen, k, &tl) != CRYPT_OK || tl != 16) goto done;
        tl = 16;
    }
    if (xcbc_memory(aes_idx, k, 16, data, len, out, &tl) != CRYPT_OK || tl != 16) goto done;
    rc = 0;
done:
    zeromem(k, sizeof(k));
    return rc;
}

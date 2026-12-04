/* NextSSL shim (not crypto, not upstream): calls of wolfCrypt. */
#include <stddef.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/kdf.h>

/* sel = 1..3 (SHA-256, 384, 512); ikm = PRK, salt = label (without "tls13 "), info = context */
int shim_derive(int sel, int sel2, unsigned char *out, size_t outlen, const unsigned char *ikm, size_t ikmlen,
                const unsigned char *salt, size_t saltlen, const unsigned char *info, size_t infolen) {
    static const int ids[4] = {WC_SHA, WC_SHA256, WC_SHA384, WC_SHA512};
    (void)sel2;
    if (sel < 1 || sel > 3) return -1;
    return wc_Tls13_HKDF_Expand_Label(out, (word32)outlen, ikm, (word32)ikmlen, (const byte *)"tls13 ", 6, salt,
                                      (word32)saltlen, info, (word32)infolen, ids[sel]) == 0 ? 0 : -1;
}

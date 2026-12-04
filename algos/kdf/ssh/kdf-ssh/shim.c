/* NextSSL shim (not crypto, not upstream): calls of wolfCrypt. */
#include <stddef.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/kdf.h>

/* sel = 0..3 (SHA-1, 256, 384, 512), sel2 = 0..5 (key id 'A'..'F'); salt = exchange hash H, info = session id */
int shim_derive(int sel, int sel2, unsigned char *out, size_t outlen, const unsigned char *ikm, size_t ikmlen,
                const unsigned char *salt, size_t saltlen, const unsigned char *info, size_t infolen) {
    static const int ids[4] = {WC_HASH_TYPE_SHA, WC_HASH_TYPE_SHA256, WC_HASH_TYPE_SHA384, WC_HASH_TYPE_SHA512};
    if (sel < 0 || sel > 3 || sel2 < 0 || sel2 > 5) return -1;
    return wc_SSH_KDF((byte)ids[sel], (byte)('A' + sel2), out, (word32)outlen, ikm, (word32)ikmlen, salt, (word32)saltlen,
                      info, (word32)infolen) == 0 ? 0 : -1;
}

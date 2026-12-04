/* Shim (not crypto): one-shot calls of bee2 beltDWPWrap / beltDWPUnwrap. Returns 0 = ok, 1 = bad MAC, -1 = error. */
#include "bee2/crypto/belt.h"
#include "bee2/core/err.h"
#include "bee2/core/mem.h"

int shim_seal(const unsigned char *key, size_t keylen, const unsigned char *iv, const unsigned char *aad, size_t aadlen,
              const unsigned char *pt, size_t ptlen, unsigned char *ct, unsigned char *tag) {
    return beltDWPWrap(ct, tag, pt, ptlen, aad, aadlen, key, keylen, iv) == ERR_OK ? 0 : -1;
}

int shim_open(const unsigned char *key, size_t keylen, const unsigned char *iv, const unsigned char *aad, size_t aadlen,
              const unsigned char *ct, size_t ctlen, const unsigned char *tag, unsigned char *pt) {
    err_t e = beltDWPUnwrap(pt, ct, ctlen, aad, aadlen, tag, key, keylen, iv);
    if (e == ERR_OK) return 0;
    memWipe(pt, ctlen);
    return e == ERR_BAD_MAC ? 1 : -1;
}

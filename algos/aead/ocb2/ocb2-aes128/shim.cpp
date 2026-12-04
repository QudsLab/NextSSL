// NextSSL shim (not crypto): one-shot OCB2 calls of the upstream class. The upstream's change of the plaintext on a
// possible XEX* attack is switched off: such an input is refused.
#include <cstddef>
#include <cstring>
#include <string>
#include "CryptStateOCB2.h"

// the packet statistics of CryptState.cpp are not compiled; only the unused packet decrypt() refers to this one
void CryptState::updateRollingStats() {}

extern "C" int nextssl__ocb2_aes128__shim_seal(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *, size_t aadlen,
                              const unsigned char *pt, size_t ptlen, unsigned char *out) {
    if (keylen != 16 || aadlen != 0 || ptlen > 0x7fffffffu) return -1;
    CryptStateOCB2 s;
    if (!s.setRawKey(std::string(reinterpret_cast<const char *>(key), 16))) return -1;
    if (!s.ocb_encrypt(pt, out, static_cast<unsigned int>(ptlen), nonce, out + ptlen, false)) return -1;
    return 0;
}

extern "C" int nextssl__ocb2_aes128__shim_open(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *, size_t aadlen,
                              const unsigned char *ct, size_t ctlen, unsigned char *pt) {
    unsigned char tag[16], diff = 0;
    size_t n = ctlen - 16, i;
    if (keylen != 16 || aadlen != 0 || n > 0x7fffffffu) return -1;
    CryptStateOCB2 s;
    if (!s.setRawKey(std::string(reinterpret_cast<const char *>(key), 16))) return -1;
    bool ok = s.ocb_decrypt(ct, pt, static_cast<unsigned int>(n), nonce, tag);
    for (i = 0; i < 16; i++) diff |= static_cast<unsigned char>(tag[i] ^ ct[n + i]);
    if (!ok || diff) {
        if (n) std::memset(pt, 0, n);
        return -1;
    }
    return 0;
}

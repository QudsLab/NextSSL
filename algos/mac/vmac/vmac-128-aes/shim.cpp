// NextSSL adapter (not upstream code). Crypto++ VMAC<AES, 128> behind one extern "C" function; every C++ exception
// is caught here, nothing unwinds into Rust. The namespace is renamed by the build (-DCryptoPP=nextssl_vmac_128_aes_CryptoPP).
#include <cstddef>
#include "vmac.h"
#include "aes.h"

using namespace CryptoPP;

// Returns 0 on success, -1 on any error. key 16 bytes, nonce 8 bytes, tag 16 bytes.
extern "C" int nextssl__vmac_128_aes__tag(const unsigned char *key, const unsigned char *nonce, const unsigned char *m, size_t len,
                                  unsigned char *tag) {
    try {
        VMAC<AES, 128> mac;
        mac.SetKeyWithIV(key, 16, nonce, 8);
        mac.Update(m, len);
        mac.TruncatedFinal(tag, 16);
        return 0;
    } catch (...) {
        return -1;
    }
}

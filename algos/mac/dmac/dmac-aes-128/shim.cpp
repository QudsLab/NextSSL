// NextSSL adapter (not upstream code). Crypto++ DMAC<AES> behind one extern "C" function; every C++ exception is caught.
// The namespace is renamed by the build (-DCryptoPP=nextssl_dmac_aes_128_CryptoPP).
#include "dmac.h"
#include "aes.h"
using namespace CryptoPP;

extern "C" int nextssl__dmac_aes_128__mac(const unsigned char *key, size_t keylen, const unsigned char *msg, size_t msglen,
                                  unsigned char *out, size_t outlen) {
    try {
        DMAC<AES> m;
        if (m.DigestSize() != outlen) return -1;
        m.SetKey(key, keylen);
        m.Update(msg, msglen);
        m.Final(out);
        return 0;
    } catch (...) {
        return -1;
    }
}

// NextSSL adapter (not upstream code). Crypto++ WAKE_OFB<LittleEndian> behind one extern "C" function; every C++ exception is caught.
// The namespace is renamed by the build (-DCryptoPP=nextssl_wake_ofb_le_CryptoPP).
#include "wake.h"
using namespace CryptoPP;

extern "C" int nextssl__wake_ofb_le__xor(const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen,
                                  unsigned char *data, size_t len) {
    try {
        WAKE_OFB<LittleEndian>::Encryption c;
        if (!c.IsValidKeyLength(keylen)) return -1;
        if (ivlen == 0) c.SetKey(key, keylen); else c.SetKeyWithIV(key, keylen, iv, ivlen);
        c.ProcessData(data, data, len);
        return 0;
    } catch (...) {
        return -1;
    }
}

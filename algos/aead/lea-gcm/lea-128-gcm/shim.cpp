// NextSSL adapter (not upstream code). Crypto++ GCM<LEA> behind two extern "C" functions; every C++ exception is
// caught here, nothing unwinds into Rust. The namespace is renamed by the build (-DCryptoPP=nextssl_lea_128_gcm_CryptoPP).
#include <new>
#include <cstddef>
#include <string>
#include "lea.h"
#include "gcm.h"
#include "algparam.h"

using namespace CryptoPP;

// Returns 0 on success, -1 on any error. out has ptlen bytes, tag has 16 bytes.
extern "C" int nextssl__lea_128_gcm__seal(const unsigned char *key, size_t keylen, const unsigned char *nonce, size_t nlen,
                                   const unsigned char *aad, size_t alen, const unsigned char *pt, size_t ptlen,
                                   unsigned char *out, unsigned char *tag) {
    try {
        GCM<LEA>::Encryption e;
        if (!e.IsValidKeyLength(keylen)) return -1;
        e.SetKeyWithIV(key, keylen, nonce, nlen);
        e.EncryptAndAuthenticate(out, tag, 16, nonce, (int)nlen, aad, alen, pt, ptlen);
        return 0;
    } catch (...) {
        return -1;
    }
}

// Returns 0 on success, 1 if authentication failed (out must then be discarded by the caller), -1 on any other error.
extern "C" int nextssl__lea_128_gcm__open(const unsigned char *key, size_t keylen, const unsigned char *nonce, size_t nlen,
                                   const unsigned char *aad, size_t alen, const unsigned char *ct, size_t ctlen,
                                   const unsigned char *tag, unsigned char *out) {
    try {
        GCM<LEA>::Decryption d;
        if (!d.IsValidKeyLength(keylen)) return -1;
        d.SetKeyWithIV(key, keylen, nonce, nlen);
        return d.DecryptAndVerify(out, tag, 16, nonce, (int)nlen, aad, alen, ct, ctlen) ? 0 : 1;
    } catch (...) {
        return -1;
    }
}

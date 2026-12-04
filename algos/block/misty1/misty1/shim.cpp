// NextSSL adapter (not upstream code). Compiles the verbatim Botan 2 amalgamation as one translation unit with its
// namespace renamed; every C++ exception is caught here.
#define Botan nextssl_misty1_Botan
#include "botan_all.cpp"
#include <cstring>
namespace ns = nextssl_misty1_Botan;

extern "C" int nextssl__misty1__crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    try {
        auto c = ns::BlockCipher::create_or_throw("MISTY1");
        c->set_key(key, keylen);
        if (enc) c->encrypt_n(in, out, 1); else c->decrypt_n(in, out, 1);
        return 0;
    } catch (...) {
        return -1;
    }
}

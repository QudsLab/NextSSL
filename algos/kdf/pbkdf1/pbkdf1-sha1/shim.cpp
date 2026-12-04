// NextSSL adapter (not upstream code). Compiles the verbatim Botan 2 amalgamation as one translation unit with its
// namespace renamed; every C++ exception is caught here.
#define Botan nextssl_pbkdf1_sha1_Botan
#include "botan_all.cpp"
#include <cstring>
namespace ns = nextssl_pbkdf1_sha1_Botan;

extern "C" int nextssl__pbkdf1_sha1__derive(unsigned char *out, size_t outlen, const unsigned char *secret, size_t secretlen,
                         const unsigned char *salt, size_t saltlen, uint32_t iterations) {
    try {
        std::memset(out, 0, outlen);  // Botan 2 KDFs XOR their output into the buffer
        auto pb = ns::PBKDF::create_or_throw("PBKDF1(SHA-1)");
        std::string pass(reinterpret_cast<const char *>(secret), secretlen);
        const ns::OctetString k = pb->derive_key(outlen, pass, salt, saltlen, iterations);
        ns::secure_scrub_memory(&pass[0], pass.size());
        if (k.length() != outlen) return -1;
        std::memcpy(out, k.begin(), outlen);
        return 0;
    } catch (...) {
        return -1;
    }
}

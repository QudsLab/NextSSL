// NextSSL adapter (not upstream code). Compiles the verbatim Botan 2 amalgamation as one translation unit with its
// namespace renamed; every C++ exception is caught here.
#define Botan nextssl_tls10_prf_Botan
#include "botan_all.cpp"
#include <cstring>
namespace ns = nextssl_tls10_prf_Botan;

extern "C" int nextssl__tls10_prf__derive(unsigned char *out, size_t outlen, const unsigned char *secret, size_t secretlen,
                         const unsigned char *salt, size_t saltlen, uint32_t iterations) {
    try {
        std::memset(out, 0, outlen);  // Botan 2 KDFs XOR their output into the buffer
        auto k = ns::KDF::create_or_throw("TLS-PRF");
        k->kdf(out, outlen, secret, secretlen, salt, saltlen, nullptr, 0);
        (void)iterations;
        return 0;
    } catch (...) {
        return -1;
    }
}

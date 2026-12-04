// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports one extern "C" function: PasswordHashFamily(spec)->from_iterations(iterations)->derive_key(...).
// Every C++ exception is caught; nothing unwinds into Rust. Botan wipes its own secret buffers.
#define Botan nextssl_openpgp_s2k_Botan
#include "botan_all.cpp"

extern "C" int nextssl__openpgp_s2k__pwhash(const char *spec, size_t iterations, unsigned char *out, size_t outlen,
                                     const unsigned char *pw, size_t pwlen, const unsigned char *salt, size_t saltlen) {
    try {
        auto fam = nextssl_openpgp_s2k_Botan::PasswordHashFamily::create_or_throw(spec);
        auto ph = fam->from_iterations(iterations);
        ph->derive_key(out, outlen, reinterpret_cast<const char *>(pw), pwlen, salt, saltlen);
        return 0;
    } catch (...) {
        return -1;
    }
}

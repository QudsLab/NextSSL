// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports one extern "C" function: Botan's expand_message_xmd (RFC 9380 section 5.3.1) with the hash named by `spec`.
// `salt` must be empty (XMD has no salt input; a non-empty salt is an error, never ignored). Every C++ exception is caught.
#define Botan nextssl_expand_message_xmd_Botan
#include "botan_all.cpp"

extern "C" int nextssl__expand_message_xmd__derive(const char *spec, unsigned char *out, size_t outlen, const unsigned char *secret,
                                     size_t secretlen, const unsigned char *salt, size_t saltlen,
                                     const unsigned char *label, size_t labellen) {
    (void)salt;
    if (saltlen != 0) return -1;
    try {
        auto h = nextssl_expand_message_xmd_Botan::HashFunction::create_or_throw(spec);
        nextssl_expand_message_xmd_Botan::expand_message_xmd(*h, std::span<uint8_t>(out, outlen),
                                               std::span<const uint8_t>(secret, secretlen),
                                               std::span<const uint8_t>(label, labellen));
        return 0;
    } catch (...) {
        return -1;
    }
}

// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports one extern "C" hash function for "Comb4P(SHA-1,RIPEMD-160)"; every C++ exception is caught, nothing unwinds into Rust.
#define Botan nextssl_comb4p_sha1_rmd160_Botan
#include "botan_all.cpp"

extern "C" int nextssl__comb4p_sha1_rmd160__hash(const unsigned char *msg, size_t msglen, unsigned char *out, size_t outlen) {
    try {
        auto h = nextssl_comb4p_sha1_rmd160_Botan::HashFunction::create_or_throw("Comb4P(SHA-1,RIPEMD-160)");
        if (h->output_length() != outlen) return -1;
        h->update(msg, msglen);
        h->final(out);
        return 0;
    } catch (...) {
        return -1;
    }
}

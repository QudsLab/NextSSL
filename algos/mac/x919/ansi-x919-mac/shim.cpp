// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports one extern "C" MAC function for "X9.19-MAC"; every C++ exception is caught, nothing unwinds into Rust.
#define Botan nextssl_ansi_x919_mac_Botan
#include "botan_all.cpp"

extern "C" int nextssl__ansi_x919_mac__mac(const unsigned char *key, size_t keylen, const unsigned char *msg, size_t msglen,
                                  unsigned char *out, size_t outlen) {
    try {
        auto m = nextssl_ansi_x919_mac_Botan::MessageAuthenticationCode::create_or_throw("X9.19-MAC");
        if (m->output_length() != outlen) return -1;
        m->set_key(key, keylen);
        m->update(msg, msglen);
        m->final(out);
        return 0;
    } catch (...) {
        return -1;
    }
}

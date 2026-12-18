// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports keygen/agree for the DH group of RFC 5114 section 2.3 (2048-bit MODP, 256-bit subgroup) (Botan has no name for it: the group is built from the RFC's p, q, g). Every C++ exception is caught; nothing unwinds into Rust.
// Seeded keygen: Botan's HMAC_DRBG(HMAC(SHA-512)) is initialised with the caller's seed and handed to Botan's
// DH_PrivateKey(rng, group); the exponent choice is Botan's. The agreement RNG (Botan uses it only for blinding) is an
// HMAC_DRBG initialised from the private key and the peer value, so no OS randomness is needed.
#define Botan nextssl_dh_rfc5114_2048_256_Botan
#include "botan_all.cpp"

namespace B = nextssl_dh_rfc5114_2048_256_Botan;

// RFC 5114 section 2.3 (2048-bit MODP, 256-bit subgroup): p, q, g copied from the RFC text (q = (p - 1) / 2 for the safe-prime Oakley group).
static B::DL_Group group_() {
    return B::DL_Group(B::BigInt("0x87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597"),
                       B::BigInt("0x8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3"),
                       B::BigInt("0x3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659"));
}

extern "C" int nextssl__dh_rfc5114_2048_256__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
                                     unsigned char *pk, size_t pklen) {
    try {
        B::HMAC_DRBG drbg("SHA-512");
        drbg.initialize_with(seed, seedlen);
        B::DL_Group group = group_();
        B::DH_PrivateKey key(drbg, group);
        if (group.p_bytes() != sklen || group.p_bytes() != pklen) return -1;
        B::BigInt::encode_1363(sk, sklen, key.get_int_field("x"));
        B::BigInt::encode_1363(pk, pklen, key.get_int_field("y"));
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__dh_rfc5114_2048_256__pk_from_sk(const unsigned char *sk, size_t sklen, unsigned char *pk, size_t pklen) {
    try {
        B::DL_Group group = group_();
        if (group.p_bytes() != sklen || group.p_bytes() != pklen) return -1;
        B::BigInt x(sk, sklen);
        if (x <= 1 || x >= group.get_q()) return -1;
        B::DH_PrivateKey key(group, x);
        B::BigInt::encode_1363(pk, pklen, key.get_int_field("y"));
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__dh_rfc5114_2048_256__agree(const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
                                    unsigned char *ss, size_t sslen) {
    try {
        B::DL_Group group = group_();
        if (group.p_bytes() != sklen || group.p_bytes() != peerlen || group.p_bytes() != sslen) return -1;
        // Botan's raw_agree throws Invalid_Argument for a peer value outside (1, p-1); reject it here first,
        // because a wasm32 build has no exception support and a throw there aborts the process.
        B::BigInt y(peer, peerlen);
        if (y <= 1 || y >= group.get_p() - 1) return -1;
        B::BigInt x(sk, sklen);
        if (x <= 1 || x >= group.get_q()) return -1;
        B::DH_PrivateKey key(group, x);
        B::HMAC_DRBG drbg("SHA-512");
        drbg.initialize_with(sk, sklen);
        drbg.add_entropy(peer, peerlen);
        B::PK_Key_Agreement ka(key, drbg, "Raw");
        B::SymmetricKey z = ka.derive_key(0, peer, peerlen);
        if (z.size() != sslen) return -1;
        unsigned char acc = 0;
        for (size_t i = 0; i < sslen; i++) {
            ss[i] = z.begin()[i];
            acc |= ss[i];
        }
        if (acc == 0) return -1;
        return 0;
    } catch (...) {
        return -1;
    }
}

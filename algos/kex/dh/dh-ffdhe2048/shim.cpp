// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports keygen/agree for the DH group "ffdhe/ietf/2048". Every C++ exception is caught; nothing unwinds into Rust.
// Seeded keygen: Botan's HMAC_DRBG(HMAC(SHA-512)) is initialised with the caller's seed and handed to Botan's
// DH_PrivateKey(rng, group); the exponent choice is Botan's. The agreement RNG (Botan uses it only for blinding) is an
// HMAC_DRBG initialised from the private key and the peer value, so no OS randomness is needed.
#define Botan nextssl_dh_ffdhe2048_Botan
#include "botan_all.cpp"

namespace B = nextssl_dh_ffdhe2048_Botan;

static const char *GROUP = "ffdhe/ietf/2048";

extern "C" int nextssl__dh_ffdhe2048__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
                                     unsigned char *pk, size_t pklen) {
    try {
        B::HMAC_DRBG drbg("SHA-512");
        drbg.initialize_with(seed, seedlen);
        B::DL_Group group = B::DL_Group::from_name(GROUP);
        B::DH_PrivateKey key(drbg, group);
        if (group.p_bytes() != sklen || group.p_bytes() != pklen) return -1;
        B::BigInt::encode_1363(sk, sklen, key.get_int_field("x"));
        B::BigInt::encode_1363(pk, pklen, key.get_int_field("y"));
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__dh_ffdhe2048__pk_from_sk(const unsigned char *sk, size_t sklen, unsigned char *pk, size_t pklen) {
    try {
        B::DL_Group group = B::DL_Group::from_name(GROUP);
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

extern "C" int nextssl__dh_ffdhe2048__agree(const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
                                    unsigned char *ss, size_t sslen) {
    try {
        B::DL_Group group = B::DL_Group::from_name(GROUP);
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

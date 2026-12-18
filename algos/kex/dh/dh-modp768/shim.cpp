// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports keygen/agree for the DH group of RFC 2409 First Oakley Default Group (768-bit MODP) (Botan has no name for it: the group is built from the RFC's p, q, g). Every C++ exception is caught; nothing unwinds into Rust.
// Seeded keygen: Botan's HMAC_DRBG(HMAC(SHA-512)) is initialised with the caller's seed and handed to Botan's
// DH_PrivateKey(rng, group); the exponent choice is Botan's. The agreement RNG (Botan uses it only for blinding) is an
// HMAC_DRBG initialised from the private key and the peer value, so no OS randomness is needed.
#define Botan nextssl_dh_modp768_Botan
#include "botan_all.cpp"

namespace B = nextssl_dh_modp768_Botan;

// RFC 2409 First Oakley Default Group (768-bit MODP): p, q, g copied from the RFC text (q = (p - 1) / 2 for the safe-prime Oakley group).
static B::DL_Group group_() {
    return B::DL_Group(B::BigInt("0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF"),
                       B::BigInt("0x7FFFFFFFFFFFFFFFE487ED5110B4611A62633145C06E0E68948127044533E63A0105DF531D89CD9128A5043CC71A026EF7CA8CD9E69D218D98158536F92F8A1BA7F09AB6B6A8E122F242DABB312F3F637A262174D31D1B107FFFFFFFFFFFFFFF"),
                       B::BigInt("0x2"));
}

extern "C" int nextssl__dh_modp768__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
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

extern "C" int nextssl__dh_modp768__pk_from_sk(const unsigned char *sk, size_t sklen, unsigned char *pk, size_t pklen) {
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

extern "C" int nextssl__dh_modp768__agree(const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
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

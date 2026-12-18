// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports keygen/agree for the DH group of RFC 5114 section 2.1 (1024-bit MODP, 160-bit subgroup) (Botan has no name for it: the group is built from the RFC's p, q, g). Every C++ exception is caught; nothing unwinds into Rust.
// Seeded keygen: Botan's HMAC_DRBG(HMAC(SHA-512)) is initialised with the caller's seed and handed to Botan's
// DH_PrivateKey(rng, group); the exponent choice is Botan's. The agreement RNG (Botan uses it only for blinding) is an
// HMAC_DRBG initialised from the private key and the peer value, so no OS randomness is needed.
#define Botan nextssl_dh_rfc5114_1024_160_Botan
#include "botan_all.cpp"

namespace B = nextssl_dh_rfc5114_1024_160_Botan;

// RFC 5114 section 2.1 (1024-bit MODP, 160-bit subgroup): p, q, g copied from the RFC text (q = (p - 1) / 2 for the safe-prime Oakley group).
static B::DL_Group group_() {
    return B::DL_Group(B::BigInt("0xB10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C69A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C013ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD7098488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708DF1FB2BC2E4A4371"),
                       B::BigInt("0xF518AA8781A8DF278ABA4E7D64B7CB9D49462353"),
                       B::BigInt("0xA4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507FD6406CFF14266D31266FEA1E5C41564B777E690F5504F213160217B4B01B886A5E91547F9E2749F4D7FBD7D3B9A92EE1909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28AD662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24855E6EEB22B3B2E5"));
}

extern "C" int nextssl__dh_rfc5114_1024_160__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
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

extern "C" int nextssl__dh_rfc5114_1024_160__pk_from_sk(const unsigned char *sk, size_t sklen, unsigned char *pk, size_t pklen) {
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

extern "C" int nextssl__dh_rfc5114_1024_160__agree(const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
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

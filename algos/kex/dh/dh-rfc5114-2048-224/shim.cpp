// NextSSL adapter (not upstream code). Verbatim Botan amalgamation (namespace renamed) as one translation unit.
// Exports keygen/agree for the DH group of RFC 5114 section 2.2 (2048-bit MODP, 224-bit subgroup) (Botan has no name for it: the group is built from the RFC's p, q, g). Every C++ exception is caught; nothing unwinds into Rust.
// Seeded keygen: Botan's HMAC_DRBG(HMAC(SHA-512)) is initialised with the caller's seed and handed to Botan's
// DH_PrivateKey(rng, group); the exponent choice is Botan's. The agreement RNG (Botan uses it only for blinding) is an
// HMAC_DRBG initialised from the private key and the peer value, so no OS randomness is needed.
#define Botan nextssl_dh_rfc5114_2048_224_Botan
#include "botan_all.cpp"

namespace B = nextssl_dh_rfc5114_2048_224_Botan;

// RFC 5114 section 2.2 (2048-bit MODP, 224-bit subgroup): p, q, g copied from the RFC text (q = (p - 1) / 2 for the safe-prime Oakley group).
static B::DL_Group group_() {
    return B::DL_Group(B::BigInt("0xAD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1B54B1597B61D0A75E6FA141DF95A56DBAF9A3C407BA1DF15EB3D688A309C180E1DE6B85A1274A0A66D3F8152AD6AC2129037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708B3BF8A317091883681286130BC8985DB1602E714415D9330278273C7DE31EFDC7310F7121FD5A07415987D9ADC0A486DCDF93ACC44328387315D75E198C641A480CD86A1B9E587E8BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763C9B53DCF4BA80A29E3FB73C16B8E75B97EF363E2FFA31F71CF9DE5384E71B81C0AC4DFFE0C10E64F"),
                       B::BigInt("0x801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB"),
                       B::BigInt("0xAC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF74866A08CFE4FFE3A6824A4E10B9A6F0DD921F01A70C4AFAAB739D7700C29F52C57DB17C620A8652BE5E9001A8D66AD7C17669101999024AF4D027275AC1348BB8A762D0521BC98AE247150422EA1ED409939D54DA7460CDB5F6C6B250717CBEF180EB34118E98D119529A45D6F834566E3025E316A330EFBB77A86F0C1AB15B051AE3D428C8F8ACB70A8137150B8EEB10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269EDFE72FE9B6AA4BD7B5A0F1C71CFFF4C19C418E1F6EC017981BC087F2A7065B384B890D3191F2BFA"));
}

extern "C" int nextssl__dh_rfc5114_2048_224__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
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

extern "C" int nextssl__dh_rfc5114_2048_224__pk_from_sk(const unsigned char *sk, size_t sklen, unsigned char *pk, size_t pklen) {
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

extern "C" int nextssl__dh_rfc5114_2048_224__agree(const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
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

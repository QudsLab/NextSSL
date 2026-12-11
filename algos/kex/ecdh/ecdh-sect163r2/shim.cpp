// NextSSL adapter (not upstream code). Crypto++ ECDH over the binary curve sect163r2 (EC2N, ASN1::sect163r2()).
// Owns Crypto++ objects behind an extern "C" surface; every C++ exception is caught, nothing unwinds into Rust.
// Seeded keygen: Crypto++'s HMAC_DRBG<SHA256> instantiated with the caller's seed drives the key generation.
// The namespace is renamed by the build (-DCryptoPP=nextssl_ecdh_sect163r2_CryptoPP).
#include "eccrypto.h"
#include "ec2n.h"
#include "oids.h"
#include "drbg.h"
#include "sha.h"
#include "secblock.h"
#include <cstring>

using namespace CryptoPP;

static ECDH<EC2N>::Domain domain() { return ECDH<EC2N>::Domain(ASN1::sect163r2()); }

extern "C" int nextssl__ecdh_sect163r2__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
                                     unsigned char *pk, size_t pklen) {
    try {
        ECDH<EC2N>::Domain dh = domain();
        if (dh.PrivateKeyLength() != sklen || dh.PublicKeyLength() != pklen || seedlen < 32) return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(seed, seedlen);
        dh.GenerateKeyPair(drbg, sk, pk);
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__ecdh_sect163r2__agree(const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
                                    unsigned char *ss, size_t sslen) {
    try {
        ECDH<EC2N>::Domain dh = domain();
        if (dh.PrivateKeyLength() != sklen || dh.PublicKeyLength() != peerlen || dh.AgreedValueLength() != sslen) return -1;
        // Decode and check the peer point without exceptions first: the decode inside Agree throws on an invalid
        // encoding, and a wasm32 build has no exception support (a throw aborts the module).
        const DL_GroupParameters_EC<EC2N> &gp = dh.GetGroupParameters();
        EC2N::Point q;
        if (!gp.GetCurve().DecodePoint(q, peer, peerlen) || !gp.ValidateElement(3, q, NULLPTR)) return -1;
        if (!dh.Agree(ss, sk, peer, true)) return -1;
        unsigned char acc = 0;
        for (size_t i = 0; i < sslen; i++) acc |= ss[i];
        return acc == 0 ? -1 : 0;
    } catch (...) {
        return -1;
    }
}

// NextSSL adapter (not upstream code). Crypto++ FHMQV over secp256r1 with SHA-256 behind an extern "C" surface; every C++ exception is caught.
// Keys are generated from the caller's seed with Crypto++'s HMAC_DRBG<SHA256>. The namespace is renamed by the build.
#include "eccrypto.h"
#include "ecp.h"
#include "oids.h"
#include "drbg.h"
#include "sha.h"
#include "hex.h"
#include "filters.h"
#include "secblock.h"
#include <cstring>

using namespace CryptoPP;

static ECFHMQV256 make(int role) { return ECFHMQV256(ASN1::secp256r1(), role == 0); }

extern "C" int nextssl__fhmqv_p256_sha256__sizes(size_t *out, int role) {
    try {
        auto d = make(role);
        out[0] = d.StaticPrivateKeyLength() + d.EphemeralPrivateKeyLength();
        out[1] = d.StaticPublicKeyLength() + d.EphemeralPublicKeyLength();
        out[2] = d.AgreedValueLength();
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__fhmqv_p256_sha256__keygen(int role, const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
                                    unsigned char *pk, size_t pklen) {
    try {
        auto d = make(role);
        if (d.StaticPrivateKeyLength() + d.EphemeralPrivateKeyLength() != sklen ||
            d.StaticPublicKeyLength() + d.EphemeralPublicKeyLength() != pklen || seedlen < 32)
            return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(seed, seedlen);
        d.GenerateStaticKeyPair(drbg, sk, pk);
        d.GenerateEphemeralKeyPair(drbg, sk + d.StaticPrivateKeyLength(), pk + d.StaticPublicKeyLength());
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__fhmqv_p256_sha256__agree(int role, const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
                                   unsigned char *ss, size_t sslen) {
    try {
        auto d = make(role);
        if (d.StaticPrivateKeyLength() + d.EphemeralPrivateKeyLength() != sklen ||
            d.StaticPublicKeyLength() + d.EphemeralPublicKeyLength() != peerlen || d.AgreedValueLength() != sslen)
            return -1;
        // Decode and check both peer points without exceptions first: the decode inside Agree throws on an invalid
        // encoding, and a wasm32 build has no exception support (a throw aborts the module).
        const DL_GroupParameters_EC<ECP> &gp = d.GetGroupParameters();
        ECP::Point q;
        const size_t n = d.StaticPublicKeyLength();
        if (!gp.GetCurve().DecodePoint(q, peer, n) || !gp.ValidateElement(3, q, NULLPTR)) return -1;
        if (!gp.GetCurve().DecodePoint(q, peer + n, peerlen - n) || !gp.ValidateElement(3, q, NULLPTR)) return -1;
        // In the server role Agree also decodes our own ephemeral public point, stored after the two private
        // scalars in `sk` (a throw there aborts a wasm32 module: module selftest, CI run 48916929004).
        const size_t ssk = d.StaticPrivateKeyLength();
        if (d.EphemeralPrivateKeyLength() != ssk + n || !gp.GetCurve().DecodePoint(q, sk + 2 * ssk, n)) return -1;
        if (!d.Agree(ss, sk, sk + d.StaticPrivateKeyLength(), peer, peer + d.StaticPublicKeyLength(), true)) return -1;
        return 0;
    } catch (...) {
        return -1;
    }
}

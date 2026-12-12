// NextSSL adapter (not upstream code). Crypto++ MQV over the 1024-bit group of Crypto++'s mqv1024.dat behind an extern "C" surface; every C++ exception is caught.
// Keys are generated from the caller's seed with Crypto++'s HMAC_DRBG<SHA256>. The namespace is renamed by the build.
#include "mqv.h"
#include "gfpcrypt.h"
#include "drbg.h"
#include "sha.h"
#include "hex.h"
#include "filters.h"
#include "secblock.h"
#include <cstring>

using namespace CryptoPP;

static const char *const PARAMS =
    "3082011E028181009A21FC66469293103CEF66960B17880F905C738DB692B7481922FC2D454D14067C6BFC158B93FCC1"
    "B8D128D4D86D893082F8A3592238EE8B693B6245F26F55968D7D13752D6BFBA271E8E36E11482815D887BB9F6B600E82"
    "0E7E2AF2EE6ECDBC1CB35B12A4EF48A8907C090482DE7D49B751BB3A50F78BE29506114BC85D3A6102150C896422EC55"
    "8A74B883BA85E2F10D4A58F28D2B09028180350C4BB19C0A9B224E5E1BACCC1B1952A97628021B4673831C851C3280F0"
    "6D3EFA73DAE27E5D4E4A0499E0B2B9A369649E883A1F260EF250B5CCF3E3C922332B210EEA07D3BF92210BA7A7374A30"
    "DDDE3D1B3D575B77CD36B001EAE4A2A3BFAFF12FCE74F3330B30ACF6DCFF580ECBFB5B00FD5DD2B8EA9DB09C7E1C7100"
    "BD67";

// Crypto++'s MQV Agree decodes three elements (peer static, peer ephemeral, our ephemeral public half of `sk`);
// DecodeElement throws DL_BadElement for a value outside the group, which Agree catches itself. A wasm32 build
// has no exception support, so the throw aborts the process (CI run 48864137168, wasm smoke): the same level-1
// check is made here first, without exceptions.
static bool element_ok(const DL_GroupParameters<Integer> &gp, const unsigned char *enc, size_t n) {
    return gp.ValidateElement(1, Integer(enc, n), NULLPTR);
}

static MQV make(int) {
    StringSource src(PARAMS, true, new HexDecoder);
    return MQV(src);
}

extern "C" int nextssl__mqv_modp1024__sizes(size_t *out, int role) {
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

extern "C" int nextssl__mqv_modp1024__keygen(int role, const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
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

extern "C" int nextssl__mqv_modp1024__agree(int role, const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
                                   unsigned char *ss, size_t sslen) {
    try {
        auto d = make(role);
        if (d.StaticPrivateKeyLength() + d.EphemeralPrivateKeyLength() != sklen ||
            d.StaticPublicKeyLength() + d.EphemeralPublicKeyLength() != peerlen || d.AgreedValueLength() != sslen)
            return -1;
        const DL_GroupParameters<Integer> &gp = d.GetGroupParameters();
        const size_t n = gp.GetEncodedElementSize(true);
        const size_t ssk = d.StaticPrivateKeyLength();
        if (d.StaticPublicKeyLength() != n || d.EphemeralPublicKeyLength() != n || d.EphemeralPrivateKeyLength() != ssk + n ||
            !element_ok(gp, peer, n) || !element_ok(gp, peer + n, n) || !element_ok(gp, sk + 2 * ssk, n))
            return -1;
        if (!d.Agree(ss, sk, sk + ssk, peer, peer + d.StaticPublicKeyLength(), true)) return -1;
        return 0;
    } catch (...) {
        return -1;
    }
}

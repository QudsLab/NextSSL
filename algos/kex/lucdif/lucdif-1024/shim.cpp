// NextSSL adapter (not upstream code). Crypto++ LUC Diffie-Hellman over the 1024-bit parameters of Crypto++'s lucd1024.dat behind an extern "C" surface; every C++ exception is caught.
// Keys are generated from the caller's seed with Crypto++'s HMAC_DRBG<SHA256>. The namespace is renamed by the build.
#include "luc.h"
#include "drbg.h"
#include "sha.h"
#include "hex.h"
#include "filters.h"
#include "secblock.h"
#include <cstring>

using namespace CryptoPP;

static const char *const PARAMS =
    "30818702818100EE9C91E2C1D8B0AB999B3F32B3115A36AA95A36B23CC8507D2340FA21EAAF6F6EB1B900839CD9F8AFB"
    "FC155467F91FD8917DD46EAC55A266B246DFFFEDDDA79D674F77884D34709DB3452C2C1E2578CCC0CCA91C504039C527"
    "62F23F2A391A58B2CAD2DB05666DDF5B9E3C1AC33DB487B770C82B7E7DCDEE4381562FCEE427FD02010A";

// The checks Crypto++'s Agree makes on the peer key (DecodeElement, then AgreeWithStaticPrivateKey with
// validation), done here without exceptions: Agree catches its DL_BadElement itself, but a wasm32 build has no
// exception support and the throw aborts the process (CI run 48864137168, wasm smoke).
template <class E>
static bool subgroup_ok(const DL_GroupParameters<E> &gp, const E &q) {
    if (!gp.ValidateElement(1, q, NULLPTR)) return false;
    if (gp.FastSubgroupCheckAvailable()) return gp.ValidateElement(2, q, NULLPTR);
    return gp.IsIdentity(gp.ExponentiateElement(q, gp.GetSubgroupOrder()));
}

static LUC_DH make(int) {
    StringSource src(PARAMS, true, new HexDecoder);
    return LUC_DH(src);
}

extern "C" int nextssl__lucdif_1024__sizes(size_t *out, int) {
    try {
        auto d = make(0);
        out[0] = d.PrivateKeyLength();
        out[1] = d.PublicKeyLength();
        out[2] = d.AgreedValueLength();
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__lucdif_1024__keygen(int, const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
                                    unsigned char *pk, size_t pklen) {
    try {
        auto d = make(0);
        if (d.PrivateKeyLength() != sklen || d.PublicKeyLength() != pklen || seedlen < 32) return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(seed, seedlen);
        d.GenerateKeyPair(drbg, sk, pk);
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__lucdif_1024__agree(int, const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
                                   unsigned char *ss, size_t sslen) {
    try {
        auto d = make(0);
        if (d.PrivateKeyLength() != sklen || d.PublicKeyLength() != peerlen || d.AgreedValueLength() != sslen) return -1;
        const DL_GroupParameters<Integer> &gp = d.GetGroupParameters();
        if (!subgroup_ok(gp, Integer(peer, peerlen))) return -1;
        if (!d.Agree(ss, sk, peer, true)) return -1;
        return 0;
    } catch (...) {
        return -1;
    }
}

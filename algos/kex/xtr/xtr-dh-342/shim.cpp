// NextSSL adapter (not upstream code). Crypto++ XTR Diffie-Hellman over the parameters of Crypto++'s xtrdh342.dat behind an extern "C" surface; every C++ exception is caught.
// Keys are generated from the caller's seed with Crypto++'s HMAC_DRBG<SHA256>. The namespace is renamed by the build.
#include "xtrcrypt.h"
#include "drbg.h"
#include "sha.h"
#include "hex.h"
#include "filters.h"
#include "secblock.h"
#include <cstring>

using namespace CryptoPP;

static const char *const PARAMS =
    "3081A6022B28E3FED51D3D861D962B0A16A92ACDB380ADAFB478CA555004C3AF387F853F9DE9921C7DCB40098D25C757"
    "021D03094844F135A3A50049A848C3FC02412FCBED6040FB1BDE99A4D93E3B022B13F411960B85F9B031A247E0720468"
    "92B1EE6C95A47242A839F8E24B96B88F37B4BDA2C6D253BC0AAF29F1022B0D2AFE639D324E558B2B312E435E03957769"
    "D745C881D259DDFD2F48F9C08F82ECCFF4E7ADD47C705896D0";

static XTR_DH make(int) {
    StringSource src(PARAMS, true, new HexDecoder);
    return XTR_DH(src);
}

extern "C" int nextssl__xtr_dh_342__sizes(size_t *out, int) {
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

extern "C" int nextssl__xtr_dh_342__keygen(int, const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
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

extern "C" int nextssl__xtr_dh_342__agree(int, const unsigned char *sk, size_t sklen, const unsigned char *peer, size_t peerlen,
                                   unsigned char *ss, size_t sslen) {
    try {
        auto d = make(0);
        if (d.PrivateKeyLength() != sklen || d.PublicKeyLength() != peerlen || d.AgreedValueLength() != sslen) return -1;
        if (!d.Agree(ss, sk, peer, true)) return -1;
        return 0;
    } catch (...) {
        return -1;
    }
}

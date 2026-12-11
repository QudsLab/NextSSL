// NextSSL adapter (not upstream code). Crypto++ LUCSS<PKCS1v15, SHA256>: keys are the LUC DER sequences of LUCFunction::DEREncode
// (n, e) and InvertibleLUCFunction::DEREncode (version, n, e, p, q, u); LUC keys do not support Crypto++ Save/Load.
// Every C++ exception is caught; nothing unwinds into Rust. All randomness: Crypto++'s HMAC_DRBG<SHA256> seeded with
// caller-supplied bytes. The namespace is renamed by the build (-DCryptoPP=nextssl_luc_pkcs1v15_2048_sha256_CryptoPP).
#include "luc.h"
#include "pkcspad.h"
#include "drbg.h"
#include "sha.h"
#include "queue.h"
#include "filters.h"
#include "secblock.h"

using namespace CryptoPP;

// NextSSL (not upstream): BER decoding throws on malformed input, and a wasm32 build has no exception support (a
// throw aborts the module). A key must be one DER SEQUENCE spanning the whole buffer, with well-formed definite
// lengths in every constructed element, before Crypto++ decodes it.
static bool der_walk(const unsigned char *p, size_t n, int depth) {
    if (depth > 16) return false;
    while (n > 0) {
        if (n < 2 || (p[0] & 0x1f) == 0x1f) return false;
        size_t len = p[1], hdr = 2;
        if (len & 0x80) {
            const size_t k = len & 0x7f;
            if (k == 0 || k > 4 || n < 2 + k) return false;
            len = 0;
            for (size_t i = 0; i < k; i++) len = (len << 8) | p[2 + i];
            hdr += k;
        }
        if (len > n - hdr) return false;
        if ((p[0] & 0x20) && !der_walk(p + hdr, len, depth + 1)) return false;
        p += hdr + len;
        n -= hdr + len;
    }
    return true;
}
static bool der_ok(const unsigned char *p, size_t n) {
    if (n < 2 || p[0] != 0x30 || !der_walk(p, n, 0)) return false;
    size_t len = p[1], hdr = 2;
    if (len & 0x80) {
        const size_t k = len & 0x7f;
        len = 0;
        for (size_t i = 0; i < k; i++) len = (len << 8) | p[2 + i];
        hdr += k;
    }
    return hdr + len == n;
}
typedef LUCSS<PKCS1v15, SHA256> S;

static int put_out(ByteQueue &q, unsigned char *out, size_t cap, size_t *len) {
    lword n = q.CurrentSize();
    if (n > cap) return -1;
    q.Get(out, (size_t)n);
    *len = (size_t)n;
    return 0;
}

extern "C" int nextssl__luc_pkcs1v15_2048_sha256__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t skcap, size_t *sklen,
                                     unsigned char *pk, size_t pkcap, size_t *pklen) {
    try {
        if (seedlen < 32) return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(seed, seedlen);
        S::PrivateKey priv;
        priv.GenerateRandomWithKeySize(drbg, 2048);
        S::PublicKey pub;
        pub.AssignFrom(priv);
        ByteQueue a, b;
        priv.DEREncode(a);
        pub.DEREncode(b);
        if (put_out(a, sk, skcap, sklen) != 0) return -1;
        return put_out(b, pk, pkcap, pklen);
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__luc_pkcs1v15_2048_sha256__sign(const unsigned char *sk, size_t sklen, const unsigned char *msg, size_t msglen,
                                   const unsigned char *ent, size_t entlen, unsigned char *sig, size_t sigcap, size_t *siglen) {
    try {
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(ent, entlen);
        S::PrivateKey priv;
        if (!der_ok(sk, sklen)) return -1;
        ArraySource src(sk, sklen, true);
        priv.BERDecode(src);
        if (src.MaxRetrievable() != 0) return -1;
        if (!priv.Validate(drbg, 2)) return -1;
        S::Signer s(priv);
        if (s.MaxSignatureLength() > sigcap) return -1;
        *siglen = s.SignMessage(drbg, msg, msglen, sig);
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__luc_pkcs1v15_2048_sha256__verify(const unsigned char *pk, size_t pklen, const unsigned char *msg, size_t msglen,
                                     const unsigned char *sig, size_t siglen) {
    try {
        S::PublicKey pub;
        if (!der_ok(pk, pklen)) return -1;
        ArraySource src(pk, pklen, true);
        pub.BERDecode(src);
        if (src.MaxRetrievable() != 0) return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(pk, pklen < 32 ? 32 : pklen);
        if (!pub.Validate(drbg, 2)) return -1;
        S::Verifier v(pub);
        if (siglen > v.MaxSignatureLength()) return 0;
        return v.VerifyMessage(msg, msglen, sig, siglen) ? 1 : 0;
    } catch (...) {
        return -1;
    }
}

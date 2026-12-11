// NextSSL adapter (not upstream code). Crypto++ ECIES<ECP, SHA256>: keys are Crypto++'s DER encodings (PKCS#8 / X.509 SPKI).
// Every C++ exception is caught; nothing unwinds into Rust. All randomness: Crypto++'s HMAC_DRBG<SHA256> seeded with
// caller-supplied bytes. The namespace is renamed by the build (-DCryptoPP=nextssl_ecies_p256_sha256_cryptopp_CryptoPP).
#include "eccrypto.h"
#include "oids.h"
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

// NextSSL (not upstream): the checks Decrypt makes on the ciphertext's group element (DecodeElement, then
// AgreeWithStaticPrivateKey), done here without exceptions; a wasm32 build has no exception support.
template <class E>
static bool subgroup_ok(const DL_GroupParameters<E> &gp, const E &q) {
    if (!gp.ValidateElement(1, q, NULLPTR)) return false;
    if (gp.FastSubgroupCheckAvailable()) return gp.ValidateElement(2, q, NULLPTR);
    return gp.IsIdentity(gp.ExponentiateElement(q, gp.GetSubgroupOrder()));
}
typedef ECIES<ECP, SHA256> S;

static int put_out(ByteQueue &q, unsigned char *out, size_t cap, size_t *len) {
    lword n = q.CurrentSize();
    if (n > cap) return -1;
    q.Get(out, (size_t)n);
    *len = (size_t)n;
    return 0;
}

extern "C" int nextssl__ecies_p256_sha256_cryptopp__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t skcap, size_t *sklen,
                                     unsigned char *pk, size_t pkcap, size_t *pklen) {
    try {
        if (seedlen < 32) return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(seed, seedlen);
        S::PrivateKey priv;
        priv.Initialize(drbg, ASN1::secp256r1());
        S::PublicKey pub;
        pub.AssignFrom(priv);
        ByteQueue a, b;
        priv.Save(a);
        pub.Save(b);
        if (put_out(a, sk, skcap, sklen) != 0) return -1;
        return put_out(b, pk, pkcap, pklen);
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__ecies_p256_sha256_cryptopp__encrypt(const unsigned char *pk, size_t pklen, const unsigned char *pt, size_t ptlen,
                                      const unsigned char *ent, size_t entlen, unsigned char *ct, size_t ctcap, size_t *ctlen) {
    try {
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(ent, entlen);
        S::PublicKey pub;
        if (!der_ok(pk, pklen)) return -1;
        ArraySource src(pk, pklen, true);
        pub.Load(src);
        if (!pub.Validate(drbg, 2)) return -1;
        S::Encryptor e(pub);
        size_t mx = e.FixedMaxPlaintextLength();
        if (mx != 0 && ptlen > mx) return -1;
        size_t n = e.CiphertextLength(ptlen);
        if (n == 0 || n > ctcap) return -1;
        e.Encrypt(drbg, pt, ptlen, ct);
        *ctlen = n;
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__ecies_p256_sha256_cryptopp__decrypt(const unsigned char *sk, size_t sklen, const unsigned char *ct, size_t ctlen,
                                      unsigned char *pt, size_t ptcap, size_t *ptlen) {
    try {
        S::PrivateKey priv;
        if (!der_ok(sk, sklen)) return -1;
        ArraySource src(sk, sklen, true);
        priv.Load(src);
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(sk, sklen < 32 ? 32 : sklen);
        S::Decryptor d(priv);
        size_t mx = d.MaxPlaintextLength(ctlen);
        if (mx == 0 || mx > ptcap) return -1;
        {
            const DL_GroupParameters_EC<ECP> &gp = priv.GetGroupParameters();
            const size_t n = gp.GetEncodedElementSize(true);
            ECP::Point q;
            if (ctlen < n || !gp.GetCurve().DecodePoint(q, ct, n) || !subgroup_ok<ECP::Point>(gp, q)) return -1;
        }
        DecodingResult r = d.Decrypt(drbg, ct, ctlen, pt);
        if (!r.isValidCoding) return -1;
        *ptlen = r.messageLength;
        return 0;
    } catch (...) {
        return -1;
    }
}

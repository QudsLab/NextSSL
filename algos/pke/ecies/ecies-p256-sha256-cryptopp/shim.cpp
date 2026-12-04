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
        ArraySource src(sk, sklen, true);
        priv.Load(src);
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(sk, sklen < 32 ? 32 : sklen);
        S::Decryptor d(priv);
        size_t mx = d.MaxPlaintextLength(ctlen);
        if (mx == 0 || mx > ptcap) return -1;
        DecodingResult r = d.Decrypt(drbg, ct, ctlen, pt);
        if (!r.isValidCoding) return -1;
        *ptlen = r.messageLength;
        return 0;
    } catch (...) {
        return -1;
    }
}

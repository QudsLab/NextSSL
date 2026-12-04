// NextSSL adapter (not upstream code). Crypto++ DSA_RFC6979<SHA256>: keys are Crypto++'s DER encodings (PKCS#8 / X.509 SPKI).
// Every C++ exception is caught; nothing unwinds into Rust. All randomness: Crypto++'s HMAC_DRBG<SHA256> seeded with
// caller-supplied bytes. The namespace is renamed by the build (-DCryptoPP=nextssl_dsa_rfc6979_2048_256_sha256_CryptoPP).
#include "gfpcrypt.h"
#include "drbg.h"
#include "sha.h"
#include "queue.h"
#include "filters.h"
#include "secblock.h"

using namespace CryptoPP;
typedef DSA_RFC6979<SHA256> S;

static int put_out(ByteQueue &q, unsigned char *out, size_t cap, size_t *len) {
    lword n = q.CurrentSize();
    if (n > cap) return -1;
    q.Get(out, (size_t)n);
    *len = (size_t)n;
    return 0;
}

extern "C" int nextssl__dsa_rfc6979_2048_256_sha256__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t skcap, size_t *sklen,
                                     unsigned char *pk, size_t pkcap, size_t *pklen) {
    try {
        if (seedlen < 32) return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(seed, seedlen);
        S::PrivateKey priv;
        priv.GenerateRandomWithKeySize(drbg, 2048);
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

extern "C" int nextssl__dsa_rfc6979_2048_256_sha256__sign(const unsigned char *sk, size_t sklen, const unsigned char *msg, size_t msglen,
                                   const unsigned char *ent, size_t entlen, unsigned char *sig, size_t sigcap, size_t *siglen) {
    try {
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(ent, entlen);
        S::PrivateKey priv;
        ArraySource src(sk, sklen, true);
        priv.Load(src);
        if (!priv.Validate(drbg, 2)) return -1;
        S::Signer s(priv);
        if (s.MaxSignatureLength() > sigcap) return -1;
        *siglen = s.SignMessage(drbg, msg, msglen, sig);
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__dsa_rfc6979_2048_256_sha256__verify(const unsigned char *pk, size_t pklen, const unsigned char *msg, size_t msglen,
                                     const unsigned char *sig, size_t siglen) {
    try {
        S::PublicKey pub;
        ArraySource src(pk, pklen, true);
        pub.Load(src);
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(pk, pklen < 32 ? 32 : pklen);
        if (!pub.Validate(drbg, 2)) return -1;
        S::Verifier v(pub);
        if (siglen > v.MaxSignatureLength()) return 0;
        return v.VerifyMessage(msg, msglen, sig, siglen) ? 1 : 0;
    } catch (...) {
        return -1;
    }
}

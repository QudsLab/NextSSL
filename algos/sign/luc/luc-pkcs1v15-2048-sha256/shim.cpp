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

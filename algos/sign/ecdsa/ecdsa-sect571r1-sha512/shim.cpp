// NextSSL adapter (not upstream code). Crypto++ ECDSA<EC2N, SHA512> over ASN1::sect571r1(). Signatures are r || s (P1363).
// Every C++ exception is caught; nothing unwinds into Rust. Keygen and the nonce use Crypto++'s HMAC_DRBG<SHA256> seeded
// with caller-supplied bytes. The namespace is renamed by the build (-DCryptoPP=nextssl_ecdsa_sect571r1_sha512_CryptoPP).
#include "eccrypto.h"
#include "ec2n.h"
#include "ecp.h"
#include "oids.h"
#include "drbg.h"
#include "sha.h"
#include "secblock.h"

using namespace CryptoPP;
typedef ECDSA<EC2N, SHA512> S;

extern "C" int nextssl__ecdsa_sect571r1_sha512__keygen(const unsigned char *seed, size_t seedlen, unsigned char *sk, size_t sklen,
                                     unsigned char *pk, size_t pklen) {
    try {
        if (seedlen < 32) return -1;
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(seed, seedlen);
        S::PrivateKey priv;
        priv.Initialize(drbg, ASN1::sect571r1());
        const DL_GroupParameters_EC<EC2N> &g = priv.GetGroupParameters();
        if (g.GetSubgroupOrder().ByteCount() > sklen || g.GetEncodedElementSize(true) != pklen) return -1;
        priv.GetPrivateExponent().Encode(sk, sklen);
        S::PublicKey pub;
        priv.MakePublicKey(pub);
        g.EncodeElement(true, pub.GetPublicElement(), pk);
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__ecdsa_sect571r1_sha512__sign(const unsigned char *sk, size_t sklen, const unsigned char *msg, size_t msglen,
                                   const unsigned char *ent, size_t entlen, unsigned char *sig, size_t siglen) {
    try {
        S::PrivateKey priv;
        priv.Initialize(ASN1::sect571r1(), Integer(sk, sklen));
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(ent, entlen);
        if (!priv.Validate(drbg, 3)) return -1;
        S::Signer signer(priv);
        if (signer.MaxSignatureLength() != siglen) return -1;
        size_t n = signer.SignMessage(drbg, msg, msglen, sig);
        return n == siglen ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__ecdsa_sect571r1_sha512__verify(const unsigned char *pk, size_t pklen, const unsigned char *msg, size_t msglen,
                                     const unsigned char *sig, size_t siglen) {
    try {
        S::PublicKey pub;
        pub.AccessGroupParameters().Initialize(ASN1::sect571r1());
        const DL_GroupParameters_EC<EC2N> &g = pub.GetGroupParameters();
        if (g.GetEncodedElementSize(true) != pklen) return -1;
        pub.SetPublicElement(g.DecodeElement(pk, true));
        HMAC_DRBG<SHA256, 128 / 8, 440 / 8> drbg(pk, pklen);
        if (!pub.Validate(drbg, 3)) return -1;
        S::Verifier v(pub);
        if (v.SignatureLength() != siglen) return -1;
        return v.VerifyMessage(msg, msglen, sig, siglen) ? 1 : 0;
    } catch (...) {
        return -1;
    }
}

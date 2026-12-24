//! GOST R 34.10-94 signature with the CryptoPro-A parameters (1024-bit p, 256-bit q) and GOST R 34.11-94. The scheme
//! steps follow bcgit/bc-java commit f6f530b18826, crypto/signers/GOST3410Signer.java; the big-number or group
//! arithmetic is the crate named in algo.toml. The signature is r || s and the numbers are big-endian. Broken by modern
//! standards: 1024-bit discrete logarithms. Not constant time.

use gost94::{Digest, Gost94CryptoPro};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use num_bigint_dig::BigUint;

const PK: Len = Len::fixed(128);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(64);
const CTX: Len = Len::fixed(0);
/// p, q and a of id-GostR3410-94-CryptoPro-A-ParamSet.
const P: [u8; 128] = [
    0xB4, 0xE2, 0x5E, 0xFB, 0x01, 0x8E, 0x3C, 0x8B, 0x87, 0x50, 0x5E, 0x2A, 0x67, 0x55, 0x3C, 0x5E,
    0xDC, 0x56, 0xC2, 0x91, 0x4B, 0x7E, 0x4F, 0x89, 0xD2, 0x3F, 0x03, 0xF0, 0x33, 0x77, 0xE7, 0x0A,
    0x29, 0x03, 0x48, 0x9D, 0xD6, 0x0E, 0x78, 0x41, 0x8D, 0x3D, 0x85, 0x1E, 0xDB, 0x53, 0x17, 0xC4,
    0x87, 0x1E, 0x40, 0xB0, 0x42, 0x28, 0xC3, 0xB7, 0x90, 0x29, 0x63, 0xC4, 0xB7, 0xD8, 0x5D, 0x52,
    0xB9, 0xAA, 0x88, 0xF2, 0xAF, 0xDB, 0xEB, 0x28, 0xDA, 0x88, 0x69, 0xD6, 0xDF, 0x84, 0x6A, 0x1D,
    0x98, 0x92, 0x4E, 0x92, 0x55, 0x61, 0xBD, 0x69, 0x30, 0x0B, 0x9D, 0xDD, 0x05, 0xD2, 0x47, 0xB5,
    0x92, 0x2D, 0x96, 0x7C, 0xBB, 0x02, 0x67, 0x18, 0x81, 0xC5, 0x7D, 0x10, 0xE5, 0xEF, 0x72, 0xD3,
    0xE6, 0xDA, 0xD4, 0x22, 0x3D, 0xC8, 0x2A, 0xA1, 0xF7, 0xD0, 0x29, 0x46, 0x51, 0xA4, 0x80, 0xDF,
];
const Q: [u8; 32] = [
    0x97, 0x24, 0x32, 0xA4, 0x37, 0x17, 0x8B, 0x30, 0xBD, 0x96, 0x19, 0x5B, 0x77, 0x37, 0x89, 0xAB,
    0x2F, 0xFF, 0x15, 0x59, 0x4B, 0x17, 0x6D, 0xD1, 0x75, 0xB6, 0x32, 0x56, 0xEE, 0x5A, 0xF2, 0xCF,
];
const A: [u8; 128] = [
    0x8F, 0xD3, 0x67, 0x31, 0x23, 0x76, 0x54, 0xBB, 0xE4, 0x1F, 0x5F, 0x1F, 0x84, 0x53, 0xE7, 0x1C,
    0xA4, 0x14, 0xFF, 0xC2, 0x2C, 0x25, 0xD9, 0x15, 0x30, 0x9E, 0x5D, 0x2E, 0x62, 0xA2, 0xA2, 0x6C,
    0x71, 0x11, 0xF3, 0xFC, 0x79, 0x56, 0x8D, 0xAF, 0xA0, 0x28, 0x04, 0x2F, 0xE1, 0xA5, 0x2A, 0x04,
    0x89, 0x80, 0x5C, 0x0D, 0xE9, 0xA1, 0xA4, 0x69, 0xC8, 0x44, 0xC7, 0xCA, 0xBB, 0xEE, 0x62, 0x5C,
    0x30, 0x78, 0x88, 0x8C, 0x1D, 0x85, 0xEE, 0xA8, 0x83, 0xF1, 0xAD, 0x5B, 0xC4, 0xE6, 0x77, 0x6E,
    0x8E, 0x1A, 0x07, 0x50, 0x91, 0x2D, 0xF6, 0x4F, 0x79, 0x95, 0x64, 0x99, 0xF1, 0xE1, 0x82, 0x47,
    0x5B, 0x0B, 0x60, 0xE2, 0x63, 0x2A, 0xDC, 0xD8, 0xCF, 0x94, 0xE9, 0xC5, 0x4F, 0xD1, 0xF3, 0xB1,
    0x09, 0xD8, 0x1F, 0x00, 0xBF, 0x2A, 0xB8, 0xCB, 0x86, 0x2A, 0xDF, 0x7D, 0x40, 0xB9, 0x36, 0x9A,
];

struct Domain {
    p: BigUint,
    q: BigUint,
    a: BigUint,
}

fn domain() -> Domain {
    Domain {
        p: BigUint::from_bytes_be(&P),
        q: BigUint::from_bytes_be(&Q),
        a: BigUint::from_bytes_be(&A),
    }
}

/// The digest as a number: little-endian, reduced, 0 becomes 1.
fn number(digest: &[u8], q: &BigUint) -> BigUint {
    let m = BigUint::from_bytes_le(digest) % q;
    if m.bits() == 0 {
        BigUint::from(1u8)
    } else {
        m
    }
}

/// `r` and `s`; `r` or `s` 0 means another `k` is needed.
fn sign_digest(d: &Domain, x: &BigUint, k: &BigUint, digest: &[u8]) -> (BigUint, BigUint) {
    let r = d.a.modpow(k, &d.p) % &d.q;
    let s = (x * &r + k * number(digest, &d.q)) % &d.q;
    (r, s)
}

fn verify_digest(d: &Domain, y: &BigUint, digest: &[u8], r: &BigUint, s: &BigUint) -> bool {
    let q = &d.q;
    if r.bits() == 0 || s.bits() == 0 || r >= q || s >= q {
        return false;
    }
    let v = number(digest, q).modpow(&(q - 2u8), q);
    let u = d.a.modpow(&(s * &v % q), &d.p) * y.modpow(&((q - r) * v % q), &d.p) % &d.p % q;
    u == *r
}

/// A uniform number in `1..m`, by rejection.
fn below(rng: &mut dyn EntropySource, m: &BigUint) -> Result<BigUint> {
    let bits = m.bits();
    let mut b = Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
    for _ in 0..1000 {
        rng.fill(&mut b)?;
        if bits % 8 != 0 {
            b[0] &= (1 << (bits % 8)) - 1;
        }
        let v = BigUint::from_bytes_be(&b);
        if v.bits() != 0 && &v < m {
            return Ok(v);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable number",
    ))
}
/// Big-endian numbers of `w` bytes each, concatenated.
fn join(v: &[&BigUint], w: usize) -> Zeroizing<Vec<u8>> {
    let mut o = Zeroizing::new(Vec::with_capacity(v.len() * w));
    for x in v {
        let b = Zeroizing::new(x.to_bytes_be());
        let end = o.len() + w - b.len();
        o.resize(end, 0);
        o.extend_from_slice(&b);
    }
    o
}
/// Inverse of `join`: exactly `n` numbers of `w` bytes.
fn nums(what: &'static str, b: &[u8], w: usize, n: usize) -> Result<Vec<BigUint>> {
    Len::fixed(n * w).check(what, b.len())?;
    Ok(b.chunks(w).map(BigUint::from_bytes_be).collect())
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let d = domain();
    let x = below(rng, &d.q)?;
    let y = d.a.modpow(&x, &d.p);
    Ok((join(&[&y], P.len()).to_vec(), join(&[&x], Q.len())))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let d = domain();
    let x = BigUint::from_bytes_be(sk);
    if x.bits() == 0 || x >= d.q {
        return Err(Error::InvalidInput("the private key is not in 1..q"));
    }
    let digest = Gost94CryptoPro::digest(msg);
    for _ in 0..100 {
        let k = below(rng, &d.q)?;
        let (r, s) = sign_digest(&d, &x, &k, &digest);
        if r.bits() != 0 && s.bits() != 0 {
            return Ok(join(&[&r, &s], Q.len()).to_vec());
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable number",
    ))
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let d = domain();
    let y = BigUint::from_bytes_be(pk);
    if y >= d.p || y.bits() < 2 || y.modpow(&d.q, &d.p) != BigUint::from(1u8) {
        return Err(Error::InvalidInput("the public key is not in the group"));
    }
    let v = nums("sig", sig, Q.len(), 2)?;
    Ok(verify_digest(
        &d,
        &y,
        &Gost94CryptoPro::digest(msg),
        &v[0],
        &v[1],
    ))
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            sig: Some(SIG),
            seed: Some(Len::fixed(0)),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk, sk) = generate(rng)?;
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk, SK)?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        SK.check("sk", sk.len())?;
        CTX.check("ctx", ctx.len())?;
        Signature::from_vec(sign(sk.as_bytes(), msg, rng)?, SIG)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        PK.check("pk", pk.len())?;
        SIG.check("sig", sig.len())?;
        CTX.check("ctx", ctx.len())?;
        verify(pk.as_bytes(), msg, sig.as_bytes())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A deterministic stream of any length (test only).
    struct Stream(u64);
    impl EntropySource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for o in out {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *o = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let (pk, msg) = (unhex(&v["pk_hex"]), unhex(&v["msg_hex"]));
            assert!(
                verify(&pk, &msg, &unhex(&v["sig_hex"])).unwrap(),
                "{}",
                v["id"]
            );
            let sig = sign(&unhex(&v["sk_hex"]), &msg, &mut Stream(4)).unwrap();
            assert!(verify(&pk, &msg, &sig).unwrap(), "{}", v["id"]);
        }
    }

    #[test]
    fn round_trip() {
        let (pk, sk) = S.keygen(&mut Stream(5)).unwrap();
        let mut sig = S
            .sign(&sk, b"message", &[], &mut Stream(6))
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(verify(pk.as_bytes(), b"message", &sig).unwrap());
        assert!(!verify(pk.as_bytes(), b"massage", &sig).unwrap());
        for i in [0, sig.len() / 2, sig.len() - 1] {
            sig[i] ^= 1;
            assert!(
                !verify(pk.as_bytes(), b"message", &sig).unwrap_or(false),
                "byte {i}"
            );
            sig[i] ^= 1;
        }
    }

    /// GOST3410-TEST1-512 of bc-java: the example of the standard, which gives the digest and k.
    #[test]
    fn published() {
        let n = |s: &str| BigUint::parse_bytes(s.as_bytes(), 16).unwrap();
        let p = n("ee8172ae8996608fb69359b89eb82a69854510e2977a4d63bc97322ce5dc3386ea0a12b343e9190f23177539845839786bb0c345d165976ef2195ec9b1c379e3");
        let q = n("98915e7ec8265edfcda31e88f24809ddb064bdc7285dd50d7289f0ac6f49dd2d");
        let a = BigUint::from(2u8).modpow(&((&p - 1u8) / &q), &p);
        let d = Domain { p, q, a };
        let x = n("3036314538303830343630454235324435324234314132373832433138443046");
        let k = n("90f3a564439242f5186ebb224c8e223811b7105c64e4f5390807e6362df4c72a");
        let digest = b"0BE16AE4BCA7E36C9174E41D6BE2AE45";
        let (r, s) = sign_digest(&d, &x, &k, digest);
        assert_eq!(
            r,
            n("3e5f895e276d81d2d52c0763270a458157b784c57abdbd807bc44fd43a32ac06")
        );
        assert_eq!(
            s,
            n("3f0dd5d4400d47c08e4ce505ff7434b6dbf729592e37c74856dab85115a60955")
        );
        assert!(verify_digest(&d, &d.a.modpow(&x, &d.p), digest, &r, &s));
        assert!(!verify_digest(
            &d,
            &d.a.modpow(&x, &d.p),
            &digest[1..],
            &r,
            &s
        ));
    }
}

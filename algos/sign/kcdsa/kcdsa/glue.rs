//! KCDSA (Korean Certificate-based Digital Signature Algorithm), 2048-bit p, 256-bit q, SHA-256. The scheme steps
//! follow RyuaNerin/go-krypto commit e2f264f3314f, internal/kcdsa/sign_verify.go; the big-number or group arithmetic is
//! the crate named in algo.toml. Keys carry their domain parameters, which are checked for size and order; new keys use
//! the parameters of the KISA vectors. Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use num_bigint_dig::{BigUint, ModInverse};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(800);
const SK: Len = Len::fixed(832);
const SIG: Len = Len::fixed(64);
const CTX: Len = Len::fixed(0);
/// Default domain parameters: P, Q and G of the KISA validation vectors.
const P: [u8; 256] = [
    0xD8, 0x37, 0xAD, 0x8C, 0xB8, 0x41, 0xC9, 0xB7, 0x63, 0x2F, 0xA9, 0x1C, 0x15, 0x7B, 0xA7, 0x23,
    0xAD, 0xCD, 0xFD, 0xFC, 0x97, 0xED, 0x24, 0xED, 0xA2, 0xFE, 0xFC, 0x7C, 0xB5, 0x0A, 0x84, 0xA8,
    0x85, 0x62, 0x8D, 0x85, 0x1B, 0xDC, 0x22, 0x25, 0xAD, 0xF6, 0xCB, 0x17, 0x9C, 0xFC, 0xBC, 0x3E,
    0x28, 0xCE, 0xEE, 0x45, 0x31, 0xC1, 0xFE, 0xFC, 0xD0, 0x6E, 0x49, 0x08, 0xAB, 0x74, 0x29, 0x29,
    0x84, 0x92, 0xC7, 0x4D, 0x6F, 0xE3, 0xB7, 0xBF, 0xD5, 0x62, 0x06, 0x48, 0x7A, 0x4C, 0x4F, 0x24,
    0x97, 0xB1, 0x17, 0x5C, 0x30, 0xF7, 0xC5, 0xF3, 0xEC, 0x33, 0x3F, 0x4D, 0x1C, 0xF0, 0x7E, 0x1A,
    0xE0, 0x9D, 0xE5, 0x90, 0x32, 0x10, 0x35, 0x02, 0x55, 0x62, 0x70, 0x80, 0x60, 0xDE, 0xBC, 0xAA,
    0x54, 0x3C, 0xFC, 0x8E, 0x39, 0x37, 0x64, 0x3F, 0x15, 0x6C, 0x44, 0x8E, 0xBB, 0x7C, 0xC7, 0x10,
    0xB5, 0xC5, 0xDE, 0x21, 0x67, 0x52, 0xDC, 0xFA, 0xEC, 0x0B, 0x5C, 0x34, 0x2F, 0xA4, 0x2A, 0x8B,
    0x6B, 0xE0, 0xE1, 0x0E, 0x3F, 0xB4, 0x9D, 0x75, 0x8A, 0x76, 0xF2, 0xCA, 0xCA, 0x6A, 0x19, 0xF9,
    0xB5, 0x06, 0xBC, 0x6B, 0xD7, 0xC7, 0xC9, 0x2C, 0x5A, 0xFB, 0x37, 0xA3, 0xF9, 0x17, 0xC3, 0x3A,
    0xD5, 0x92, 0x8F, 0x99, 0x1D, 0xE4, 0xC8, 0xBF, 0x88, 0x78, 0x3F, 0x15, 0x07, 0xA8, 0x04, 0x95,
    0x98, 0x40, 0x19, 0xE9, 0xAB, 0xE3, 0xFE, 0x25, 0x5C, 0x6B, 0xFF, 0x7E, 0xC8, 0x95, 0x74, 0x0B,
    0xE1, 0x87, 0xE3, 0xCB, 0x06, 0xBD, 0xF2, 0x9B, 0xE3, 0xB4, 0x11, 0x41, 0xD6, 0xA2, 0xBF, 0x76,
    0x38, 0xF1, 0x7D, 0x04, 0x9E, 0x18, 0x5C, 0x85, 0x2F, 0xBB, 0xE3, 0x58, 0x91, 0x3C, 0xBF, 0xB2,
    0xED, 0xDF, 0x2E, 0x91, 0xF0, 0x69, 0xB2, 0xD5, 0xC4, 0x90, 0x8A, 0x39, 0x0A, 0x3A, 0x5B, 0x5B,
];
const Q: [u8; 32] = [
    0xC2, 0xFB, 0xF4, 0xF7, 0x4B, 0x42, 0x17, 0xA5, 0xA6, 0xBD, 0xEC, 0x4B, 0x44, 0x85, 0xD5, 0xD1,
    0xF3, 0x19, 0x76, 0xBC, 0xBE, 0x72, 0x6B, 0xB2, 0xC2, 0x76, 0x80, 0x0D, 0x08, 0x3B, 0xD3, 0x41,
];
const G: [u8; 256] = [
    0x90, 0xAE, 0x27, 0x20, 0xDA, 0x48, 0xAB, 0x2B, 0x9C, 0x30, 0xEC, 0x6D, 0x05, 0xC3, 0xEB, 0xDA,
    0x7B, 0x04, 0x4A, 0xA3, 0xFB, 0xD5, 0xBB, 0x1C, 0x75, 0x0C, 0x24, 0x6C, 0xF5, 0x41, 0x25, 0xF4,
    0x9E, 0xBF, 0x4A, 0x45, 0xB3, 0xA5, 0x04, 0x93, 0xF7, 0x6C, 0x9A, 0x94, 0xDC, 0x7F, 0x8B, 0xCC,
    0xBC, 0x37, 0xB0, 0x03, 0xAD, 0x91, 0x4B, 0x5F, 0x5B, 0xB5, 0x14, 0x28, 0x93, 0x7F, 0xC1, 0x16,
    0xED, 0xFA, 0xE6, 0x64, 0x16, 0x41, 0xF5, 0x4E, 0x96, 0xF8, 0xDE, 0x00, 0x27, 0xCA, 0x58, 0x08,
    0x21, 0xC5, 0x61, 0x2F, 0x93, 0x8D, 0x8A, 0x8A, 0x99, 0xD2, 0xE8, 0xD9, 0xC8, 0xF5, 0xB2, 0x26,
    0x3C, 0x40, 0x76, 0xD9, 0xE0, 0xE6, 0x64, 0xD7, 0x51, 0xF4, 0x9E, 0x0F, 0x3F, 0xBE, 0xF8, 0x89,
    0x02, 0x9C, 0x04, 0x48, 0xE1, 0xDD, 0x1F, 0x1A, 0x99, 0xFC, 0xC4, 0x05, 0x15, 0x94, 0xF3, 0x85,
    0xEF, 0xAC, 0x48, 0x0A, 0xD6, 0x6D, 0xDB, 0x92, 0x0C, 0x30, 0x69, 0xF8, 0x1F, 0x24, 0xF1, 0x19,
    0x1F, 0x0E, 0x25, 0x6D, 0xC9, 0xA3, 0x09, 0x5A, 0xCA, 0x55, 0x08, 0x1A, 0x1C, 0xA1, 0xF9, 0xB3,
    0xD6, 0x65, 0x4B, 0x83, 0xCF, 0xCD, 0xEF, 0xE8, 0x3A, 0xE1, 0x6D, 0x9E, 0x55, 0x62, 0x90, 0x0F,
    0x93, 0x3F, 0x42, 0x58, 0xB1, 0xD4, 0x8E, 0xFE, 0x5E, 0x7C, 0xA7, 0x7A, 0x05, 0x50, 0x00, 0x3B,
    0x86, 0xD9, 0x02, 0x3C, 0x64, 0x1F, 0x9A, 0x80, 0xB9, 0x7C, 0xD3, 0x4C, 0x8F, 0x9C, 0xF3, 0xC2,
    0xA3, 0x50, 0xA2, 0x7A, 0x74, 0xE7, 0xF4, 0x38, 0x16, 0x6C, 0x5D, 0xCB, 0x1C, 0x18, 0x4E, 0x00,
    0x5C, 0x03, 0xE9, 0x7E, 0xBD, 0x24, 0x94, 0xA1, 0xF8, 0x49, 0xCD, 0x2A, 0x2B, 0x05, 0xAE, 0x9D,
    0x3B, 0x79, 0x32, 0x85, 0xE9, 0xB5, 0x6A, 0xAB, 0x7F, 0xB3, 0x05, 0xFB, 0xD1, 0xF6, 0xF0, 0x9A,
];

/// Public key: P (256), Q (32), G (256), Y (256); the private key appends X (32).
struct Key {
    p: BigUint,
    q: BigUint,
    g: BigUint,
    y: BigUint,
}

fn key(b: &[u8]) -> Result<Key> {
    let n = |a: usize, z: usize| BigUint::from_bytes_be(&b[a..z]);
    let k = Key {
        p: n(0, 256),
        q: n(256, 288),
        g: n(288, 544),
        y: n(544, 800),
    };
    let one = BigUint::from(1u8);
    let member = |v: &BigUint| v > &one && v < &k.p && v.modpow(&k.q, &k.p) == one;
    if k.p.bits() != 2048
        || k.q.bits() != 256
        || (&k.p - 1u8) % &k.q != BigUint::default()
        || !member(&k.g)
        || !member(&k.y)
    {
        return Err(Error::InvalidInput("bad domain parameters or public key"));
    }
    Ok(k)
}

fn hash(parts: &[&[u8]]) -> BigUint {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    BigUint::from_bytes_be(&h.finalize())
}

/// e = (r xor H(z || m)) mod q, where z is the public key modulo 2^512.
fn challenge(k: &Key, r: &BigUint, msg: &[u8]) -> BigUint {
    (r ^ hash(&[&join(&[&k.y], 256)[192..], msg])) % &k.q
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
/// `a^-1 mod m`.
fn inv(a: &BigUint, m: &BigUint) -> Result<BigUint> {
    a.clone()
        .mod_inverse(m)
        .and_then(|v| v.to_biguint())
        .ok_or(Error::InvalidInput("a value has no inverse"))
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
    let (p, q, g) = (
        BigUint::from_bytes_be(&P),
        BigUint::from_bytes_be(&Q),
        BigUint::from_bytes_be(&G),
    );
    let x = below(rng, &q)?;
    let y = g.modpow(&inv(&x, &q)?, &p);
    let pk = [&P[..], &Q, &G, &join(&[&y], 256)].concat();
    let mut sk = Zeroizing::new(pk.clone());
    sk.extend_from_slice(&join(&[&x], 32));
    Ok((pk, sk))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (pk, x) = sk.split_at(800);
    let k = key(pk)?;
    let x = BigUint::from_bytes_be(x);
    if x.bits() == 0 || x >= k.q {
        return Err(Error::InvalidInput("the private key is not in 1..q"));
    }
    for _ in 0..100 {
        let n = below(rng, &k.q)?;
        let r = hash(&[&join(&[&k.g.modpow(&n, &k.p)], 256)]);
        let s = x.clone() * (n + &k.q - challenge(&k, &r, msg)) % &k.q;
        if r.bits() != 0 && s.bits() != 0 {
            return Ok(join(&[&r, &s], 32).to_vec());
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable number",
    ))
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let k = key(pk)?;
    let v = nums("sig", sig, 32, 2)?;
    let (r, s) = (&v[0], &v[1]);
    if r.bits() == 0 || s.bits() == 0 || s >= &k.q {
        return Ok(false);
    }
    let w = k.y.modpow(s, &k.p) * k.g.modpow(&challenge(&k, r, msg), &k.p) % &k.p;
    Ok(hash(&[&join(&[&w], 256)]) == *r)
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
}

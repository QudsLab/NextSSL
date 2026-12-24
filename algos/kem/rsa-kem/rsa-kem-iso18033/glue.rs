//! RSA-KEM with KDF2 and SHA-256, 2048-bit modulus. The scheme steps follow bcgit/bc-java, crypto/kems/RSAKEMGenerator
//! and RSAKEMExtractor; the big-number or group arithmetic is the crate named in algo.toml. e = 65537; public key = n,
//! private key = n and d, big-endian. Not constant time.

use nextssl_core::{
    Ciphertext, EntropySource, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed,
    SharedSecret, Sizes, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(256);
const SK: Len = Len::fixed(512);
const CT: Len = Len::fixed(256);
const SS: Len = Len::fixed(32);
const W: usize = 256;
const E: u32 = 65537;

/// One block of the key derivation function over the modulus-length encoding of `r`.
fn kdf(r: &[u8]) -> Result<SharedSecret> {
    let mut h = Sha256::new();
    h.update(r);
    h.update(1u32.to_be_bytes());
    SharedSecret::from_bytes(&h.finalize(), SS)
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
/// A random prime `f(v) = v * step + 1` (or `v` itself for step 0) of exactly `bits` bits whose top two bits are set.
fn prime(rng: &mut dyn EntropySource, bits: usize, step: &BigUint) -> Result<BigUint> {
    let mut b = Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
    for _ in 0..200_000 {
        rng.fill(&mut b)?;
        let mut v = BigUint::from_bytes_be(&b) >> (8 * b.len() - bits);
        v |= BigUint::from(3u8) << (bits - 2);
        if step.bits() == 0 {
            v |= BigUint::from(1u8);
        } else {
            v = &v / step * step + 1u8;
        }
        if v.bits() == bits && probably_prime(&v, 24) {
            return Ok(v);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable prime",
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

struct K;

impl Kem for K {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            ct: Some(CT),
            ss: Some(SS),
            seed: Some(Len::fixed(0)),
            coins: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let e = BigUint::from(E);
        let (n, d) = loop {
            let p = prime(rng, 1024, &BigUint::default())?;
            let q = prime(rng, 1024, &BigUint::default())?;
            let phi = (&p - 1u8) * (&q - 1u8);
            if p != q && &phi % E != BigUint::default() {
                break (p * q, inv(&e, &phi)?);
            }
        };
        let pk = join(&[&n], W);
        let sk = join(&[&n, &d], W);
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk, SK)?,
        ))
    }

    fn encaps_from_coins(
        &self,
        _pk: &PublicKey,
        _coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        Err(Error::Unsupported)
    }

    fn encaps(
        &self,
        pk: &PublicKey,
        rng: &mut dyn EntropySource,
    ) -> Result<(Ciphertext, SharedSecret)> {
        PK.check("pk", pk.len())?;
        let n = BigUint::from_bytes_be(pk.as_bytes());
        if n.bits() != 8 * W {
            return Err(Error::InvalidInput("the modulus is not 2048 bits"));
        }
        let r = below(rng, &n)?;
        let c = join(&[&r.modpow(&BigUint::from(E), &n)], W).to_vec();
        Ok((Ciphertext::from_vec(c, CT)?, kdf(&join(&[&r], W))?))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        SK.check("sk", sk.len())?;
        CT.check("ct", ct.len())?;
        let k = nums("sk", sk.as_bytes(), W, 2)?;
        let c = BigUint::from_bytes_be(ct.as_bytes());
        if c >= k[0] {
            return Err(Error::InvalidInput(
                "the ciphertext is not below the modulus",
            ));
        }
        kdf(&join(&[&c.modpow(&k[1], &k[0])], W))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(K))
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
            let sk = PrivateKey::from_bytes(&unhex(&v["sk_hex"]), SK).unwrap();
            let pk = PublicKey::from_bytes(&unhex(&v["pk_hex"]), PK).unwrap();
            let ct = Ciphertext::from_vec(unhex(&v["ct_hex"]), CT).unwrap();
            assert_eq!(K.decaps(&sk, &ct).unwrap().as_bytes(), unhex(&v["ss_hex"]));
            let (c, s) = K.encaps(&pk, &mut Stream(4)).unwrap();
            assert_eq!(K.decaps(&sk, &c).unwrap(), s);
        }
        let (pk, sk) = K.keygen(&mut Stream(5)).unwrap();
        let (c, s) = K.encaps(&pk, &mut Stream(6)).unwrap();
        assert_eq!(K.decaps(&sk, &c).unwrap(), s);
        let mut dry = nextssl_core::testing::FixedEntropy::new(&[0u8; 1]);
        assert!(K.keygen(&mut dry).is_err());
    }
}

//! Chaum blind signature (1982) over RSA full-domain hash, 2048-bit modulus, SHA-256. The scheme steps follow crate
//! rsa-fdh 0.5.0, src/blind.rs; the big-number or group arithmetic is the crate named in algo.toml. `sign` runs the
//! user and the signer steps (`blind`, `sign_blinded`, `unblind`) in one call; the result is the RSA-FDH signature of
//! the message. Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(256);
const SK: Len = Len::fixed(512);
const SIG: Len = Len::fixed(256);
const CTX: Len = Len::fixed(0);
const W: usize = 256;
/// Public exponent.
const E: u32 = 65537;

/// The full-domain hash of the fdh crate 0.7.3: SHA-256 blocks over `msg || n || counter`, with the
/// first counter that gives a number below `n`.
fn fdh(msg: &[u8], n: &BigUint) -> Result<BigUint> {
    let nb = n.to_bytes_be();
    for iv in 0..=255u8 {
        let mut b = Vec::with_capacity(W);
        for i in 0..(W / 32) as u8 {
            let h = Sha256::new().chain_update(msg).chain_update(&nb);
            b.extend_from_slice(&h.chain_update([iv.wrapping_add(i)]).finalize());
        }
        let v = BigUint::from_bytes_be(&b);
        if v.bits() != 0 && &v < n {
            return Ok(v);
        }
    }
    Err(Error::InvalidInput("no hash value below the modulus"))
}

/// User, step 1: the blinded hash and the unblinder.
pub fn blind(n: &BigUint, msg: &[u8], rng: &mut dyn EntropySource) -> Result<(BigUint, BigUint)> {
    for _ in 0..100 {
        let r = below(rng, n)?;
        if let Ok(u) = inv(&r, n) {
            return Ok((fdh(msg, n)? * r.modpow(&BigUint::from(E), n) % n, u));
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable number",
    ))
}

/// Signer: the private operation on a blinded value.
pub fn sign_blinded(n: &BigUint, d: &BigUint, blinded: &BigUint) -> Result<BigUint> {
    if blinded >= n {
        return Err(Error::InvalidInput(
            "the blinded value is not below the modulus",
        ));
    }
    Ok(blinded.modpow(d, n))
}

/// User, step 2: the signature.
pub fn unblind(n: &BigUint, blinded_sig: &BigUint, unblinder: &BigUint) -> BigUint {
    blinded_sig * unblinder % n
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

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let e = BigUint::from(E);
    let (n, d) = loop {
        let p = prime(rng, 1024, &BigUint::default())?;
        let q = prime(rng, 1024, &BigUint::default())?;
        let phi = (&p - 1u8) * (&q - 1u8);
        if p != q && &phi % E != BigUint::default() {
            break (p * q, inv(&e, &phi)?);
        }
    };
    Ok((join(&[&n], W).to_vec(), join(&[&n, &d], W)))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let k = nums("sk", sk, W, 2)?;
    let (blinded, u) = blind(&k[0], msg, rng)?;
    let s = unblind(&k[0], &sign_blinded(&k[0], &k[1], &blinded)?, &u);
    Ok(join(&[&s], W).to_vec())
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let n = BigUint::from_bytes_be(pk);
    if n.bits() != 8 * W {
        return Err(Error::InvalidInput("the modulus is not 2048 bits"));
    }
    let s = BigUint::from_bytes_be(sig);
    Ok(s < n && s.modpow(&BigUint::from(E), &n) == fdh(msg, &n)?)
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

//! Rabin signature (1979) with a counter in the hash, 2048-bit Blum modulus, SHA-256. The scheme steps follow the
//! report (random string U replaced by a counter, which makes it deterministic); the big-number or group arithmetic is
//! the crate named in algo.toml. The signature is the root and the counter. Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(256);
const SK: Len = Len::fixed(256);
const SIG: Len = Len::fixed(260);
const CTX: Len = Len::fixed(0);
const W: usize = 256;

/// A prime of `bits` bits that is 3 modulo 4.
fn blum(rng: &mut dyn EntropySource, bits: usize) -> Result<BigUint> {
    loop {
        let p = prime(rng, bits, &BigUint::default())?;
        if &p % 4u8 == BigUint::from(3u8) {
            return Ok(p);
        }
    }
}

/// SHA-256(counter || i || msg) for i = 0..8, as one number modulo n.
fn hash(counter: [u8; 4], msg: &[u8], n: &BigUint) -> BigUint {
    let mut b = Vec::with_capacity(W);
    for i in 0..8u8 {
        let h = Sha256::new().chain_update(counter).chain_update([i]);
        b.extend_from_slice(&h.chain_update(msg).finalize());
    }
    BigUint::from_bytes_be(&b) % n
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
    let (p, q) = loop {
        let (p, q) = (blum(rng, 1024)?, blum(rng, 1024)?);
        if p != q {
            break (p, q);
        }
    };
    Ok((join(&[&(&p * &q)], W).to_vec(), join(&[&p, &q], W / 2)))
}

fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let k = nums("sk", sk, W / 2, 2)?;
    let (p, q) = (&k[0], &k[1]);
    let n = p * q;
    for c in 0..1000u32 {
        let h = hash(c.to_be_bytes(), msg, &n);
        let (a, b) = (
            h.modpow(&((p + 1u8) >> 2), p),
            h.modpow(&((q + 1u8) >> 2), q),
        );
        if &a * &a % p != &h % p || &b * &b % q != &h % q {
            continue;
        }
        // the four roots are +-u +-v; always the smallest, so the factors never leak through a choice
        let (u, v) = (a * q * inv(q, p)? % &n, b * p * inv(p, q)? % &n);
        let (s, t) = ((&u + &v) % &n, (&u + &n - &v) % &n);
        let roots = [&n - &s, &n - &t, s, t];
        let s = roots.iter().min().ok_or(Error::Backend("no root"))?;
        return Ok([&join(&[s], W)[..], &c.to_be_bytes()].concat());
    }
    Err(Error::Backend("no square found"))
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let n = BigUint::from_bytes_be(pk);
    if n.bits() != 8 * W {
        return Err(Error::InvalidInput("the modulus is not 2048 bits"));
    }
    let (s, c) = sig.split_at(W);
    let s = BigUint::from_bytes_be(s);
    Ok(s <= &n >> 1 && &s * &s % &n == hash([c[0], c[1], c[2], c[3]], msg, &n))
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
        _rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        SK.check("sk", sk.len())?;
        CTX.check("ctx", ctx.len())?;
        Signature::from_vec(sign(sk.as_bytes(), msg)?, SIG)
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
            let sk = unhex(&v["sk_hex"]);
            assert_eq!(
                sign(&sk, &msg).unwrap(),
                unhex(&v["sig_hex"]),
                "{}",
                v["id"]
            );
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

//! RSA-FDH-VRF-SHA512, 2048 to 4096-bit modulus. The scheme steps follow RFC 9381, section 4; the big-number or group
//! arithmetic is the crate named in algo.toml. The signature is the proof pi; `proof_to_hash` gives the VRF output
//! beta. The public exponent is 65537; new keys have 2048 bits. A VRF key must be generated honestly. Not constant
//! time.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha512};

const PK: Len = Len::range(256, 512);
const SK: Len = Len::range(512, 1024);
const SIG: Len = Len::range(256, 512);
const CTX: Len = Len::fixed(0);
const HASH: usize = 64;
type Hash = Sha512;
/// The suite string.
const SUITE: u8 = 3;

/// Public exponent.
const E: u32 = 65537;

/// The modulus of a public key of 2048 to 4096 bits.
fn modulus(b: &[u8]) -> Result<BigUint> {
    PK.check("pk", b.len())?;
    let n = BigUint::from_bytes_be(b);
    if n.bits() != 8 * b.len() || &n % 2u8 == BigUint::default() {
        return Err(Error::InvalidInput(
            "the modulus must be odd and fill its bytes",
        ));
    }
    Ok(n)
}

/// The modulus bytes, the modulus and the private exponent.
fn private(sk: &[u8]) -> Result<(&[u8], BigUint, BigUint)> {
    if sk.len() % 2 != 0 {
        return Err(Error::InvalidInput(
            "the private key is the modulus and the exponent",
        ));
    }
    let (n, d) = sk.split_at(sk.len() / 2);
    Ok((n, modulus(n)?, BigUint::from_bytes_be(d)))
}

/// MGF1 of RFC 8017.
fn mgf1(seed: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + HASH);
    for i in 0u32.. {
        if out.len() >= n {
            break;
        }
        out.extend_from_slice(
            &Hash::new()
                .chain_update(seed)
                .chain_update(i.to_be_bytes())
                .finalize(),
        );
    }
    out.truncate(n);
    out
}

/// The private operation; the result is checked with the public exponent, so that a fault gives no key.
fn private_op(n: &BigUint, d: &BigUint, m: &BigUint) -> Result<BigUint> {
    if m >= n {
        return Err(Error::InvalidInput("the value is not below the modulus"));
    }
    let s = m.modpow(d, n);
    if &s.modpow(&BigUint::from(E), n) != m {
        return Err(Error::InvalidInput(
            "the private key does not fit its modulus",
        ));
    }
    Ok(s)
}

/// The full-domain hash of `alpha`, one byte shorter than the modulus.
fn encode(n: &[u8], alpha: &[u8]) -> BigUint {
    let len = (n.len() as u32).to_be_bytes();
    BigUint::from_bytes_be(&mgf1(
        &[&[SUITE, 1], &len[..], n, alpha].concat(),
        n.len() - 1,
    ))
}

/// The VRF output of a proof. Use it only for proofs that `verify` accepted.
pub fn proof_to_hash(pi: &[u8]) -> [u8; HASH] {
    Hash::new()
        .chain_update([SUITE, 2])
        .chain_update(pi)
        .finalize()
        .into()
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
    Ok((join(&[&n], 256).to_vec(), join(&[&n, &d], 256)))
}

fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let (nb, n, d) = private(sk)?;
    Ok(join(&[&private_op(&n, &d, &encode(nb, msg))?], nb.len()).to_vec())
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let n = modulus(pk)?;
    let s = BigUint::from_bytes_be(sig);
    Ok(sig.len() == pk.len() && s < n && s.modpow(&BigUint::from(E), &n) == encode(pk, msg))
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

    #[test]
    fn output() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            assert_eq!(
                proof_to_hash(&unhex(&v["sig_hex"]))[..],
                unhex(&v["beta_hex"])
            );
        }
    }
}

//! Borromean ring signature: one signer in each of several rings. The scheme steps follow
//! BlockstreamResearch/secp256k1-zkp commit a2c9ab39ce61, src/modules/rangeproof/borromean_impl.h (over ristretto255);
//! the big-number or group arithmetic is the crate named in algo.toml. Group: ristretto255, hash: SHA-512. Public key:
//! 1 to 32 rings of 4 keys. Private key: position and secret for every ring, then the public key.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha512};

const PK: Len = Len::range(128, 4096);
const SK: Len = Len::range(161, 5152);
const SIG: Len = Len::range(160, 4128);
const CTX: Len = Len::fixed(0);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-ring-borromean-v1";
/// Members per ring, most rings, and the number of rings `generate` makes.
const N: usize = 4;
const MAX: usize = 32;
const RINGS: usize = 2;

fn rings_of(b: &[u8]) -> Result<Vec<RistrettoPoint>> {
    if b.is_empty() || b.len() % (32 * N) != 0 || b.len() > 32 * N * MAX {
        return Err(Error::InvalidInput("a key has 1 to 32 rings of 4 keys"));
    }
    b.chunks(32).map(point).collect()
}

/// The challenge of member `j` in ring `i`.
fn step(t: &[u8], msg: &[u8], i: usize, j: usize) -> Scalar {
    challenge(&[b"e", t, msg, &[i as u8, j as u8]])
}

/// Decodes a group element (canonical encodings only).
fn point(b: &[u8]) -> Result<RistrettoPoint> {
    CompressedRistretto::from_slice(b)
        .ok()
        .and_then(|p| p.decompress())
        .ok_or(Error::InvalidInput("not a ristretto255 element"))
}
fn enc(p: &RistrettoPoint) -> [u8; 32] {
    p.compress().to_bytes()
}
/// Decodes a scalar below the group order.
fn scalar(b: &[u8]) -> Result<Scalar> {
    <[u8; 32]>::try_from(b)
        .ok()
        .and_then(|b| Option::from(Scalar::from_canonical_bytes(b)))
        .ok_or(Error::InvalidInput("not a scalar below the group order"))
}
/// A uniform non-zero scalar.
fn draw(rng: &mut dyn EntropySource) -> Result<Scalar> {
    let mut b = Zeroizing::new([0u8; 64]);
    for _ in 0..100 {
        rng.fill(&mut b[..])?;
        let s = Scalar::from_bytes_mod_order_wide(&b);
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable scalar",
    ))
}
/// SHA-512(LABEL || parts) as a scalar.
fn challenge(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new_with_prefix(LABEL);
    for p in parts {
        h.update(p);
    }
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}
/// Decodes consecutive scalars; None when one is not canonical.
fn scalars(b: &[u8]) -> Option<Vec<Scalar>> {
    b.chunks(32).map(|c| scalar(c).ok()).collect()
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (mut pk, mut sk) = (Vec::new(), Zeroizing::new(Vec::new()));
    for _ in 0..RINGS {
        let mut at = [0u8; 1];
        rng.fill(&mut at)?;
        let at = usize::from(at[0]) % N;
        let x = draw(rng)?;
        for j in 0..N {
            let k = if j == at { x } else { draw(rng)? };
            pk.extend_from_slice(&enc(&RistrettoPoint::mul_base(&k)));
        }
        sk.push(at as u8);
        sk.extend_from_slice(&x.to_bytes());
    }
    sk.extend_from_slice(&pk);
    Ok((pk, sk))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    // 33 bytes (position, secret) and 128 bytes (keys) per ring
    if sk.len() % (33 + 32 * N) != 0 {
        return Err(Error::InvalidInput("bad private key length"));
    }
    let (own, pk) = sk.split_at(sk.len() / (33 + 32 * N) * 33);
    let keys = rings_of(pk)?;
    let (mut s, mut nonces, mut last) = (Vec::new(), Vec::new(), Vec::new());
    for (i, own) in own.chunks(33).enumerate() {
        let (at, x) = (usize::from(own[0]), scalar(&own[1..])?);
        if at >= N || keys[N * i + at] != RistrettoPoint::mul_base(&x) {
            return Err(Error::InvalidInput(
                "the secret does not belong to the ring",
            ));
        }
        let k = draw(rng)?;
        let mut t = RistrettoPoint::mul_base(&k);
        for j in 0..N {
            s.push(draw(rng)?);
            if j > at {
                let e = step(&enc(&t), msg, i, j);
                t = RistrettoPoint::mul_base(&s[N * i + j]) + keys[N * i + j] * e;
            }
        }
        last.extend_from_slice(&enc(&t));
        nonces.push((at, x, k));
    }
    let e0 = challenge(&[b"0", &last, pk, msg]);
    for (i, (at, x, k)) in nonces.into_iter().enumerate() {
        let mut e = step(&e0.to_bytes(), msg, i, 0);
        for j in 0..at {
            let t = RistrettoPoint::mul_base(&s[N * i + j]) + keys[N * i + j] * e;
            e = step(&enc(&t), msg, i, j + 1);
        }
        s[N * i + at] = k - e * x;
    }
    let mut sig = e0.to_bytes().to_vec();
    s.iter().for_each(|s| sig.extend_from_slice(&s.to_bytes()));
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let keys = rings_of(pk)?;
    if sig.len() != 32 + pk.len() {
        return Ok(false);
    }
    let Some(s) = scalars(sig) else {
        return Ok(false);
    };
    let mut last = Vec::new();
    for (i, (keys, s)) in keys.chunks(N).zip(s[1..].chunks(N)).enumerate() {
        let mut t = s[0].to_bytes();
        for (j, (key, x)) in keys.iter().zip(s).enumerate() {
            let e = if j == 0 {
                step(&sig[..32], msg, i, 0)
            } else {
                step(&t, msg, i, j)
            };
            t = enc(&(RistrettoPoint::mul_base(x) + key * e));
        }
        last.extend_from_slice(&t);
    }
    Ok(challenge(&[b"0", &last, pk, msg]) == s[0])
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

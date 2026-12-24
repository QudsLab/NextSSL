//! One-out-of-many proof of Groth and Kohlweiss as a ring signature. The scheme steps follow the paper, figure 2 and
//! section 4.1 (over ristretto255); the big-number or group arithmetic is the crate named in algo.toml. Group:
//! ristretto255, hash: SHA-512. Size of the signature is logarithmic in the ring. Public key: the ring (2 to 64 keys of
//! 32 bytes). Private key: position, secret scalar, ring. `generate` fills the ring with keys of unknown secrets. Not
//! linkable.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha512};

const PK: Len = Len::range(64, 2048);
const SK: Len = Len::range(97, 2081);
const SIG: Len = Len::range(256, 1376);
const CTX: Len = Len::fixed(0);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-ring-groth-kohlweiss-v1";
/// Members of a ring; `generate` makes rings of 8.
const MAX: usize = 64;
const RING: usize = 8;

fn ring_of(b: &[u8]) -> Result<Vec<RistrettoPoint>> {
    if b.len() % 32 != 0 || !(2..=MAX).contains(&(b.len() / 32)) {
        return Err(Error::InvalidInput("a ring has 2 to 64 keys of 32 bytes"));
    }
    b.chunks(32).map(point).collect()
}

/// Position, secret, ring bytes and ring of a private key.
fn secret(sk: &[u8]) -> Result<(usize, Scalar, &[u8], Vec<RistrettoPoint>)> {
    let (at, x, ring) = (usize::from(sk[0]), scalar(&sk[1..33])?, &sk[33..]);
    let keys = ring_of(ring)?;
    if keys.get(at) != Some(&RistrettoPoint::mul_base(&x)) {
        return Err(Error::InvalidInput(
            "the secret does not belong to the ring",
        ));
    }
    Ok((at, x, ring, keys))
}
/// Bits of a position in a ring of `n` members; the last member is repeated up to a power of two.
fn bits(n: usize) -> usize {
    n.next_power_of_two().trailing_zeros().max(1) as usize
}

fn one(j: usize, l: usize) -> usize {
    l >> j & 1
}

/// Commitments of one bit: l, a, l * a and the row of the ring.
const ABCD: usize = 128;

fn points(b: &[u8]) -> Option<Vec<RistrettoPoint>> {
    b.chunks(32).map(|c| point(c).ok()).collect()
}

/// Sum of c[j] x^j.
fn poly(c: &[Scalar], x: &Scalar) -> Scalar {
    c.iter().rev().fold(Scalar::ZERO, |t, c| t * x + c)
}

fn poly_points(c: &[RistrettoPoint], x: &Scalar) -> RistrettoPoint {
    c.iter()
        .rev()
        .fold(RistrettoPoint::identity(), |t, c| t * x + c)
}

/// Pedersen commitment.
fn commit(v: &Scalar, r: &Scalar) -> RistrettoPoint {
    to_group(&[b"H"]) * v + RistrettoPoint::mul_base(r)
}

fn draws(n: usize, rng: &mut dyn EntropySource) -> Result<Zeroizing<Vec<Scalar>>> {
    (0..n)
        .map(|_| draw(rng))
        .collect::<Result<Vec<_>>>()
        .map(Zeroizing::new)
}

fn put(out: &mut Vec<u8>, s: &[Scalar]) {
    s.iter().for_each(|s| out.extend_from_slice(&s.to_bytes()));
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
/// SHA-512(LABEL || "-group" || parts) as a group element of unknown logarithm.
fn to_group(parts: &[&[u8]]) -> RistrettoPoint {
    let mut h = Sha512::new_with_prefix(LABEL);
    h.update(b"-group");
    for p in parts {
        h.update(p);
    }
    RistrettoPoint::from_uniform_bytes(&h.finalize().into())
}
/// Decodes consecutive scalars; None when one is not canonical.
fn scalars(b: &[u8]) -> Option<Vec<Scalar>> {
    b.chunks(32).map(|c| scalar(c).ok()).collect()
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let x = draw(rng)?;
    let mut at = [0u8; 1];
    rng.fill(&mut at)?;
    let at = usize::from(at[0]) % RING;
    let mut ring = Vec::with_capacity(32 * RING);
    for i in 0..RING {
        let k = if i == at { x } else { draw(rng)? };
        ring.extend_from_slice(&enc(&RistrettoPoint::mul_base(&k)));
    }
    let mut sk = Zeroizing::new(vec![at as u8]);
    sk.extend_from_slice(&x.to_bytes());
    sk.extend_from_slice(&ring);
    Ok((ring, sk))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (at, x, ring, keys) = secret(sk)?;
    let m = bits(keys.len());
    let [r, a, s, t, rho] = [
        draws(m, rng)?,
        draws(m, rng)?,
        draws(m, rng)?,
        draws(m, rng)?,
        draws(m, rng)?,
    ];
    let b: Vec<Scalar> = (0..m).map(|j| Scalar::from(one(j, at) as u8)).collect();
    let mut row: Vec<RistrettoPoint> = rho.iter().map(RistrettoPoint::mul_base).collect();
    for k in 0..1 << m {
        let mut p = vec![Scalar::ONE];
        for j in 0..m {
            let mut q = vec![Scalar::ZERO; p.len() + 1];
            let (top, low) = if one(j, k) == 1 {
                (b[j], a[j])
            } else {
                (Scalar::ONE - b[j], -a[j])
            };
            for (d, c) in p.iter().enumerate() {
                q[d] += c * low;
                q[d + 1] += c * top;
            }
            p = q;
        }
        row.iter_mut()
            .zip(&p)
            .for_each(|(t, c)| *t += keys[k.min(keys.len() - 1)] * c);
    }
    let mut sig = Vec::new();
    for j in 0..m {
        for p in [
            commit(&b[j], &r[j]),
            commit(&a[j], &s[j]),
            commit(&(b[j] * a[j]), &t[j]),
            row[j],
        ] {
            sig.extend_from_slice(&enc(&p));
        }
    }
    let c = challenge(&[ring, msg, &sig]);
    for j in 0..m {
        let f = b[j] * c + a[j];
        put(&mut sig, &[f, r[j] * c + s[j], r[j] * (c - f) + t[j]]);
    }
    let top = (0..m).fold(x, |t, _| t * c);
    put(&mut sig, &[top - poly(&rho, &c)]);
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let keys = ring_of(pk)?;
    let m = bits(keys.len());
    let head = ABCD * m;
    if sig.len() != head + 32 * (3 * m + 1) {
        return Ok(false);
    }
    let (Some(p), Some(z)) = (points(&sig[..head]), scalars(&sig[head..])) else {
        return Ok(false);
    };
    let c = challenge(&[pk, msg, &sig[..head]]);
    for (p, z) in p.chunks(4).zip(z.chunks(3)) {
        if p[0] * c + p[1] != commit(&z[0], &z[1])
            || p[0] * (c - z[0]) + p[2] != commit(&Scalar::ZERO, &z[2])
        {
            return Ok(false);
        }
    }
    let mut sum = RistrettoPoint::identity();
    for k in 0..1 << m {
        let w: Scalar = (0..m)
            .map(|j| {
                if one(j, k) == 1 {
                    z[3 * j]
                } else {
                    c - z[3 * j]
                }
            })
            .product();
        sum += keys[k.min(keys.len() - 1)] * w;
    }
    let row: Vec<RistrettoPoint> = p.iter().skip(3).step_by(4).copied().collect();
    Ok(sum == poly_points(&row, &c) + RistrettoPoint::mul_base(&z[3 * m]))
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

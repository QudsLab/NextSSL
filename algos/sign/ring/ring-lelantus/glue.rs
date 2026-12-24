//! Lelantus one-out-of-many proof: double-blinded commitments with a serial number. The scheme steps follow the paper,
//! section 4, and BeamMW/beam commit 86a60bd5a2d3, core/lelantus.cpp (base 2, over ristretto255); the big-number or
//! group arithmetic is the crate named in algo.toml. Group: ristretto255, hash: SHA-512. Size of the signature is
//! logarithmic in the ring. Public key: the ring (2 to 64 coins of 32 bytes). Private key: position, serial number,
//! value, blinding factor, ring. The first 32 bytes of the signature are the serial number, which links two uses of a
//! coin; the value stays hidden. The range proof and the balance proof of the full payment protocol are not part of it.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroize, Zeroizing,
};
use sha2::{Digest, Sha512};

const PK: Len = Len::range(64, 2048);
const SK: Len = Len::range(161, 2145);
const SIG: Len = Len::range(352, 672);
const CTX: Len = Len::fixed(0);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-ring-lelantus-v1";
/// Members of a ring; `generate` makes rings of 8.
const MAX: usize = 64;
const RING: usize = 8;

fn ring_of(b: &[u8]) -> Result<Vec<RistrettoPoint>> {
    if b.len() % 32 != 0 || !(2..=MAX).contains(&(b.len() / 32)) {
        return Err(Error::InvalidInput("a ring has 2 to 64 keys of 32 bytes"));
    }
    b.chunks(32).map(point).collect()
}

/// Position, serial number, value, blinding factor, ring bytes and ring of a private key.
type Secret<'a> = (usize, [Scalar; 3], &'a [u8], Vec<RistrettoPoint>);

/// serial * G + value * V + blinding * R.
fn coin(s: &[Scalar; 3]) -> RistrettoPoint {
    RistrettoPoint::mul_base(&s[0]) + blind(&s[1], &s[2])
}

fn blind(v: &Scalar, r: &Scalar) -> RistrettoPoint {
    to_group(&[b"V"]) * v + to_group(&[b"R"]) * r
}

fn secret(sk: &[u8]) -> Result<Secret<'_>> {
    let s = [
        scalar(&sk[1..33])?,
        scalar(&sk[33..65])?,
        scalar(&sk[65..97])?,
    ];
    let (at, ring) = (usize::from(sk[0]), &sk[97..]);
    let keys = ring_of(ring)?;
    if keys.get(at) != Some(&coin(&s)) {
        return Err(Error::InvalidInput("the secrets do not belong to the ring"));
    }
    Ok((at, s, ring, keys))
}

/// Bits of a position in a ring of `n` members; the last member is repeated up to a power of two.
fn bits(n: usize) -> usize {
    n.next_power_of_two().trailing_zeros().max(1) as usize
}

fn one(j: usize, l: usize) -> usize {
    l >> j & 1
}

/// Generator for value `i` of bit `j`.
fn generator(j: usize, i: usize) -> RistrettoPoint {
    to_group(&[b"bit", &[j as u8, i as u8]])
}

/// Commits to the pairs with the randomizer `r`.
fn vector(r: &Scalar, v: &[[Scalar; 2]]) -> RistrettoPoint {
    let sum = v
        .iter()
        .enumerate()
        .flat_map(|(j, p)| (0..2).map(move |i| generator(j, i) * p[i]));
    sum.fold(RistrettoPoint::mul_base(r), |t, p| t + p)
}

/// The proof that a commitment holds the bits of `l` (Bootle et al. 2015, figure 4, base 2).
struct Bits {
    l: usize,
    a: Vec<[Scalar; 2]>,
    r: Vec<Scalar>,
}

/// Encoded commitments A, B, C, D.
const ABCD: usize = 128;

impl Bits {
    fn new(l: usize, m: usize, rng: &mut dyn EntropySource) -> Result<(Self, Vec<u8>)> {
        let a = (0..m)
            .map(|_| draw(rng).map(|a| [-a, a]))
            .collect::<Result<Vec<_>>>()?;
        let r = (0..4).map(|_| draw(rng)).collect::<Result<Vec<_>>>()?;
        let bit = |j: usize, i: usize| {
            if one(j, l) == i {
                Scalar::ONE
            } else {
                Scalar::ZERO
            }
        };
        let map = |f: &dyn Fn(Scalar, Scalar) -> Scalar| -> Vec<[Scalar; 2]> {
            (0..m)
                .map(|j| [f(a[j][0], bit(j, 0)), f(a[j][1], bit(j, 1))])
                .collect()
        };
        let two = Scalar::from(2u8);
        let rows = [
            map(&|a, _| a),
            map(&|_, b| b),
            map(&|a, b| a * (Scalar::ONE - two * b)),
            map(&|a, _| -a * a),
        ];
        let points = rows
            .iter()
            .zip(&r)
            .flat_map(|(v, r)| enc(&vector(r, v)))
            .collect();
        Ok((Self { l, a, r }, points))
    }

    /// Coefficients (without the highest) of the polynomial of position `k`.
    fn polynomial(&self, k: usize) -> Vec<Scalar> {
        let mut p = vec![Scalar::ONE];
        for (j, a) in self.a.iter().enumerate() {
            let mut q = vec![Scalar::ZERO; p.len() + 1];
            for (d, c) in p.iter().enumerate() {
                q[d] += c * a[one(j, k)];
                if one(j, k) == one(j, self.l) {
                    q[d + 1] += c;
                }
            }
            p = q;
        }
        p.truncate(self.a.len());
        p
    }

    fn respond(&self, x: &Scalar) -> Vec<Scalar> {
        let mut f: Vec<Scalar> = (0..self.a.len())
            .map(|j| {
                self.a[j][1]
                    + if one(j, self.l) == 1 {
                        *x
                    } else {
                        Scalar::ZERO
                    }
            })
            .collect();
        f.push(self.r[0] + x * self.r[1]);
        f.push(x * self.r[2] + self.r[3]);
        f
    }
}

impl Drop for Bits {
    fn drop(&mut self) {
        self.a.zeroize();
        self.r.zeroize();
    }
}

/// Checks the bit proof; returns the product of the responses for every position.
fn check_bits(abcd: &[u8], f: &[Scalar], x: &Scalar) -> Option<Vec<Scalar>> {
    let p = points(abcd)?;
    let m = f.len() - 2;
    let pairs: Vec<[Scalar; 2]> = f[..m].iter().map(|f| [x - f, *f]).collect();
    let products: Vec<[Scalar; 2]> = pairs.iter().map(|p| p.map(|f| f * (x - f))).collect();
    if p[0] + p[1] * x != vector(&f[m], &pairs) || p[2] * x + p[3] != vector(&f[m + 1], &products) {
        return None;
    }
    Some(
        (0..1 << m)
            .map(|k| (0..m).map(|j| pairs[j][one(j, k)]).product())
            .collect(),
    )
}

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
    let own = [draw(rng)?, draw(rng)?, draw(rng)?];
    let mut at = [0u8; 1];
    rng.fill(&mut at)?;
    let at = usize::from(at[0]) % RING;
    let mut ring = Vec::with_capacity(32 * RING);
    for i in 0..RING {
        let c = if i == at {
            coin(&own)
        } else {
            RistrettoPoint::mul_base(&draw(rng)?)
        };
        ring.extend_from_slice(&enc(&c));
    }
    let mut sk = Zeroizing::new(vec![at as u8]);
    own.iter().for_each(|x| sk.extend_from_slice(&x.to_bytes()));
    sk.extend_from_slice(&ring);
    Ok((ring, sk))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (at, own, ring, keys) = secret(sk)?;
    let m = bits(keys.len());
    let serial = RistrettoPoint::mul_base(&own[0]);
    let (b, abcd) = Bits::new(at, m, rng)?;
    let (rho, tau) = (draws(m, rng)?, draws(m, rng)?);
    let mut row: Vec<RistrettoPoint> = rho
        .iter()
        .zip(tau.iter())
        .map(|(r, t)| blind(r, t))
        .collect();
    for k in 0..1 << m {
        let c = b.polynomial(k);
        row.iter_mut()
            .zip(&c)
            .for_each(|(t, c)| *t += (keys[k.min(keys.len() - 1)] - serial) * c);
    }
    let mut sig = [&own[0].to_bytes()[..], &abcd].concat();
    row.iter().for_each(|p| sig.extend_from_slice(&enc(p)));
    let c = challenge(&[ring, msg, &sig]);
    put(&mut sig, &b.respond(&c));
    let top = (0..m).fold(Scalar::ONE, |t, _| t * c);
    put(
        &mut sig,
        &[own[1] * top - poly(&rho, &c), own[2] * top - poly(&tau, &c)],
    );
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let keys = ring_of(pk)?;
    let m = bits(keys.len());
    let head = 32 + ABCD + 32 * m;
    if sig.len() != head + 32 * (m + 4) {
        return Ok(false);
    }
    let (Ok(serial), Some(row)) = (scalar(&sig[..32]), points(&sig[32 + ABCD..head])) else {
        return Ok(false);
    };
    let Some(f) = scalars(&sig[head..]) else {
        return Ok(false);
    };
    let c = challenge(&[pk, msg, &sig[..head]]);
    let Some(w) = check_bits(&sig[32..32 + ABCD], &f[..m + 2], &c) else {
        return Ok(false);
    };
    let serial = RistrettoPoint::mul_base(&serial);
    let sum = w
        .iter()
        .enumerate()
        .fold(RistrettoPoint::identity(), |t, (k, w)| {
            t + (keys[k.min(keys.len() - 1)] - serial) * w
        });
    Ok(sum == poly_points(&row, &c) + blind(&f[m + 2], &f[m + 3]))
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

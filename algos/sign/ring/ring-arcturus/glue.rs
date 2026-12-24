//! Arcturus: proof for several ring members that keys, linking tags and the balance of commitments are right. The
//! scheme steps follow the paper, section 3, and cargodog/arcturus 0.4.0 (base 2, over ristretto255); the big-number or
//! group arithmetic is the crate named in algo.toml. Group: ristretto255, hash: SHA-512. Size of the signature is
//! logarithmic in the ring. Public key: 2 to 64 members of two keys each (spending key, commitment to zero). Private
//! key: number of signers (1 to 8), position and two secrets of each, ring. The commitments of the signers must sum to
//! a commitment to zero. The signature starts with the number of signers and their linking tags.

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

const PK: Len = Len::range(128, 4096);
const SK: Len = Len::range(194, 4617);
const SIG: Len = Len::range(417, 4193);
const CTX: Len = Len::fixed(0);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-ring-arcturus-v1";
/// Members of a ring; `generate` makes rings of 8.
const MAX: usize = 64;
const RING: usize = 8;
/// Two keys per member: the spending key and the commitment to zero.
const ROW: usize = 64;
/// Members that can sign together.
const SPENDS: usize = 8;

fn ring_of(b: &[u8]) -> Result<Vec<[RistrettoPoint; 2]>> {
    if b.len() % ROW != 0 || !(2..=MAX).contains(&(b.len() / ROW)) {
        return Err(Error::InvalidInput(
            "a ring has 2 to 64 members of 64 bytes",
        ));
    }
    b.chunks(ROW)
        .map(|c| Ok([point(&c[..32])?, point(&c[32..])?]))
        .collect()
}

/// Position and the two secrets of one signer.
type Spend = (usize, [Scalar; 2]);

/// The signers, the ring bytes and the ring.
type Secret<'a> = (Vec<Spend>, &'a [u8], Vec<[RistrettoPoint; 2]>);

fn secret(sk: &[u8]) -> Result<Secret<'_>> {
    let w = usize::from(sk[0]);
    if !(1..=SPENDS).contains(&w) || sk.len() < 1 + 65 * w {
        return Err(Error::InvalidInput("1 to 8 members can sign together"));
    }
    let (own, ring) = sk[1..].split_at(65 * w);
    let keys = ring_of(ring)?;
    let mut spends: Vec<Spend> = Vec::new();
    for s in own.chunks(65) {
        let (at, x) = (usize::from(s[0]), [scalar(&s[1..33])?, scalar(&s[33..])?]);
        if keys.get(at) != Some(&x.map(|x| RistrettoPoint::mul_base(&x)))
            || spends.iter().any(|s| s.0 == at)
        {
            return Err(Error::InvalidInput("the secrets do not belong to the ring"));
        }
        spends.push((at, x));
    }
    Ok((spends, ring, keys))
}

/// The powers 1, mu, mu^2, ...
fn powers(mu: &Scalar, n: usize) -> Vec<Scalar> {
    core::iter::successors(Some(Scalar::ONE), |p| Some(p * mu))
        .take(n)
        .collect()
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
    let x = [draw(rng)?, draw(rng)?];
    let mut at = [0u8; 1];
    rng.fill(&mut at)?;
    let at = usize::from(at[0]) % RING;
    let mut ring = Vec::with_capacity(ROW * RING);
    for i in 0..RING {
        for x in x {
            let k = if i == at { x } else { draw(rng)? };
            ring.extend_from_slice(&enc(&RistrettoPoint::mul_base(&k)));
        }
    }
    let mut sk = Zeroizing::new(vec![1, at as u8]);
    x.iter().for_each(|x| sk.extend_from_slice(&x.to_bytes()));
    sk.extend_from_slice(&ring);
    Ok((ring, sk))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (spends, ring, keys) = secret(sk)?;
    let (m, last) = (bits(keys.len()), keys.len() - 1);
    let u = to_group(&[b"U"]);
    let mut sig = vec![spends.len() as u8];
    let tags: Vec<RistrettoPoint> = spends.iter().map(|s| u * s.1[0].invert()).collect();
    tags.iter().for_each(|t| sig.extend_from_slice(&enc(t)));
    let mut proofs = Vec::new();
    for s in &spends {
        let (b, abcd) = Bits::new(s.0, m, rng)?;
        sig.extend_from_slice(&abcd);
        proofs.push(b);
    }
    let mu = powers(&challenge(&[b"mu", ring, msg, &sig]), 1 << m);
    let rho = (0..spends.len())
        .map(|_| draws(m, rng))
        .collect::<Result<Vec<_>>>()?;
    let sigma = draws(m, rng)?;
    let mut rows = vec![[RistrettoPoint::identity(); 3]; m];
    for (j, t) in rows.iter_mut().enumerate() {
        for (r, tag) in rho.iter().zip(&tags) {
            t[0] += RistrettoPoint::mul_base(&r[j]);
            t[1] += tag * r[j];
        }
        t[2] = RistrettoPoint::mul_base(&sigma[j]);
    }
    for b in &proofs {
        for (k, mu) in mu.iter().enumerate() {
            let key = keys[k.min(last)];
            for (t, c) in rows.iter_mut().zip(b.polynomial(k)) {
                let w = c * mu;
                t[0] += key[0] * w;
                t[1] += u * w;
                t[2] += key[1] * c;
            }
        }
    }
    (0..3).for_each(|i| rows.iter().for_each(|t| sig.extend_from_slice(&enc(&t[i]))));
    let c = challenge(&[b"x", ring, msg, &sig]);
    proofs.iter().for_each(|b| put(&mut sig, &b.respond(&c)));
    let top = (0..m).fold(Scalar::ONE, |t, _| t * c);
    for (s, r) in spends.iter().zip(&rho) {
        put(&mut sig, &[mu[s.0] * s.1[0] * top - poly(r, &c)]);
    }
    let total: Scalar = spends.iter().map(|s| s.1[1]).sum();
    put(&mut sig, &[total * top - poly(&sigma, &c)]);
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let keys = ring_of(pk)?;
    let (m, last, w) = (bits(keys.len()), keys.len() - 1, usize::from(sig[0]));
    let (first, head) = (1 + 32 * w + ABCD * w, 1 + 32 * w + ABCD * w + 96 * m);
    if !(1..=SPENDS).contains(&w) || sig.len() != head + 32 * (w * (m + 3) + 1) {
        return Ok(false);
    }
    let (Some(tags), Some(rows)) = (points(&sig[1..1 + 32 * w]), points(&sig[first..head])) else {
        return Ok(false);
    };
    let Some(f) = scalars(&sig[head..]) else {
        return Ok(false);
    };
    if (0..w).any(|i| tags[i] == RistrettoPoint::identity() || tags[..i].contains(&tags[i])) {
        return Ok(false);
    }
    let u = to_group(&[b"U"]);
    let mu = powers(&challenge(&[b"mu", pk, msg, &sig[..first]]), 1 << m);
    let c = challenge(&[b"x", pk, msg, &sig[..head]]);
    let mut total = vec![Scalar::ZERO; 1 << m];
    for (abcd, f) in sig[1 + 32 * w..first].chunks(ABCD).zip(f.chunks(m + 2)) {
        let Some(p) = check_bits(abcd, f, &c) else {
            return Ok(false);
        };
        total.iter_mut().zip(&p).for_each(|(t, p)| *t += p);
    }
    let z = &f[w * (m + 2)..];
    let mut sum = [RistrettoPoint::identity(); 3];
    for (k, (t, mu)) in total.iter().zip(&mu).enumerate() {
        let key = keys[k.min(last)];
        sum[0] += key[0] * (t * mu);
        sum[1] += u * (t * mu);
        sum[2] += key[1] * t;
    }
    let ends = [
        RistrettoPoint::mul_base(&z[..w].iter().sum()),
        tags.iter()
            .zip(z)
            .fold(RistrettoPoint::identity(), |t, (p, z)| t + p * z),
        RistrettoPoint::mul_base(&z[w]),
    ];
    Ok((0..3).all(|i| sum[i] == poly_points(&rows[m * i..m * (i + 1)], &c) + ends[i]))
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

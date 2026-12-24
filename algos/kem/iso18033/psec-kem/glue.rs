//! PSEC-KEM (ISO/IEC 18033-2) over P-256 with KDF1 and SHA-256. The scheme steps follow V. Shoup's public draft of
//! ISO/IEC 18033-2; the big-number or group arithmetic is the crate named in algo.toml. The seed has 32 bytes; a
//! changed encapsulation is refused.

use nextssl_core::{
    Ciphertext, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
    Zeroizing,
};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, ProjectivePoint, Scalar, Sec1Point};
use sha2::{Digest, Sha256};

const PK: usize = 65;
const SK: usize = 32;
const CT: usize = 97;
const SS: usize = 32;
const SEED: usize = 48;
const COINS: usize = 32;

/// A big-endian byte string modulo the group order.
fn num(b: &[u8]) -> Scalar {
    let k = Scalar::from(256u32);
    b.iter()
        .fold(Scalar::ZERO, |v, b| v * k + Scalar::from(u32::from(*b)))
}

/// A private number from 48 random bytes.
fn number(b: &[u8]) -> Result<Zeroizing<Scalar>> {
    match num(b) {
        s if s == Scalar::ZERO => Err(Error::EntropyFailure("no usable number")),
        s => Ok(Zeroizing::new(s)),
    }
}

/// A number from its canonical bytes.
fn load(b: &[u8]) -> Result<Zeroizing<Scalar>> {
    let r = std::array::from_fn::<u8, 32, _>(|i| b[i]);
    let s = Option::<Scalar>::from(Scalar::from_repr(r.into())).filter(|s| *s != Scalar::ZERO);
    s.map(Zeroizing::new)
        .ok_or(Error::InvalidInput("malformed private key"))
}

fn enc(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_sec1_point(false).as_bytes().to_vec()
}

/// An uncompressed point of the curve, not the identity.
fn dec(b: &[u8]) -> Result<ProjectivePoint> {
    let p = Sec1Point::from_bytes(b)
        .ok()
        .filter(|p| b.len() == 65 && !p.is_identity());
    let p = p.and_then(|p| Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&p)));
    p.map(ProjectivePoint::from)
        .ok_or(Error::InvalidInput("invalid point"))
}

/// The x coordinate.
fn partial(p: &ProjectivePoint) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(p.to_affine().x().to_vec())
}

/// KDF1 with SHA-256.
fn kdf(parts: &[&[u8]], n: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(n + 32));
    let mut i = 0u32;
    while out.len() < n {
        let mut h = Sha256::new();
        parts.iter().for_each(|p| h.update(p));
        h.update(i.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        i += 1;
    }
    out.truncate(n);
    out
}

/// Public key and private key.
type Pair = (Vec<u8>, Zeroizing<Vec<u8>>);

fn generate(seed: &[u8]) -> Result<Pair> {
    let mut pk = Vec::with_capacity(PK);
    let mut sk = Zeroizing::new(Vec::with_capacity(SK));
    for s in seed.chunks_exact(48) {
        let x = number(s)?;
        pk.extend(enc(&(ProjectivePoint::GENERATOR * *x)));
        sk.extend_from_slice(&x.to_repr());
    }
    Ok((pk, sk))
}

/// The number and the shared secret from the seed.
fn expand(seed: &[u8]) -> (Zeroizing<Scalar>, Zeroizing<Vec<u8>>) {
    let t = kdf(&[&[0; 4], seed], 48 + SS);
    (
        Zeroizing::new(num(&t[..48])),
        Zeroizing::new(t[48..].to_vec()),
    )
}

/// The seed under the mask of the encoded point and the common secret, in either direction.
fn mask(point: &[u8], secret: &ProjectivePoint, d: &[u8]) -> Zeroizing<Vec<u8>> {
    let m = kdf(&[&[0, 0, 0, 1], point, &partial(secret)], COINS);
    Zeroizing::new(m.iter().zip(d).map(|(a, b)| a ^ b).collect())
}

fn encapsulate(pk: &[u8], coins: &[u8]) -> Result<Pair> {
    let (r, k) = expand(coins);
    let mut c = enc(&(ProjectivePoint::GENERATOR * *r));
    let m = mask(&c, &(dec(pk)? * *r), coins);
    c.extend_from_slice(&m);
    Ok((c, k))
}

fn decapsulate(sk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (g, m) = ct.split_at(65);
    let seed = mask(g, &(dec(g)? * *load(sk)?), m);
    let (r, k) = expand(&seed);
    if !nextssl_core::ct_eq(&enc(&(ProjectivePoint::GENERATOR * *r)), g) {
        return Err(Error::AuthenticationFailed);
    }
    Ok(k)
}

struct Alg;

impl Kem for Alg {
    fn sizes(&self) -> Sizes {
        let l = |n| Some(Len::fixed(n));
        Sizes {
            pk: l(PK),
            sk: l(SK),
            ct: l(CT),
            ss: l(SS),
            seed: l(SEED),
            coins: l(COINS),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let (pk, sk) = generate(seed.as_bytes())?;
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::fixed(COINS).check("coins", coins.len())?;
        let (ct, ss) = encapsulate(pk.as_bytes(), coins.as_bytes())?;
        Ok((
            Ciphertext::from_bytes(&ct, Len::fixed(CT))?,
            SharedSecret::from_bytes(&ss, Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::fixed(CT).check("ct", ct.len())?;
        let ss = decapsulate(sk.as_bytes(), ct.as_bytes())?;
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Alg))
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let (pk, sk) = generate(&h("seed")).unwrap();
            assert_eq!((&pk, &sk[..]), (&h("pk"), &h("sk")[..]), "{}", v["id"]);
            let (ct, ss) = encapsulate(&pk, &h("coins")).unwrap();
            assert_eq!((&ct, &ss[..]), (&h("ct"), &h("ss")[..]), "{}", v["id"]);
            assert_eq!(decapsulate(&sk, &ct).unwrap(), ss);
            let mut bad = ct.clone();
            bad[80] ^= 1;
            assert_eq!(
                decapsulate(&sk, &bad).unwrap_err(),
                Error::AuthenticationFailed
            );
        }
    }
}

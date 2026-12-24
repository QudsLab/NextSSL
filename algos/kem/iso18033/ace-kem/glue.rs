//! ACE-KEM (ISO/IEC 18033-2) over P-256 with KDF1 and SHA-256. The scheme steps follow V. Shoup's public draft of
//! ISO/IEC 18033-2; the big-number or group arithmetic is the crate named in algo.toml. Cramer-Shoup encapsulation,
//! secure without random oracles; a changed encapsulation is refused.

use nextssl_core::{
    Ciphertext, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
    Zeroizing,
};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, ProjectivePoint, Scalar, Sec1Point};
use sha2::{Digest, Sha256};

const PK: usize = 260;
const SK: usize = 128;
const CT: usize = 195;
const SS: usize = 32;
const SEED: usize = 192;
const COINS: usize = 48;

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

fn hash(c: &[u8]) -> Scalar {
    num(&Sha256::digest(c))
}

fn encapsulate(pk: &[u8], coins: &[u8]) -> Result<Pair> {
    let r = number(coins)?;
    let part = |i: usize| dec(&pk[65 * i..65 * (i + 1)]);
    let (w, c, d, h) = (part(0)?, part(1)?, part(2)?, part(3)?);
    let mut ct = enc(&(ProjectivePoint::GENERATOR * *r));
    ct.extend(enc(&(w * *r)));
    let v = c * *r + d * (*r * hash(&ct));
    ct.extend(enc(&v));
    let k = kdf(&[&ct[..65], &partial(&(h * *r))], SS);
    Ok((ct, k))
}

fn decapsulate(sk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let part = |i: usize| load(&sk[32 * i..32 * (i + 1)]);
    let (w, x, y, z) = (part(0)?, part(1)?, part(2)?, part(3)?);
    let u = dec(&ct[..65])?;
    let t = *x + *y * hash(&ct[..130]);
    // one comparison for both checks
    let want = [&ct[..65], &enc(&(u * *w)), &enc(&(u * t))].concat();
    if !nextssl_core::ct_eq(&want, ct) {
        return Err(Error::AuthenticationFailed);
    }
    Ok(kdf(&[&ct[..65], &partial(&(u * *z))], SS))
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
            for i in [0, 65, 130, 194] {
                let mut bad = ct.clone();
                bad[i] ^= 1;
                assert!(decapsulate(&sk, &bad).is_err());
            }
        }
    }
}

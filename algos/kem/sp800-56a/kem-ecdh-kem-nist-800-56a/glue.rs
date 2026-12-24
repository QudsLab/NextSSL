//! One-Pass Diffie-Hellman, C(1e, 1s, ECC CDH), over P-256 with the one-step SHA-256 key derivation. The scheme steps
//! follow the standard; the big-number or group arithmetic is the crate named in algo.toml. `other_info` is the
//! FixedInfo string of the key derivation; put the identities and the ephemeral key into it.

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
const CT: usize = 65;
const SS: usize = 32;
const SEED: usize = 48;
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

/// The one-step key derivation.
fn derive(z: &[u8], info: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        Sha256::new()
            .chain_update([0, 0, 0, 1])
            .chain_update(z)
            .chain_update(info)
            .finalize()
            .to_vec(),
    )
}

fn encapsulate(pk: &[u8], coins: &[u8], info: &[u8]) -> Result<Pair> {
    let r = number(coins)?;
    let c = enc(&(ProjectivePoint::GENERATOR * *r));
    Ok((c, derive(&partial(&(dec(pk)? * *r)), info)))
}

fn decapsulate(sk: &[u8], ct: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(derive(&partial(&(dec(ct)? * *load(sk)?)), info))
}

struct Alg {
    other_info: Vec<u8>,
}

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
        let (ct, ss) = encapsulate(pk.as_bytes(), coins.as_bytes(), &self.other_info)?;
        Ok((
            Ciphertext::from_bytes(&ct, Len::fixed(CT))?,
            SharedSecret::from_bytes(&ss, Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::fixed(CT).check("ct", ct.len())?;
        let ss = decapsulate(sk.as_bytes(), ct.as_bytes(), &self.other_info)?;
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Kem>> {
    let other_info = params.opt_bytes("other_info")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("other_info", other_info.len(), 0, 65535)?;
    Ok(Box::new(Alg { other_info }))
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
            let (ct, ss) = encapsulate(&pk, &h("coins"), &h("other_info")).unwrap();
            assert_eq!((&ct, &ss[..]), (&h("ct"), &h("ss")[..]), "{}", v["id"]);
            assert_eq!(decapsulate(&sk, &ct, &h("other_info")).unwrap(), ss);
        }
    }
}

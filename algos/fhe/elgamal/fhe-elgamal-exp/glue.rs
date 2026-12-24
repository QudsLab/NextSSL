//! Exponential ElGamal encryption over Ristretto255. Follows the lifted ElGamal encryption of mcl (`she`, additive
//! part). Additively homomorphic: (r G, m G + r X). The message is a number below 2^32, big-endian; decryption searches
//! the discrete logarithm with baby steps and giant steps, and the sum of all added messages must stay below 2^32. The
//! search is not constant time.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use nextssl_core::{
    EntropySource, Error, He, HeKeys, HeOp, Len, Params, PrivateKey, PublicKey, Result, Zeroizing,
};
use std::collections::HashMap;

const KEY: Len = Len::fixed(32);
const CT: Len = Len::fixed(64);
/// Baby steps; as many giant steps cover 32 bits.
const STEPS: u32 = 1 << 16;

fn random(rng: &mut dyn EntropySource) -> Result<Zeroizing<Scalar>> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Zeroizing::new(Scalar::from_bytes_mod_order_wide(&b)))
}

fn point(b: &[u8]) -> Result<RistrettoPoint> {
    let p = CompressedRistretto::from_slice(b)
        .ok()
        .and_then(|p| p.decompress());
    p.ok_or(Error::InvalidInput("not a valid group element"))
}

fn pair(b: &[u8]) -> Result<(RistrettoPoint, RistrettoPoint)> {
    CT.check("ct", b.len())?;
    Ok((point(&b[..32])?, point(&b[32..])?))
}

fn encode(a: &RistrettoPoint, b: &RistrettoPoint) -> Vec<u8> {
    [a.compress().to_bytes(), b.compress().to_bytes()].concat()
}

/// `m` below 2^32 with `m G = p`.
fn log(p: &RistrettoPoint) -> Option<u32> {
    let one = RistrettoPoint::mul_base(&Scalar::ONE);
    let mut table = HashMap::with_capacity(STEPS as usize);
    let mut b = RistrettoPoint::default();
    for i in 0..STEPS {
        table.insert(b.compress().to_bytes(), i);
        b += one;
    }
    // now b = STEPS G
    let mut p = *p;
    for j in 0..STEPS {
        if let Some(i) = table.get(&p.compress().to_bytes()) {
            return Some(j * STEPS + i);
        }
        p -= b;
    }
    None
}

struct Alg;

impl He for Alg {
    fn ops(&self) -> &'static [HeOp] {
        &[HeOp::Add]
    }

    fn keygen(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<HeKeys> {
        Len::fixed(0).check("params", params.len())?;
        let x = random(rng)?;
        let pk = RistrettoPoint::mul_base(&x).compress().to_bytes();
        Ok(HeKeys {
            secret: PrivateKey::from_bytes(x.as_bytes(), KEY)?,
            eval: PublicKey::from_bytes(&pk, KEY)?,
            public: PublicKey::from_bytes(&pk, KEY)?,
        })
    }

    fn encrypt(
        &self,
        public: &PublicKey,
        pt: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        KEY.check("pk", public.len())?;
        nextssl_core::check_len("plaintext", pt.len(), 1, 4)?;
        let m = pt.iter().fold(0u64, |m, b| m << 8 | u64::from(*b));
        let r = random(rng)?;
        let x = point(public.as_bytes())?;
        Ok(encode(
            &RistrettoPoint::mul_base(&r),
            &(RistrettoPoint::mul_base(&Scalar::from(m)) + x * *r),
        ))
    }

    fn decrypt(&self, secret: &PrivateKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        KEY.check("sk", secret.len())?;
        let mut b = Zeroizing::new([0u8; 32]);
        b.copy_from_slice(secret.as_bytes());
        let x = Option::<Scalar>::from(Scalar::from_canonical_bytes(*b))
            .ok_or(Error::InvalidInput("sk"))?;
        let x = Zeroizing::new(x);
        let (a, b) = pair(ct)?;
        let m = log(&(b - a * *x))
            .ok_or(Error::InvalidInput("the message is not below 2^32"))?
            .to_be_bytes();
        let zeros = m[..3].iter().take_while(|b| **b == 0).count();
        Ok(Zeroizing::new(m[zeros..].to_vec()))
    }

    fn eval(&self, op: HeOp, cts: &[&[u8]], _evk: &PublicKey) -> Result<Vec<u8>> {
        if op != HeOp::Add {
            return Err(Error::Unsupported);
        }
        let [a, b] = cts else {
            return Err(Error::InvalidInput("addition takes two ciphertexts"));
        };
        let (a, b) = (pair(a)?, pair(b)?);
        Ok(encode(&(a.0 + b.0), &(a.1 + b.1)))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn He>> {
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
            let h = |n: &str| unhex(&v[n]);
            let (sk, pk) = (
                PrivateKey::from_bytes(&h("sk_hex"), KEY).unwrap(),
                PublicKey::from_bytes(&h("pk_hex"), KEY).unwrap(),
            );
            assert_eq!(Alg.decrypt(&sk, &h("ct_hex")).unwrap()[..], h("pt_hex"));
            assert_eq!(Alg.decrypt(&sk, &h("ct2_hex")).unwrap()[..], h("pt2_hex"));
            let sum = Alg
                .eval(HeOp::Add, &[&h("ct_hex"), &h("ct2_hex")], &pk)
                .unwrap();
            assert_eq!(sum, h("sum_ct_hex"));
            assert_eq!(Alg.decrypt(&sk, &sum).unwrap()[..], h("sum_hex"));
            let own = Alg.encrypt(&pk, &h("pt_hex"), &mut Stream(3)).unwrap();
            assert_eq!(Alg.decrypt(&sk, &own).unwrap()[..], h("pt_hex"));
        }
    }

    #[test]
    fn errors() {
        let k = Alg.keygen(b"", &mut Stream(5)).unwrap();
        assert!(Alg.encrypt(&k.public, &[1; 5], &mut Stream(6)).is_err());
        assert!(Alg.decrypt(&k.secret, &[0; 63]).is_err());
        assert!(Alg.decrypt(&k.secret, &[0xFF; 64]).is_err());
    }
}

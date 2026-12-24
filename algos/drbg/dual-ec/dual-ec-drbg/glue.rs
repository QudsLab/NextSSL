//! Dual_EC_DRBG with P-256 and SHA-256. Follows NIST SP 800-90A (2012) section 10.3.1 and DualECSP800DRBG.java of
//! Bouncy Castle. BROKEN BY DESIGN: whoever knows the discrete logarithm between the standard points P and Q predicts
//! the output (Shumow, Ferguson 2007); NIST withdrew it in 2014. It is here for the archive and for the analysis of old
//! systems only. The curve is the crate named in algo.toml.

use nextssl_core::{Drbg, Error, Len, Params, Result, Sizes, Zeroizing};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{AffinePoint, ProjectivePoint, Scalar, Sec1Point};
use sha2::{Digest, Sha256};

/// Bytes of each block: the 16 leading bits of the x coordinate are dropped.
const BLOCK: usize = 30;
const ENTROPY: Len = Len::range(16, 512);
const INPUT: usize = 512;
const MAX: usize = 1 << 16;
/// Blocks between two reseeds.
const INTERVAL: u64 = 1 << 31;
/// The point Q of SP 800-90A, appendix A.1.
const Q: [u8; 64] = [
    0xC9, 0x74, 0x45, 0xF4, 0x5C, 0xDE, 0xF9, 0xF0, 0xD3, 0xE0, 0x5E, 0x1E, 0x58, 0x5F, 0xC2,
    0x97, //
    0x23, 0x5B, 0x82, 0xB5, 0xBE, 0x8F, 0xF3, 0xEF, 0xCA, 0x67, 0xC5, 0x98, 0x52, 0x01, 0x81,
    0x92, //
    0xB2, 0x8E, 0xF5, 0x57, 0xBA, 0x31, 0xDF, 0xCB, 0xDD, 0x21, 0xAC, 0x46, 0xE2, 0xA9, 0x1E,
    0x3C, //
    0x30, 0x4F, 0x44, 0xCB, 0x87, 0x05, 0x8A, 0xDA, 0x2C, 0xB8, 0x15, 0x15, 0x1E, 0x61, 0x00,
    0x46, //
];

type State = Zeroizing<[u8; 32]>;

/// Hash_df for 256 bits.
fn hash_df(parts: &[&[u8]]) -> State {
    let h = Sha256::new().chain_update([1, 0, 0, 1, 0]);
    Zeroizing::new(
        parts
            .iter()
            .fold(h, |h, p| h.chain_update(p))
            .finalize()
            .into(),
    )
}

/// The x coordinate of `s * p`.
fn x(p: &ProjectivePoint, s: &State) -> Result<State> {
    let s = <Scalar as Reduce<p256::FieldBytes>>::reduce(&(**s).into());
    let r = (*p * s).to_affine().to_sec1_point(false);
    let x = r
        .x()
        .ok_or(Error::Backend("the state gives the point at infinity"))?;
    Ok(Zeroizing::new((*x).into()))
}

struct Alg {
    q: ProjectivePoint,
    state: Option<State>,
    blocks: u64,
}

impl Drbg for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(ENTROPY),
            ..Sizes::NONE
        }
    }

    fn security_strength(&self) -> usize {
        128
    }

    fn max_request_len(&self) -> usize {
        MAX
    }

    fn instantiate(&mut self, entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<()> {
        ENTROPY.check("entropy", entropy.len())?;
        nextssl_core::check_len("nonce", nonce.len(), 0, INPUT)?;
        nextssl_core::check_len("personalization", personalization.len(), 0, INPUT)?;
        self.state = Some(hash_df(&[entropy, nonce, personalization]));
        self.blocks = 0;
        Ok(())
    }

    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<()> {
        ENTROPY.check("entropy", entropy.len())?;
        nextssl_core::check_len("additional", additional.len(), 0, INPUT)?;
        let s = self.state.as_ref().ok_or(Error::NotInstantiated)?;
        self.state = Some(hash_df(&[&s[..], entropy, additional]));
        self.blocks = 0;
        Ok(())
    }

    fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<()> {
        nextssl_core::check_len("additional", additional.len(), 0, INPUT)?;
        nextssl_core::check_len("out", out.len(), 1, MAX)?;
        let mut s = self.state.clone().ok_or(Error::NotInstantiated)?;
        self.blocks += out.len().div_ceil(BLOCK) as u64;
        if self.blocks > INTERVAL {
            return Err(Error::ReseedRequired);
        }
        if !additional.is_empty() {
            let a = hash_df(&[additional]);
            s.iter_mut().zip(a.iter()).for_each(|(s, a)| *s ^= a);
        }
        let p = ProjectivePoint::GENERATOR;
        for c in out.chunks_mut(BLOCK) {
            s = x(&p, &s)?;
            let r = x(&self.q, &s)?;
            c.copy_from_slice(&r[32 - BLOCK..][..c.len()]);
        }
        self.state = Some(x(&p, &s)?);
        Ok(())
    }

    fn uninstantiate(&mut self) {
        self.state = None;
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Drbg>> {
    let q = Sec1Point::from_untagged_bytes(&Q.into());
    let q = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&q))
        .ok_or(Error::Backend("the point Q"))?;
    Ok(Box::new(Alg {
        q: q.into(),
        state: None,
        blocks: 0,
    }))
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
            let mut d = new(&Params::new()).unwrap();
            assert_eq!(d.generate(b"", &mut [0]), Err(Error::NotInstantiated));
            d.instantiate(
                &unhex(&v["entropy_hex"]),
                &unhex(&v["nonce_hex"]),
                &unhex(&v["pers_hex"]),
            )
            .unwrap();
            for s in v["steps"].as_array().unwrap() {
                if s["reseed_hex"].is_string() {
                    d.reseed(&unhex(&s["reseed_hex"]), &unhex(&s["add_hex"]))
                        .unwrap();
                    continue;
                }
                let mut out = vec![0; s["len"].as_u64().unwrap() as usize];
                d.generate(&unhex(&s["add_hex"]), &mut out).unwrap();
                assert_eq!(out, unhex(&s["out_hex"]), "{}", v["id"]);
            }
        }
    }
}

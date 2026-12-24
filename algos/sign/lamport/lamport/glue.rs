//! Lamport one-time signature (1979) with SHA-256. The scheme steps follow JHUISI/charm commit bf613cc70f9d,
//! charm/schemes/pksig/pksig_lamport.py; the secrets come from a 32-byte seed; the big-number or group arithmetic is
//! the crate named in algo.toml. ONE-TIME: a second signature under the same key lets anybody forge; the caller must
//! keep track of it.

use nextssl_core::{
    EntropySource, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(16384);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(8192);
const CTX: Len = Len::fixed(0);

/// SHA-256 over the parts.
fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Secret element `i`: SHA-256(seed || i).
fn secret(seed: &[u8], i: u32) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hash(&[seed, &i.to_be_bytes()]))
}

fn generate(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let mut pk = Vec::with_capacity(16384);
    for i in 0..512 {
        pk.extend_from_slice(&hash(&[&secret(seed, i)[..]]));
    }
    Ok((pk, Zeroizing::new(seed.to_vec())))
}

fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let h = hash(&[msg]);
    let mut sig = Vec::with_capacity(8192);
    for i in 0..256u32 {
        let bit = h[i as usize / 8] >> (7 - i % 8) & 1;
        sig.extend_from_slice(&secret(sk, 2 * i + u32::from(bit))[..]);
    }
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let h = hash(&[msg]);
    Ok(sig
        .chunks(32)
        .zip(pk.chunks(64))
        .enumerate()
        .all(|(i, (s, p))| {
            let bit = usize::from(h[i / 8] >> (7 - i % 8) & 1);
            hash(&[s])[..] == p[32 * bit..32 * bit + 32]
        }))
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            sig: Some(SIG),
            seed: Some(Len::fixed(32)),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(32).check("seed", seed.len())?;
        let (pk, sk) = generate(seed.as_bytes())?;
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
}

//! Winternitz one-time signature, w = 16, BLAKE2b-256. The scheme steps follow crate winternitz-ots 0.3.0 with two
//! corrections: chains of 15 steps, and the whole checksum is signed (the crate drops its top bits); the big-number or
//! group arithmetic is the crate named in algo.toml. ONE-TIME: a second signature under the same key lets anybody
//! forge; the caller must keep track of it.

use blake2::{digest::consts::U32, Blake2b, Digest};
use nextssl_core::{
    EntropySource, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

type Blake2b256 = Blake2b<U32>;

const PK: Len = Len::fixed(2144);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(2144);
const CTX: Len = Len::fixed(0);
const N: usize = 32;
/// 64 digits of the digest and 3 of the checksum.
const LEN: usize = 67;

fn hash(parts: &[&[u8]]) -> [u8; N] {
    let mut h = Blake2b256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Secret element `i`: BLAKE2b-256(seed || i).
fn secret(seed: &[u8], i: usize) -> [u8; N] {
    hash(&[seed, &(i as u32).to_be_bytes()])
}

fn chain(mut x: [u8; N], steps: usize) -> [u8; N] {
    for _ in 0..steps {
        x = hash(&[&x]);
    }
    x
}

/// Base-16 digits of the message digest, then of the checksum.
fn digits(msg: &[u8]) -> [usize; LEN] {
    let h = hash(&[msg]);
    let mut d = [0; LEN];
    for i in 0..64 {
        d[i] = usize::from(h[i / 2] >> (4 * (1 - i % 2)) & 15);
    }
    let c: usize = d[..64].iter().map(|x| 15 - x).sum();
    d[64] = c >> 8;
    d[65] = c >> 4 & 15;
    d[66] = c & 15;
    d
}

fn generate(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let mut pk = Vec::with_capacity(LEN * N);
    for i in 0..LEN {
        pk.extend_from_slice(&chain(secret(seed, i), 15));
    }
    Ok((pk, Zeroizing::new(seed.to_vec())))
}

fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut sig = Vec::with_capacity(LEN * N);
    for (i, d) in digits(msg).into_iter().enumerate() {
        sig.extend_from_slice(&chain(secret(sk, i), d));
    }
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let ends = sig.chunks(N).zip(digits(msg)).map(|(s, d)| {
        let mut x = [0; N];
        x.copy_from_slice(s);
        chain(x, 15 - d)
    });
    Ok(ends.zip(pk.chunks(N)).all(|(e, p)| e[..] == *p))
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

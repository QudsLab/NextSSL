//! Schnorrkel VRF (sr25519) over Ristretto255. Follows schnorrkel 0.11.5, module `vrf`. Adapter: `sk` is the 64-byte
//! secret key of the crate, the seed its 32-byte mini secret (expanded the Ed25519 way, as Polkadot does), `ctx` the
//! signing context. A signature is the pre-output (32 bytes) and the proof (64 bytes); the VRF output is a hash of the
//! checked pre-output.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use schnorrkel::context::attach_rng;
use schnorrkel::vrf::{VRFPreOut, VRFProof};
use schnorrkel::{signing_context, ExpansionMode, MiniSecretKey, SecretKey};

const PK: Len = Len::fixed(32);
const SK: Len = Len::fixed(64);
const SIG: Len = Len::fixed(96);
const SEED: Len = Len::fixed(32);
const CTX: Len = Len::range(0, 1 << 16);

/// 32 fresh bytes for the witness, handed to the crate, which mixes them with the secret nonce.
struct Once(Zeroizing<[u8; 32]>);

impl rand_core::RngCore for Once {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for (i, o) in out.iter_mut().enumerate() {
            *o = self.0[i % 32];
        }
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}

impl rand_core::CryptoRng for Once {}

struct Alg;

impl Sign for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            sig: Some(SIG),
            seed: Some(SEED),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        SEED.check("seed", seed.len())?;
        let mini =
            MiniSecretKey::from_bytes(seed.as_bytes()).map_err(|_| Error::InvalidInput("seed"))?;
        let k = mini.expand_to_keypair(ExpansionMode::Ed25519);
        let sk = Zeroizing::new(k.secret.to_bytes());
        Ok((
            PublicKey::from_bytes(&k.public.to_bytes(), PK)?,
            PrivateKey::from_bytes(&sk[..], SK)?,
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
        let k = SecretKey::from_bytes(sk.as_bytes())
            .map_err(|_| Error::InvalidInput("sk"))?
            .to_keypair();
        let mut fresh = Once(Zeroizing::new([0u8; 32]));
        rng.fill(&mut fresh.0[..])?;
        let extra = attach_rng(merlin::Transcript::new(b"VRF"), fresh);
        let (io, proof, _) = k.vrf_sign_extra(signing_context(ctx).bytes(msg), extra);
        Signature::from_vec(
            [&io.to_preout().to_bytes()[..], &proof.to_bytes()].concat(),
            SIG,
        )
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        PK.check("pk", pk.len())?;
        SIG.check("sig", sig.len())?;
        CTX.check("ctx", ctx.len())?;
        let pk = schnorrkel::PublicKey::from_bytes(pk.as_bytes())
            .map_err(|_| Error::InvalidInput("pk"))?;
        let (out, proof) = sig.as_bytes().split_at(32);
        let (Ok(out), Ok(proof)) = (VRFPreOut::from_bytes(out), VRFProof::from_bytes(proof)) else {
            return Ok(false);
        };
        Ok(pk
            .vrf_verify(signing_context(ctx).bytes(msg), &out, &proof)
            .is_ok())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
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
            let seed = Seed::from_bytes(&unhex(&v["seed_hex"]), SEED).unwrap();
            assert_eq!(
                Alg.keygen_from_seed(&seed).unwrap().0.as_bytes(),
                unhex(&v["pk_hex"])
            );
        }
        let seed = Seed::from_bytes(&[7; 32], SEED).unwrap();
        let (pk, sk) = Alg.keygen_from_seed(&seed).unwrap();
        let a = Alg.sign(&sk, b"meow", b"yo!", &mut Stream(1)).unwrap();
        let b = Alg.sign(&sk, b"meow", b"yo!", &mut Stream(2)).unwrap();
        // the pre-output is unique, the proof is not
        assert_eq!(a.as_bytes()[..32], b.as_bytes()[..32]);
        assert_ne!(a.as_bytes()[32..], b.as_bytes()[32..]);
        assert!(
            Alg.verify(&pk, b"meow", b"yo!", &a).unwrap()
                && Alg.verify(&pk, b"meow", b"yo!", &b).unwrap()
        );
        assert!(
            !Alg.verify(&pk, b"meow", b"yo", &a).unwrap()
                && !Alg.verify(&pk, b"not meow", b"yo!", &a).unwrap()
        );
        for i in 0..96 {
            let mut s = a.as_bytes().to_vec();
            s[i] ^= 1;
            assert!(!Alg
                .verify(&pk, b"meow", b"yo!", &Signature::from_vec(s, SIG).unwrap())
                .unwrap());
        }
    }
}

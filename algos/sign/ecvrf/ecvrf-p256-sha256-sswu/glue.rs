//! Adapter: `vrf-rfc9381` 0.0.7 (ECVRF-P256-SHA256-SSWU, RFC 9381) -> nextssl `Sign` (VRF prove = sign, VRF verify = verify).
//! Glue only. sk = the 32-byte big-endian scalar x (32 bytes), pk = the SEC1 compressed point x*B (33 bytes), sig = the proof pi_string (81 bytes).
//! Proving is deterministic and does not read `rng`; no context string. The VRF output beta =
//! ECVRF_proof_to_hash(pi) is a function of a valid proof; this interface returns the proof only.
//! The public key comes from p256 0.14.0 (the curve crate the VRF itself uses).

use nextssl_core::{
    check_len, EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign,
    Signature, Sizes, Zeroize,
};
use vrf_rfc9381::ec::p256::sswu::{
    EcVrfP256SswuPublicKey as VrfPk, EcVrfP256SswuSecretKey as VrfSk,
};
use vrf_rfc9381::{Proof, Prover, Verifier};

const SK: usize = 32;
const PK: usize = 33;
const PROOF: usize = 81;

type H = sha2::Sha256;
type Pf = <VrfSk as Prover<H>>::Proof;

struct Vrf;

fn derive_pk(sk: &[u8; SK]) -> Result<[u8; PK]> {
    // RFC 9381 5.5: Y = x*B, encoded with point_to_string (SEC1 compressed)
    use p256::elliptic_curve::sec1::ToSec1Point;
    let x = p256::SecretKey::from_slice(sk)
        .map_err(|_| Error::InvalidInput("P-256 scalar is zero or out of range"))?;
    let p = x.public_key().to_sec1_point(true);
    <[u8; PK]>::try_from(p.as_bytes()).map_err(|_| Error::Backend("P-256 point encoding"))
}

fn sk_array(b: &[u8], what: &'static str) -> Result<[u8; SK]> {
    check_len(what, b.len(), SK, SK)?;
    let mut a = [0u8; SK];
    a.copy_from_slice(b);
    Ok(a)
}

impl Sign for Vrf {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::fixed(PROOF)),
            seed: Some(Len::fixed(SK)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        let mut sk = sk_array(seed.as_bytes(), "seed")?;
        let pk = derive_pk(&sk);
        let out = match pk {
            Ok(pk) => Ok((
                PublicKey::from_bytes(&pk, Len::fixed(PK))?,
                PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
            )),
            Err(e) => Err(e),
        };
        sk.zeroize();
        out
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        _rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        check_len("ctx", ctx.len(), 0, 0)?;
        check_len("sk", sk.len(), SK, SK)?;
        let key = <VrfSk as Prover<H>>::from_slice(sk.as_bytes())
            .map_err(|_| Error::InvalidInput("ecvrf-p256-sha256-sswu: invalid private key"))?;
        let pi = key
            .prove(msg)
            .map_err(|_| Error::Backend("ecvrf-p256-sha256-sswu: prove failed"))?
            .encode_to_pi();
        Signature::from_bytes(&pi, Len::fixed(PROOF))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        check_len("ctx", ctx.len(), 0, 0)?;
        check_len("pk", pk.len(), PK, PK)?;
        check_len("sig", sig.len(), PROOF, PROOF)?;
        let y = <VrfPk as Verifier<H>>::from_slice(pk.as_bytes()).map_err(|_| {
            Error::InvalidInput("ecvrf-p256-sha256-sswu: public key is not a valid point")
        })?;
        let Ok(proof) = <Pf as Proof<H>>::decode_pi(sig.as_bytes()) else {
            return Ok(false);
        };
        Ok(y.verify(msg, proof).is_ok())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(Vrf))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;
    use nextssl_core::testing::StreamEntropy;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc9381_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 3);
        for t in vectors {
            let h = |k: &str| unhex(t[k].as_str().unwrap());
            let (pk, sk) = v
                .keygen_from_seed(&Seed::from_bytes(&h("sk_hex"), Len::fixed(SK)).unwrap())
                .unwrap();
            assert_eq!(pk.as_bytes(), &h("pk_hex")[..], "{} pk", t["id"]);
            let sig = v
                .sign(&sk, &h("msg_hex"), b"", &mut StreamEntropy::new(0))
                .unwrap();
            assert_eq!(sig.as_bytes(), &h("sig_hex")[..], "{} pi", t["id"]);
            assert!(v.verify(&pk, &h("msg_hex"), b"", &sig).unwrap());
            let mut m = h("msg_hex");
            m.push(0);
            assert!(!v.verify(&pk, &m, b"", &sig).unwrap());
        }
    }

    #[test]
    fn refuses_bad_input() {
        let v = new(&Params::new()).unwrap();
        let (pk, sk) = v
            .keygen_from_seed(&Seed::from_bytes(&[7u8; SK], Len::fixed(SK)).unwrap())
            .unwrap();
        assert!(v
            .sign(&sk, b"m", b"ctx", &mut StreamEntropy::new(0))
            .is_err());
        let sig = Signature::from_bytes(&[0u8; PROOF - 1], Len::fixed(PROOF - 1)).unwrap();
        assert!(v.verify(&pk, b"m", b"", &sig).is_err());
    }
}

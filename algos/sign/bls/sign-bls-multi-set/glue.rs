//! BLS multi-signature with proof of possession (Boneh, Drijvers, Neven 2018; CFRG draft, ciphersuite POP, public keys
//! in G1). The scheme steps follow ethereum/py_ecc commit 37dd7b5f424b, py_ecc/bls/ciphersuites.py
//! (G2ProofOfPossession); the big-number or group arithmetic is the crate named in algo.toml. Groups: BLS12-381, hash
//! to curve: RFC 9380, hash: SHA-512. The public key is the 48-byte key with its 96-byte proof of possession.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{field_hashers::DefaultFieldHasher, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::Sha256;

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const PK: Len = Len::fixed(144);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(96);
const CTX: Len = Len::fixed(0);
type Pk = (P1, P2);
type Sk = Fr;
type Sig = P2;

const SIG_TAG: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const POP_TAG: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

fn to_curve(dst: &[u8], msg: &[u8]) -> Result<P2> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P2, DefaultFieldHasher<Sha256, 128>, WBMap<g2::Config>>::new(dst)
        .and_then(|h| h.hash(msg))
        .map(Into::into)
        .map_err(bad)
}

/// Checks that the owner of the key knows its private part (needed against rogue keys).
fn possession(pk: &Pk) -> Result<bool> {
    Ok(!pk.0.is_zero() && e(&pk.0, &to_curve(POP_TAG, &enc(&pk.0))?) == e(&P1::generator(), &pk.1))
}

/// Adds the signatures of several signers.
pub fn aggregate(sigs: &[&[u8]]) -> Result<Vec<u8>> {
    if sigs.is_empty() {
        return Err(Error::InvalidInput("no signatures"));
    }
    let mut sum = P2::zero();
    for s in sigs {
        sum += all::<P2>(s)?;
    }
    Ok(enc(&sum).to_vec())
}

/// FastAggregateVerify: one signature of the whole set of keys over one message.
pub fn verify_set(pks: &[&[u8]], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let mut sum = P1::zero();
    for pk in pks {
        let pk: Pk = all(pk)?;
        if !possession(&pk)? {
            return Ok(false);
        }
        sum += pk.0;
    }
    let Ok(sig) = all::<P2>(sig) else {
        return Ok(false);
    };
    Ok(!sum.is_zero() && e(&sum, &to_curve(SIG_TAG, msg)?) == e(&P1::generator(), &sig))
}

/// The pairing.
fn e(a: &P1, b: &P2) -> Gt {
    Bls12_381::pairing(*a, *b)
}

/// The byte format of keys and ciphertexts: fixed-size values one after the other, lists with a 64-bit length.
trait Wire: Sized {
    fn write(&self, out: &mut Vec<u8>);
    fn read(b: &mut &[u8]) -> Result<Self>;
}

/// Compressed points (checked to be in the prime-order subgroup), target group elements and scalars.
macro_rules! wire {
    ($($t:ty)*) => {$(
        impl Wire for $t {
            fn write(&self, out: &mut Vec<u8>) {
                // writing to a vector cannot fail
                let _ = self.serialize_compressed(out);
            }
            fn read(b: &mut &[u8]) -> Result<Self> {
                Self::deserialize_compressed(b).map_err(|_| Error::InvalidInput("malformed group element or number"))
            }
        }
    )*};
}
wire!(P1 P2 Gt Fr u8);

impl<T: Wire> Wire for Vec<T> {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        self.iter().for_each(|x| x.write(out));
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let bad = Error::InvalidInput("malformed list");
        let Some((n, rest)) = b.split_first_chunk::<8>() else {
            return Err(bad);
        };
        *b = rest;
        // every item takes at least one byte
        match usize::try_from(u64::from_le_bytes(*n)) {
            Ok(n) if n <= b.len() => (0..n).map(|_| T::read(b)).collect(),
            _ => Err(bad),
        }
    }
}

impl<const N: usize> Wire for [u8; N] {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let (v, rest) = b
            .split_first_chunk::<N>()
            .ok_or(Error::InvalidInput("too short"))?;
        *b = rest;
        Ok(*v)
    }
}

macro_rules! wire_tuple {
    ($($t:ident $i:tt)*) => {
        impl<$($t: Wire),*> Wire for ($($t,)*) {
            fn write(&self, out: &mut Vec<u8>) {
                $(self.$i.write(out);)*
            }
            fn read(b: &mut &[u8]) -> Result<Self> {
                Ok(($($t::read(b)?,)*))
            }
        }
    };
}
wire_tuple!(A 0 B 1);
wire_tuple!(A 0 B 1 C 2);
wire_tuple!(A 0 B 1 C 2 D 3);
wire_tuple!(A 0 B 1 C 2 D 3 E 4);

fn enc<T: Wire>(x: &T) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::new());
    x.write(&mut v);
    v
}

/// Reads one value from the front of `b`.
fn dec<T: Wire>(b: &mut &[u8]) -> Result<T> {
    T::read(b)
}

/// Reads a value that must fill `b`.
fn all<T: Wire>(mut b: &[u8]) -> Result<T> {
    let v = dec(&mut b)?;
    if !b.is_empty() {
        return Err(Error::InvalidInput("trailing bytes"));
    }
    Ok(v)
}

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (pk, sk): (Pk, Sk) = {
        let x = draw(rng)?;
        let p = P1::generator() * x;
        ((p, to_curve(POP_TAG, &enc(&p))? * x), x)
    };
    Ok((enc(&pk).to_vec(), enc(&sk)))
}

fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let sk: Sk = all(sk)?;
    let sig: Sig = { to_curve(SIG_TAG, msg)? * sk };
    Ok(enc(&sig).to_vec())
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let pk: Pk = all(pk)?;
    let Ok(sig) = all::<Sig>(sig) else {
        return Ok(false);
    };
    if !possession(&pk)? {
        return Err(Error::InvalidInput("the proof of possession is wrong"));
    }
    Ok(e(&pk.0, &to_curve(SIG_TAG, msg)?) == e(&P1::generator(), &sig))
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

    #[test]
    fn set() {
        let keys: Vec<_> = (1..4).map(|i| generate(&mut Stream(i)).unwrap()).collect();
        let sigs: Vec<_> = keys
            .iter()
            .map(|k| sign(&k.1, b"message").unwrap())
            .collect();
        let all = aggregate(&sigs.iter().map(|s| &s[..]).collect::<Vec<_>>()).unwrap();
        let pks: Vec<&[u8]> = keys.iter().map(|k| &k.0[..]).collect();
        assert!(verify_set(&pks, b"message", &all).unwrap());
        assert!(!verify_set(&pks[1..], b"message", &all).unwrap());
        assert!(!verify_set(&pks, b"massage", &all).unwrap());
        assert!(!verify_set(&[], b"message", &all).unwrap());
    }
}

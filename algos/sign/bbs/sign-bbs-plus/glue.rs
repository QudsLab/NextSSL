//! BBS+ signature (Au, Susilo, Mu, SCN 2006; Camenisch, Drijvers, Lehmann 2016) of one or several messages. The scheme
//! steps follow hyperledger-archives/ursa commit c29fdaa96bbe, libzmix/bbs/src/signature.rs; the big-number or group
//! arithmetic is the crate named in algo.toml. Groups: BLS12-381, hash to curve: RFC 9380, hash: SHA-512.
//! `sign_messages` signs a list of messages with one signature.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{field_hashers::DefaultFieldHasher, Field, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha256, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const PK: Len = Len::fixed(96);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(112);
const CTX: Len = Len::fixed(0);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-sign-bbs-plus-v1";
type Pk = P2;
type Sk = Fr;
type Sig = (P1, Fr, Fr);

/// g1 + s h0 + sum of m_i h_i, with the bases from the hash to the curve.
fn base(msgs: &[&[u8]], s: &Fr) -> Result<P1> {
    let mut b = P1::generator() + hash1(&[b"g", b"0"])? * s;
    for (i, m) in msgs.iter().enumerate() {
        b += hash1(&[b"g", (i + 1).to_string().as_bytes()])? * scalar(&[b"m", m]);
    }
    Ok(b)
}

/// One signature over a list of messages.
pub fn sign_messages(sk: &Fr, msgs: &[&[u8]], rng: &mut dyn EntropySource) -> Result<Sig> {
    let (e, s) = (draw(rng)?, draw(rng)?);
    let i = (*sk + e)
        .inverse()
        .ok_or(Error::EntropyFailure("no inverse"))?;
    Ok((base(msgs, &s)? * i, e, s))
}

pub fn verify_messages(pk: &P2, msgs: &[&[u8]], sig: &Sig) -> Result<bool> {
    let g = P2::generator();
    Ok(!sig.0.is_zero() && e(&sig.0, &(*pk + g * sig.1)) == e(&base(msgs, &sig.2)?, &g))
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

/// Every part with its length in front.
fn join(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(&(p.len() as u32).to_be_bytes());
        v.extend_from_slice(p);
    }
    v
}

fn digest(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    h.update(join(&[LABEL]));
    h.update(join(parts));
    Zeroizing::new(h.finalize().into())
}

/// A number modulo the group order from a hash.
fn scalar(parts: &[&[u8]]) -> Fr {
    Fr::from_le_bytes_mod_order(&digest(parts)[..])
}

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

/// RFC 9380 hash to G1 (BLS12381G1_XMD:SHA-256_SSWU_RO_) with `LABEL` as the tag.
fn hash1(parts: &[&[u8]]) -> Result<P1> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P1, DefaultFieldHasher<Sha256, 128>, WBMap<g1::Config>>::new(LABEL)
        .and_then(|h| h.hash(&join(parts)))
        .map(Into::into)
        .map_err(bad)
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (pk, sk): (Pk, Sk) = {
        let x = draw(rng)?;
        (P2::generator() * x, x)
    };
    Ok((enc(&pk).to_vec(), enc(&sk)))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let sk: Sk = all(sk)?;
    let sig: Sig = { sign_messages(&sk, &[msg], rng)? };
    Ok(enc(&sig).to_vec())
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let pk: Pk = all(pk)?;
    let Ok(sig) = all::<Sig>(sig) else {
        return Ok(false);
    };
    verify_messages(&pk, &[msg], &sig)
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
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        SK.check("sk", sk.len())?;
        CTX.check("ctx", ctx.len())?;
        Signature::from_vec(sign(sk.as_bytes(), msg, rng)?, SIG)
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
            let sig = sign(&unhex(&v["sk_hex"]), &msg, &mut Stream(4)).unwrap();
            assert!(verify(&pk, &msg, &sig).unwrap(), "{}", v["id"]);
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
    fn several_messages() {
        let sk = Fr::from(77u8);
        let pk = P2::generator() * sk;
        let sig = sign_messages(&sk, &[b"a", b"b"], &mut Stream(3)).unwrap();
        assert!(verify_messages(&pk, &[b"a", b"b"], &sig).unwrap());
        assert!(!verify_messages(&pk, &[b"b", b"a"], &sig).unwrap());
        assert!(!verify_messages(&pk, &[b"a"], &sig).unwrap());
    }
}

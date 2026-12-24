//! Aggregate BLS signature (Boneh, Gentry, Lynn, Shacham, EUROCRYPT 2003) over BLS12-381. The scheme steps follow
//! supranational/blst commit b14d398b4fb1, src/aggregate.c; the big-number or group arithmetic is the crate named in
//! algo.toml. `aggregate` adds signatures of different messages, `verify_aggregate` checks them together. Ciphersuite
//! NUL of the CFRG draft, public keys in G1.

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

const PK: Len = Len::fixed(48);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(96);
const CTX: Len = Len::fixed(0);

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
/// The ciphersuite of the CFRG draft, public keys in G1.
const TAG: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

fn to_curve(msg: &[u8]) -> Result<P2> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P2, DefaultFieldHasher<Sha256, 128>, WBMap<g2::Config>>::new(TAG)
        .and_then(|h| h.hash(msg))
        .map(Into::into)
        .map_err(bad)
}

/// Adds signatures.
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

/// Checks one aggregate over `(public key, message)` pairs. The messages must all be different, which is what
/// stops rogue keys in this scheme.
pub fn verify_aggregate(all_: &[(&[u8], &[u8])], sig: &[u8]) -> Result<bool> {
    let mut messages: Vec<&[u8]> = all_.iter().map(|a| a.1).collect();
    messages.sort_unstable();
    if messages.is_empty() || messages.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::InvalidInput(
            "the messages must be different and at least one",
        ));
    }
    let mut left = Gt::zero();
    for (key, msg) in all_ {
        let y: P1 = all(key)?;
        if y.is_zero() {
            return Ok(false);
        }
        left += e(&y, &to_curve(msg)?);
    }
    let Ok(s) = all::<P2>(sig) else {
        return Ok(false);
    };
    Ok(left == e(&P1::generator(), &s))
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let x = draw(rng)?;
    Ok((enc(&(P1::generator() * x)).to_vec(), enc(&x)))
}

fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let x: Fr = all(sk)?;
    Ok(enc(&(to_curve(msg)? * x)).to_vec())
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let y: P1 = all(pk)?;
    let Ok(s) = all::<P2>(sig) else {
        return Ok(false);
    };
    Ok(!y.is_zero() && e(&y, &to_curve(msg)?) == e(&P1::generator(), &s))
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
    fn aggregates() {
        let k: Vec<_> = (1..4).map(|i| generate(&mut Stream(i)).unwrap()).collect();
        let m: [&[u8]; 3] = [b"a", b"b", b"c"];
        let sigs: Vec<_> = k
            .iter()
            .zip(m)
            .map(|(k, m)| sign(&k.1, m).unwrap())
            .collect();
        let agg = aggregate(&sigs.iter().map(|s| &s[..]).collect::<Vec<_>>()).unwrap();
        let mut list: Vec<(&[u8], &[u8])> = k.iter().zip(m).map(|(k, m)| (&k.0[..], m)).collect();
        assert!(verify_aggregate(&list, &agg).unwrap());
        assert!(!verify_aggregate(&list[1..], &agg).unwrap());
        list[0].1 = b"b";
        assert!(verify_aggregate(&list, &agg).is_err());
        list[0].1 = b"d";
        assert!(!verify_aggregate(&list, &agg).unwrap());
    }
}

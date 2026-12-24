//! Boneh-Boyen-Shacham short group signature (CRYPTO 2004). The scheme steps follow JHUISI/charm commit bf613cc70f9d,
//! charm/schemes/grpsig/groupsig_bgls04.py; the big-number or group arithmetic is the crate named in algo.toml. Groups:
//! BLS12-381, hash to curve: RFC 9380, hash: SHA-512. Any member signs for the group; only the manager can tell who it
//! was (`trace`).

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const PK: Len = Len::fixed(240);
const SK: Len = Len::fixed(320);
const SIG: Len = Len::fixed(336);
const CTX: Len = Len::fixed(0);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-group-short-bbs04-v1";
type Pk = (P1, P1, P1, P2);
type Sk = (Pk, P1, Fr);
type Sig = ((P1, P1, P1), Fr, (Fr, Fr, Fr, Fr, Fr));

/// The keys of the group manager: the two opening numbers and the issuing number.
pub type Manager = (Fr, Fr, Fr);

/// Makes a group: its public key and the keys of the manager.
pub fn setup(rng: &mut dyn EntropySource) -> Result<(Pk, Manager)> {
    let (h, x1, x2, g) = (
        P1::generator() * draw(rng)?,
        draw(rng)?,
        draw(rng)?,
        draw(rng)?,
    );
    let (Some(i1), Some(i2)) = (x1.inverse(), x2.inverse()) else {
        return Err(Error::EntropyFailure("zero key"));
    };
    Ok(((h, h * i1, h * i2, P2::generator() * g), (x1, x2, g)))
}

/// Issues the key of a new member.
pub fn member(pk: &Pk, manager: &Manager, rng: &mut dyn EntropySource) -> Result<Sk> {
    let x = draw(rng)?;
    let i = (manager.2 + x)
        .inverse()
        .ok_or(Error::EntropyFailure("no inverse"))?;
    Ok((*pk, P1::generator() * i, x))
}

/// The manager's opening of a signature: the point of the member key that made it.
pub fn trace(manager: &Manager, sig: &[u8]) -> Result<P1> {
    let (t, _, _): Sig = all(sig)?;
    Ok(t.2 - t.0 * manager.0 - t.1 * manager.1)
}

fn challenge(msg: &[u8], pk: &Pk, t: &(P1, P1, P1), a: &[P1; 2], r3: &Gt, b: &[P1; 2]) -> Fr {
    let parts = [
        enc(pk),
        enc(&t.0),
        enc(&t.1),
        enc(&t.2),
        enc(&a[0]),
        enc(&a[1]),
        enc(r3),
        enc(&b[0]),
        enc(&b[1]),
    ];
    let mut all: Vec<&[u8]> = vec![b"c", msg];
    all.extend(parts.iter().map(|p| &p[..]));
    scalar(&all)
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

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (pk, sk): (Pk, Sk) = {
        let (pk, manager) = setup(rng)?;
        (pk, member(&pk, &manager, rng)?)
    };
    Ok((enc(&pk).to_vec(), enc(&sk)))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let sk: Sk = all(sk)?;
    let sig: Sig = {
        let ((h, u, v, w), a, x) = sk;
        let (al, be) = (draw(rng)?, draw(rng)?);
        let t = (u * al, v * be, a + h * (al + be));
        let (ra, rb, rx, d1, d2) = (draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?);
        let g2 = P2::generator();
        let r3 = e(&(t.2 * rx - h * (d1 + d2)), &g2) - e(&(h * (ra + rb)), &w);
        let c = challenge(
            msg,
            &sk.0,
            &t,
            &[u * ra, v * rb],
            &r3,
            &[t.0 * rx - u * d1, t.1 * rx - v * d2],
        );
        (
            t,
            c,
            (
                ra + c * al,
                rb + c * be,
                rx + c * x,
                d1 + c * x * al,
                d2 + c * x * be,
            ),
        )
    };
    Ok(enc(&sig).to_vec())
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let pk: Pk = all(pk)?;
    let Ok(sig) = all::<Sig>(sig) else {
        return Ok(false);
    };
    let ((h, u, v, w), (t, c, (sa, sb, sx, s1, s2))) = (pk, sig);
    let g2 = P2::generator();
    let r3 = e(&(t.2 * sx - h * (s1 + s2) - P1::generator() * c), &g2)
        + e(&(t.2 * c - h * (sa + sb)), &w);
    let r12 = [u * sa - t.0 * c, v * sb - t.1 * c];
    Ok(c == challenge(
        msg,
        &pk,
        &t,
        &r12,
        &r3,
        &[t.0 * sx - u * s1, t.1 * sx - v * s2],
    ))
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
    fn manager_opens() {
        let (pk, manager) = setup(&mut Stream(1)).unwrap();
        let members: Vec<Sk> = (2..5)
            .map(|i| member(&pk, &manager, &mut Stream(i)).unwrap())
            .collect();
        for m in &members {
            let sig = sign(&enc(m), b"message", &mut Stream(9)).unwrap();
            assert!(verify(&enc(&pk), b"message", &sig).unwrap());
            assert_eq!(trace(&manager, &sig).unwrap(), m.1);
        }
    }
}

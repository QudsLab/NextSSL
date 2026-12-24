//! Sahai-Waters fuzzy identity-based encryption (EUROCRYPT 2005). The scheme steps follow JHUISI/charm commit
//! bf613cc70f9d, charm/schemes/ibenc/ibenc_sw05.py; the big-number or group arithmetic is the crate named in algo.toml.
//! The label is the noisy identity (such as a biometric template): decryption works when at least four fifths of the
//! bytes agree and the length is equal. The private key is the master key of the key authority; `extract` makes the key
//! of one user, and `decrypt` accepts either. The scheme encapsulates a random element of the target group; the data
//! part is a SHA-512 stream with a tag over header and data. Groups: BLS12-381 (the paper uses a symmetric pairing),
//! hash to curve: RFC 9380.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{field_hashers::DefaultFieldHasher, AdditiveGroup, Field, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use sha2::{Digest, Sha256, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-abe-fuzzy-ibe-sahai-waters-v1";
const MAX: usize = 1 << 16;
const LONG: Len = Len::range(1, 1 << 20);
const ID: Len = Len::range(1, 255);

/// Four fifths of the positions must agree.
fn needed(n: usize) -> usize {
    (4 * n).div_ceil(5)
}

/// One attribute per position: the position with its byte.
fn points(id: &[u8]) -> Result<Vec<P1>> {
    (0u8..)
        .zip(id.chunks(1))
        .map(|(i, b)| hash1(&[b"attribute", &[i], b]))
        .collect()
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

/// XORs `data` with a SHA-512 key stream.
fn stream(k: &[u8], data: &mut [u8]) {
    for (i, c) in (0u32..).zip(data.chunks_mut(64)) {
        let s = digest(&[b"stream", k, &i.to_be_bytes()]);
        c.iter_mut().zip(s.iter()).for_each(|(c, s)| *c ^= s);
    }
}

fn tag(k: &[u8], label: &[u8], c: &[u8]) -> [u8; 32] {
    let t = digest(&[b"tag", k, &digest(&[b"data", label, c])[..]]);
    std::array::from_fn(|i| t[i])
}

/// Encrypts the message under the encapsulated group element and binds `label`.
fn seal(secret: &[u8], label: &[u8], msg: &[u8]) -> Vec<u8> {
    let (k, mut c) = (digest(&[b"key", secret]), msg.to_vec());
    stream(&k[..], &mut c);
    let t = tag(&k[..], label, &c);
    c.extend_from_slice(&t);
    c
}

fn open(secret: &[u8], label: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let k = digest(&[b"key", secret]);
    let n = ct
        .len()
        .checked_sub(32)
        .ok_or(Error::AuthenticationFailed)?;
    let (c, t) = ct.split_at(n);
    if !nextssl_core::ct_eq(&tag(&k[..], label, c), t) {
        return Err(Error::AuthenticationFailed);
    }
    let mut m = Zeroizing::new(c.to_vec());
    stream(&k[..], &mut m);
    Ok(m)
}

/// The Lagrange factor of point `i` among the different points `ids`, at 0.
fn lagrange(ids: &[u64], i: u64) -> Fr {
    let others = || ids.iter().filter(|j| **j != i);
    let num: Fr = others().map(|j| Fr::from(*j)).product();
    let den: Fr = others().map(|j| Fr::from(*j) - Fr::from(i)).product();
    num * den.inverse().unwrap_or(Fr::ZERO)
}

type Pk = Gt;
type Msk = Fr;
type Key = (Vec<u8>, Vec<(P1, P2)>);
type Ct = (Vec<u8>, P2, Vec<P1>);

fn generate(rng: &mut dyn EntropySource) -> Result<(Pk, Msk)> {
    let a = draw(rng)?;
    let y = e(&P1::generator(), &P2::generator()) * a;
    Ok((y, a))
}

/// The private key of one user, made by the key authority (deterministic: the same user always gets the same key).
fn derive(msk: &Msk, id: &[u8]) -> Result<Key> {
    let secret = enc(msk);
    let mut n = 0u32;
    let mut random = || {
        n += 1;
        Ok(scalar(&[b"derive", &secret, id, &n.to_be_bytes()]))
    };
    let mut a = vec![*msk];
    for _ in 1..needed(id.len()) {
        a.push(random()?);
    }
    let mut parts = Vec::new();
    for (i, h) in (1u64..).zip(points(id)?) {
        let (r, x) = (random()?, Fr::from(i));
        let y = a.iter().rev().fold(Fr::ZERO, |v, a| v * x + a);
        parts.push((P1::generator() * y + h * r, P2::generator() * r));
    }
    Ok((id.to_vec(), parts))
}

fn encapsulate(
    pk: &Pk,
    id: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<(Ct, Zeroizing<Vec<u8>>)> {
    let s = draw(rng)?;
    let c = points(id)?.iter().map(|h| *h * s).collect();
    Ok(((id.to_vec(), P2::generator() * s, c), enc(&(*pk * s))))
}

fn decapsulate(key: &Key, _id: &[u8], c: &Ct) -> Result<Zeroizing<Vec<u8>>> {
    let n = key.0.len();
    if c.0.len() != n || c.2.len() != n || key.1.len() != n {
        return Err(Error::AuthenticationFailed);
    }
    let mut same: Vec<u64> = (1..=n as u64)
        .filter(|i| c.0[*i as usize - 1] == key.0[*i as usize - 1])
        .collect();
    if same.len() < needed(n) {
        return Err(Error::AuthenticationFailed);
    }
    same.truncate(needed(n));
    let mut k = Gt::zero();
    for i in &same {
        let (part, leaf) = (&key.1[*i as usize - 1], &c.2[*i as usize - 1]);
        k += (e(&part.0, &c.1) - e(leaf, &part.1)) * lagrange(&same, *i);
    }
    Ok(enc(&k))
}

/// The private key for one user from the master key; `decrypt` takes it in place of the master key.
pub fn extract(master: &[u8], id: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ID.check("label", id.len())?;
    let Some((0, msk)) = master.split_first().map(|(t, b)| (*t, b)) else {
        return Err(Error::InvalidInput("not a master key"));
    };
    let key = derive(&all(msk)?, id)?;
    Ok(Zeroizing::new(
        [&[1, id.len() as u8], id, &enc(&key)].concat(),
    ))
}

struct S;

impl Pke for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(LONG),
            sk: Some(LONG),
            ct: Some(LONG),
            out: Some(Len::range(0, MAX)),
            ctx: Some(ID),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk, msk) = generate(rng)?;
        let sk = Zeroizing::new([&[0], &enc(&msk)[..]].concat());
        Ok((
            PublicKey::from_bytes(&enc(&pk), LONG)?,
            PrivateKey::from_bytes(&sk, LONG)?,
        ))
    }

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        ID.check("label", label.len())?;
        Len::range(0, MAX).check("pt", pt.len())?;
        let (c, secret) = encapsulate(&all(pk.as_bytes())?, label, rng)?;
        let mut out = enc(&c).to_vec();
        // the header is bound to the data
        let body = seal(&secret, &out, pt);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        ID.check("label", label.len())?;
        let key: Key = match sk.as_bytes() {
            [0, msk @ ..] => derive(&all(msk)?, label)?,
            [1, n, rest @ ..] if rest.len() > usize::from(*n) => {
                let (id, key) = rest.split_at((*n).into());
                if id != label {
                    return Err(Error::AuthenticationFailed);
                }
                all(key)?
            }
            _ => return Err(Error::InvalidInput("malformed private key")),
        };
        let mut body = ct;
        let c: Ct = dec(&mut body).map_err(|_| Error::AuthenticationFailed)?;
        open(
            &decapsulate(&key, label, &c)?,
            &ct[..ct.len() - body.len()],
            body,
        )
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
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
            let sk = PrivateKey::from_bytes(&unhex(&v["sk_hex"]), LONG).unwrap();
            let m = S
                .decrypt(&sk, &unhex(&v["ct_hex"]), &unhex(&v["label_hex"]))
                .unwrap();
            assert_eq!(m[..], unhex(&v["msg_hex"]), "{}", v["id"]);
        }
    }

    #[test]
    fn round_trip() {
        let (pk, sk) = S.keygen(&mut Stream(5)).unwrap();
        for (to, good, bad) in [
            (&b"0123456789"[..], &b"0123456789"[..], &b"9123456780x"[..]),
            (&b"0123456789"[..], &b"01x34567y9"[..], &b"01x3x567y9"[..]),
        ] {
            for m in [&b""[..], b"message", &[7; 200]] {
                let mut ct = S.encrypt(&pk, m, to, &mut Stream(6)).unwrap();
                assert_eq!(S.decrypt(&sk, &ct, good).unwrap()[..], *m);
                assert_eq!(
                    S.decrypt(&sk, &ct, bad).unwrap_err(),
                    Error::AuthenticationFailed
                );
                let user =
                    PrivateKey::from_bytes(&extract(sk.as_bytes(), good).unwrap(), LONG).unwrap();
                assert_eq!(S.decrypt(&user, &ct, good).unwrap()[..], *m);
                assert!(S.decrypt(&user, &ct, bad).is_err());
                for i in [1, ct.len() / 2, ct.len() - 1] {
                    ct[i] ^= 1;
                    assert_eq!(
                        S.decrypt(&sk, &ct, good).unwrap_err(),
                        Error::AuthenticationFailed
                    );
                    ct[i] ^= 1;
                }
            }
        }
    }
}

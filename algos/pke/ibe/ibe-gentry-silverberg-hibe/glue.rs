//! Gentry-Silverberg hierarchical identity-based encryption (ASIACRYPT 2002). The scheme steps follow qantik/ratcheted
//! commit 7579eda6e5a1, primitives/hibe/gentry.go; the big-number or group arithmetic is the crate named in algo.toml.
//! The label is the path of the user, for example `com/example/alice` (up to 8 levels). The private key is the master
//! key of the key authority; `extract` makes the key of one user, and `decrypt` accepts either. The scheme encapsulates
//! a random element of the target group; the data part is a SHA-512 stream with a tag over header and data. Groups:
//! BLS12-381 (the paper uses a symmetric pairing), hash to curve: RFC 9380.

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
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use sha2::{Digest, Sha256, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-ibe-gentry-silverberg-hibe-v1";
const MAX: usize = 1 << 16;
const LONG: Len = Len::range(1, 1 << 20);
const ID: Len = Len::range(1, 255);
/// The deepest level.
const DEPTH: usize = 8;

/// The levels of a path `a/b/c`.
fn levels(id: &[u8]) -> Result<Vec<&[u8]>> {
    let v: Vec<&[u8]> = id.split(|b| *b == b'/').collect();
    if v.len() > DEPTH || v.iter().any(|x| x.is_empty()) {
        return Err(Error::InvalidInput(
            "the identity is a path of 1 to 8 names",
        ));
    }
    Ok(v)
}

/// `a`, `a/b`, `a/b/c` for the path `a/b/c`.
fn prefixes(id: &[u8]) -> Result<Vec<&[u8]>> {
    let mut end = 0;
    let cut = |l: &[u8]| {
        end += l.len() + 1;
        &id[..end - 1]
    };
    Ok(levels(id)?.into_iter().map(cut).collect())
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

type Pk = P2;
type Msk = Fr;
type Key = (P1, Vec<P2>);
type Ct = (P2, Vec<P1>);

fn generate(rng: &mut dyn EntropySource) -> Result<(Pk, Msk)> {
    let s = draw(rng)?;
    Ok((P2::generator() * s, s))
}

/// The private key of one user, made by the key authority (deterministic: the same user always gets the same key).
fn derive(msk: &Msk, id: &[u8]) -> Result<Key> {
    let n = levels(id)?.len();
    let (mut key, mut s, mut q) = (P1::zero(), *msk, Vec::new());
    for (i, p) in prefixes(id)?.iter().enumerate() {
        key += hash1(&[b"id", p])? * s;
        s = scalar(&[b"derive", &enc(msk), p]);
        if i + 1 < n {
            q.push(P2::generator() * s);
        }
    }
    Ok((key, q))
}

fn encapsulate(
    pk: &Pk,
    id: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<(Ct, Zeroizing<Vec<u8>>)> {
    let r = draw(rng)?;
    let p = prefixes(id)?
        .iter()
        .map(|p| hash1(&[b"id", p]))
        .collect::<Result<Vec<P1>>>()?;
    let u = p[1..].iter().map(|p| *p * r).collect();
    Ok(((P2::generator() * r, u), enc(&(e(&p[0], pk) * r))))
}

fn decapsulate(key: &Key, _id: &[u8], c: &Ct) -> Result<Zeroizing<Vec<u8>>> {
    if c.1.len() != key.1.len() {
        return Err(Error::AuthenticationFailed);
    }
    let rest: Gt = c.1.iter().zip(&key.1).map(|(u, q)| e(u, q)).sum();
    Ok(enc(&(e(&key.0, &c.0) - rest)))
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
            (&b"com"[..], &b"com"[..], &b"org"[..]),
            (
                &b"com/example/alice"[..],
                &b"com/example/alice"[..],
                &b"com/example"[..],
            ),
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

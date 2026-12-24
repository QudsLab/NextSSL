//! FAME ciphertext-policy attribute-based encryption (Agrawal, Chase, CCS 2017). The scheme steps follow
//! fentec-project/gofe commit ccc7482d20ef, abe/fame.go; the big-number or group arithmetic is the crate named in
//! algo.toml. The label is the access formula for encryption, such as `(doctor and surgery) or 2 of (a, b, c)`, and the
//! list of attributes of the user for decryption. The private key is the master key of the key authority; `extract`
//! makes the key of one user, and `decrypt` accepts either. The scheme encapsulates a random element of the target
//! group; the data part is a SHA-512 stream with a tag over header and data. Groups: BLS12-381 (the paper uses a
//! symmetric pairing), hash to curve: RFC 9380. Every attribute should appear once in a formula.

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
const LABEL: &[u8] = b"nextssl-abe-gofe-fame-v1";
const MAX: usize = 1 << 16;
const LONG: Len = Len::range(1, 1 << 20);
const ID: Len = Len::range(1, 255);

/// The share-generating matrix of the formula: one row per word, the secret in the first column.
fn matrix(tree: &Node) -> Result<Vec<Vec<Fr>>> {
    let mut rows = vec![Vec::new(); words(tree).len()];
    let mut j = 0u32;
    loop {
        let (mut n, mut out) = (0u32, Vec::new());
        let mut unit = || {
            n += 1;
            Ok(Fr::from(u8::from(n == j)))
        };
        share(tree, Fr::from(u8::from(j == 0)), &mut unit, &mut out)?;
        rows.iter_mut().zip(out).for_each(|(r, (_, x))| r.push(x));
        if j == n {
            return if n < 256 {
                Ok(rows)
            } else {
                Err(Error::InvalidInput("the policy is too large"))
            };
        }
        j += 1;
    }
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

/// A monotone access formula: a word, or "k of these parts".
enum Node {
    Word(String),
    Gate(usize, Vec<Node>),
}

/// Parses `a and (b or c)` and `2 of (a, b, c)`; "and" binds stronger than "or".
fn policy(text: &[u8]) -> Result<Node> {
    let bad = Error::InvalidInput("the policy cannot be parsed");
    let Ok(s) = std::str::from_utf8(text) else {
        return Err(bad);
    };
    let s = s
        .replace('(', " ( ")
        .replace(')', " ) ")
        .replace(',', " , ");
    let words: Vec<&str> = s.split_whitespace().collect();
    let mut at = 0;
    match chain(&words, &mut at, 0, "or") {
        Some(n) if at == words.len() => Ok(n),
        _ => Err(bad),
    }
}

fn chain(w: &[&str], at: &mut usize, depth: usize, word: &str) -> Option<Node> {
    let mut parts = Vec::new();
    loop {
        parts.push(if word == "or" {
            chain(w, at, depth, "and")?
        } else {
            part(w, at, depth)?
        });
        if w.get(*at) != Some(&word) {
            break;
        }
        *at += 1;
    }
    if parts.len() == 1 {
        return parts.pop();
    }
    Some(Node::Gate(
        if word == "or" { 1 } else { parts.len() },
        parts,
    ))
}

fn part(w: &[&str], at: &mut usize, depth: usize) -> Option<Node> {
    let first = *w.get(*at)?;
    *at += 1;
    if matches!(first, "and" | "or" | "of" | ")" | ",") || depth > 16 {
        return None;
    }
    if first == "(" {
        let n = chain(w, at, depth + 1, "or")?;
        *at += 1;
        return (w.get(*at - 1) == Some(&")")).then_some(n);
    }
    if w.get(*at) != Some(&"of") {
        return Some(Node::Word(first.into()));
    }
    let k: usize = first.parse().ok()?;
    *at += 1;
    if w.get(*at) != Some(&"(") {
        return None;
    }
    let mut parts = Vec::new();
    while w.get(*at) != Some(&")") {
        *at += 1;
        parts.push(chain(w, at, depth + 1, "or")?);
        if !matches!(w.get(*at), Some(&")" | &",")) {
            return None;
        }
    }
    *at += 1;
    (1..=parts.len())
        .contains(&k)
        .then_some(Node::Gate(k, parts))
}

/// Shares `secret` over the formula with Shamir polynomials; the leaves are appended in text order.
fn share(
    n: &Node,
    secret: Fr,
    random: &mut dyn FnMut() -> Result<Fr>,
    out: &mut Vec<(String, Fr)>,
) -> Result<()> {
    match n {
        Node::Word(w) => out.push((w.clone(), secret)),
        Node::Gate(k, parts) => {
            let mut a = vec![secret];
            for _ in 1..*k {
                a.push(random()?);
            }
            for (i, p) in (1u64..).zip(parts) {
                let y = a.iter().rev().fold(Fr::ZERO, |v, a| v * Fr::from(i) + a);
                share(p, y, random, out)?;
            }
        }
    }
    Ok(())
}

/// The leaves (by position) and factors that rebuild the secret from the attributes, if they satisfy the formula.
fn choose(n: &Node, has: &dyn Fn(&str) -> bool, pos: &mut usize) -> Option<Vec<(usize, Fr)>> {
    match n {
        Node::Word(w) => {
            *pos += 1;
            has(w).then(|| vec![(*pos - 1, Fr::ONE)])
        }
        Node::Gate(k, parts) => {
            let mut good: Vec<(u64, Vec<(usize, Fr)>)> = Vec::new();
            for (i, p) in (1u64..).zip(parts) {
                if let Some(c) = choose(p, has, pos) {
                    good.push((i, c));
                }
            }
            if good.len() < *k {
                return None;
            }
            good.truncate(*k);
            let ids: Vec<u64> = good.iter().map(|g| g.0).collect();
            let mut out = Vec::new();
            for (i, c) in good {
                let l = lagrange(&ids, i);
                out.extend(c.into_iter().map(|(p, x)| (p, x * l)));
            }
            Some(out)
        }
    }
}

/// The Lagrange factor of point `i` among the different points `ids`, at 0.
fn lagrange(ids: &[u64], i: u64) -> Fr {
    let others = || ids.iter().filter(|j| **j != i);
    let num: Fr = others().map(|j| Fr::from(*j)).product();
    let den: Fr = others().map(|j| Fr::from(*j) - Fr::from(i)).product();
    num * den.inverse().unwrap_or(Fr::ZERO)
}

/// The set of attributes in a list separated by commas or blanks. The words of a formula are accepted too.
fn attributes(text: &[u8]) -> Result<Vec<String>> {
    let s =
        std::str::from_utf8(text).map_err(|_| Error::InvalidInput("attributes are not UTF-8"))?;
    let cut = |c: char| c.is_whitespace() || "(),".contains(c);
    let mut v: Vec<String> = s
        .split(cut)
        .filter(|w| !matches!(*w, "" | "and" | "or" | "of"))
        .map(Into::into)
        .collect();
    v.sort();
    v.dedup();
    if v.is_empty() {
        return Err(Error::InvalidInput("no attributes"));
    }
    Ok(v)
}

/// The words of the formula in text order.
fn words(n: &Node) -> Vec<&str> {
    match n {
        Node::Word(w) => vec![w],
        Node::Gate(_, parts) => parts.iter().flat_map(words).collect(),
    }
}

type Pk = (P2, P2, Gt, Gt);
type Msk = (Fr, Fr, Fr, Fr, Vec<Fr>);
type Key = (Vec<P2>, Vec<P1>, Vec<(Vec<u8>, Vec<P1>)>);
type Ct = (Vec<u8>, Vec<P2>, Vec<Vec<P1>>);

fn generate(rng: &mut dyn EntropySource) -> Result<(Pk, Msk)> {
    let (a1, a2, b1, b2) = (draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?);
    let d = vec![draw(rng)?, draw(rng)?, draw(rng)?];
    let (g, one) = (P2::generator(), e(&P1::generator(), &P2::generator()));
    let pk = (
        g * a1,
        g * a2,
        one * (d[0] * a1 + d[2]),
        one * (d[1] * a2 + d[2]),
    );
    Ok((pk, (a1, a2, b1, b2, d)))
}

/// The private key of one user, made by the key authority (deterministic: the same user always gets the same key).
fn derive(msk: &Msk, id: &[u8]) -> Result<Key> {
    let secret = enc(msk);
    let mut n = 0u32;
    let mut random = || {
        n += 1;
        Ok(scalar(&[b"derive", &secret, id, &n.to_be_bytes()]))
    };
    let (a1, a2, b1, b2, d) = msk;
    let (Some(i1), Some(i2), 3) = (a1.inverse(), a2.inverse(), d.len()) else {
        return Err(Error::InvalidInput("bad master key"));
    };
    let (r1, r2) = (random()?, random()?);
    let k = [*b1 * r1, *b2 * r2, r1 + r2];
    let part = |name: &[&[u8]], s: Fr| -> Result<Vec<P1>> {
        let mut out = Vec::new();
        for (t, a) in [(0, i1), (1, i2)] {
            let mut sum = P1::generator() * s;
            for (l, k) in (0u8..).zip(&k) {
                sum += hash1(&[&[&b"h"[..]], name, &[&[l], &[t]]].concat())? * k;
            }
            out.push(sum * a);
        }
        out.push(P1::generator() * -s);
        Ok(out)
    };
    let mut first = part(&[b"", &[0]], random()?)?;
    first
        .iter_mut()
        .zip(d)
        .for_each(|(k, d)| *k += P1::generator() * d);
    let mut parts = Vec::new();
    for w in attributes(id)? {
        parts.push((w.as_bytes().to_vec(), part(&[w.as_bytes()], random()?)?));
    }
    Ok((
        k.iter().map(|k| P2::generator() * k).collect(),
        first,
        parts,
    ))
}

fn encapsulate(
    pk: &Pk,
    id: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<(Ct, Zeroizing<Vec<u8>>)> {
    let tree = policy(id)?;
    let rows = matrix(&tree)?;
    let (s1, s2) = (draw(rng)?, draw(rng)?);
    let h = |name: &[&[u8]]| -> Result<Vec<P1>> {
        let one = |l: u8, t: u8| hash1(&[&[&b"h"[..]], name, &[&[l], &[t]]].concat());
        (0..3)
            .map(|l| Ok(one(l, 0)? * s1 + one(l, 1)? * s2))
            .collect()
    };
    let columns = (0..rows.first().map_or(0, Vec::len))
        .map(|j| h(&[b"", &[j as u8]]))
        .collect::<Result<Vec<_>>>()?;
    let mut c = Vec::new();
    for (w, row) in words(&tree).iter().zip(&rows) {
        let mut v = h(&[w.as_bytes()])?;
        for (m, column) in row.iter().zip(&columns).filter(|x| *x.0 != Fr::ZERO) {
            v.iter_mut().zip(column).for_each(|(v, c)| *v += *c * m);
        }
        c.push(v);
    }
    let first = vec![pk.0 * s1, pk.1 * s2, P2::generator() * (s1 + s2)];
    Ok(((id.to_vec(), first, c), enc(&(pk.2 * s1 + pk.3 * s2))))
}

fn decapsulate(key: &Key, _id: &[u8], c: &Ct) -> Result<Zeroizing<Vec<u8>>> {
    let tree = policy(&c.0)?;
    let names = words(&tree);
    if names.len() != c.2.len() {
        return Err(Error::AuthenticationFailed);
    }
    let find = |w: &str| {
        key.2
            .iter()
            .find(|k| k.0 == w.as_bytes())
            .ok_or(Error::AuthenticationFailed)
    };
    let used = choose(&tree, &|w| find(w).is_ok(), &mut 0).ok_or(Error::AuthenticationFailed)?;
    if [c.1.len(), key.0.len(), key.1.len()] != [3; 3]
        || c.2.iter().any(|c| c.len() != 3)
        || key.2.iter().any(|k| k.1.len() != 3)
    {
        return Err(Error::AuthenticationFailed);
    }
    let mut k = Gt::zero();
    for l in 0..3 {
        let (mut a, mut b) = (P1::zero(), key.1[l]);
        for (i, f) in &used {
            a += c.2[*i][l] * f;
            b += find(names[*i])?.1[l] * f;
        }
        k += e(&b, &c.1[l]) - e(&a, &key.0[l]);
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
            (&b"alice"[..], &b"alice"[..], &b"bob"[..]),
            (
                &b"(doctor and surgery) or 2 of (a, b, c)"[..],
                &b"doctor, surgery"[..],
                &b"doctor, a"[..],
            ),
            (
                &b"(doctor and surgery) or 2 of (a, b, c)"[..],
                &b"b,c"[..],
                &b"surgery"[..],
            ),
            (&b"a and b and (c or d)"[..], &b"a b d"[..], &b"a b"[..]),
            (&b"x or y and z"[..], &b"x"[..], &b"y"[..]),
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

    #[test]
    fn formulas() {
        for bad in [
            "",
            "a and",
            "(a",
            "a)",
            "4 of (a, b)",
            "0 of (a)",
            "a b",
            "2 of a",
            "of",
        ] {
            assert!(policy(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(policy("(".repeat(5000).as_bytes()).is_err());
    }
}

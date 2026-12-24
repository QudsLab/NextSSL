//! ZKB++ proof of a circuit. The scheme steps follow microsoft/Picnic commit 192cc046744a, picnic_impl.c (Commit,
//! prove, verify), with an arithmetic circuit in place of LowMC and the Fiat-Shamir transform; the big-number or group
//! arithmetic is the crate named in algo.toml. Parameters: a rank-1 constraint system over the scalar field of
//! BLS12-381 (public inputs, variables, rows of linear combinations), or nothing for x^3 + x + 5 = y; the setup is the
//! same bytes, there is no secret in it. Statement: the public inputs. Witness: the private values. The three players
//! share the private values and compute a * b - c of every row, which must be zero. 219 rounds.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-zkb-plus-plus-v1";
/// A linear combination: variables with coefficients. Variable 0 is the constant one, then come the public inputs.
type Lc = Vec<(u32, Fr)>;
/// Public inputs, all variables (with the constant), rows a * b = c.
type Circuit = (u32, u32, Vec<(Lc, Lc, Lc)>);

/// The circuit of the parameters; without parameters x^3 + x + 5 = y with public y and private x, x^2, x^3.
fn circuit(params: &[u8]) -> Result<Circuit> {
    let one = |i: u32| vec![(i, Fr::ONE)];
    if params.is_empty() {
        let last = vec![(4, Fr::ONE), (2, Fr::ONE), (0, Fr::from(5u64))];
        return Ok((
            1,
            5,
            vec![
                (one(2), one(2), one(3)),
                (one(3), one(2), one(4)),
                (last, one(0), one(1)),
            ],
        ));
    }
    let c: Circuit = all(params)?;
    let fits = |l: &Lc| l.iter().all(|(i, _)| *i < c.1);
    let sizes = c.0 < c.1 && c.1 <= 1 << 16 && (1..=1 << 16).contains(&c.2.len());
    if !sizes || !c.2.iter().all(|r| fits(&r.0) && fits(&r.1) && fits(&r.2)) {
        return Err(Error::InvalidInput("the circuit is not well formed"));
    }
    Ok(c)
}

fn dot(l: &Lc, z: &[Fr]) -> Fr {
    l.iter().map(|(i, c)| z[*i as usize] * c).sum()
}

/// The public inputs of a statement.
fn public(c: &Circuit, statement: &[u8]) -> Result<Vec<Fr>> {
    let v: Vec<Fr> = all(statement)?;
    if v.len() != c.0 as usize {
        return Err(Error::InvalidInput("wrong number of public inputs"));
    }
    Ok(v)
}

/// The values of all variables; every row must hold.
fn assignment(c: &Circuit, statement: &[u8], witness: &[u8]) -> Result<Zeroizing<Vec<Fr>>> {
    let mut z = Zeroizing::new(vec![Fr::ONE]);
    z.extend(public(c, statement)?);
    z.extend(all::<Vec<Fr>>(witness)?);
    if z.len() != c.1 as usize
        || !c
            .2
            .iter()
            .all(|(a, b, o)| dot(a, &z) * dot(b, &z) == dot(o, &z))
    {
        return Err(Error::InvalidInput(
            "the witness does not satisfy the circuit",
        ));
    }
    Ok(z)
}

type Hash = [u8; 32];

fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = [0u8; 32];
    h.copy_from_slice(&digest(parts)[..32]);
    h
}

/// The public part of the assignment: the constant one, the inputs, and zero for the private values.
fn known(c: &Circuit, x: &[Fr]) -> Vec<Fr> {
    let mut z = vec![Fr::ONE];
    z.extend_from_slice(x);
    z.resize(c.1 as usize, Fr::ZERO);
    z
}

/// `n` numbers from a seed.
fn tape(salt: &Hash, seed: &Hash, what: &[u8], n: usize) -> Zeroizing<Vec<Fr>> {
    Zeroizing::new(
        (0..n as u32)
            .map(|i| scalar(&[what, salt, seed, &i.to_be_bytes()]))
            .collect(),
    )
}

fn seed(rng: &mut dyn EntropySource) -> Result<Zeroizing<Hash>> {
    let mut s = Zeroizing::new([0u8; 32]);
    rng.fill(&mut s[..])?;
    Ok(s)
}

/// Rounds: a cheating prover passes one with probability 2/3.
const ROUNDS: usize = 219;

/// The assignment as player `i` sees it: only player 0 adds the public values.
fn view(c: &Circuit, x: &[Fr], i: usize, w: &[Fr]) -> Zeroizing<Vec<Fr>> {
    let mut z = if i == 0 {
        known(c, x)
    } else {
        vec![Fr::ZERO; c.1 as usize]
    };
    let at = c.0 as usize + 1;
    z[at..].copy_from_slice(w);
    Zeroizing::new(z)
}

/// The (2, 3)-decomposition of the products: the share of one player from the views and the randomness of this player
/// and the next one.
fn products(c: &Circuit, z: [&[Fr]; 2], r: [&[Fr]; 2]) -> Vec<Fr> {
    let row = |(i, (a, b, _)): (usize, &(Lc, Lc, Lc))| {
        let ([a0, a1], [b0, b1]) = (z.map(|z| dot(a, z)), z.map(|z| dot(b, z)));
        a0 * b0 + a1 * b0 + a0 * b1 + r[0][i] - r[1][i]
    };
    c.2.iter().enumerate().map(row).collect()
}

/// The output share: product minus right side.
fn output(c: &Circuit, z: &[Fr], m: &[Fr]) -> Vec<Fr> {
    c.2.iter().zip(m).map(|(r, m)| *m - dot(&r.2, z)).collect()
}

/// One challenge from 0 to 2 for each round.
fn trits(h: &[u8]) -> Vec<usize> {
    let mut o = Vec::with_capacity(ROUNDS);
    let mut n = 0u32;
    while o.len() < ROUNDS {
        let block = hash(&[b"challenge", h, &n.to_be_bytes()]);
        o.extend(
            block
                .iter()
                .filter(|b| **b < 255)
                .map(|b| usize::from(b % 3)),
        );
        n += 1;
    }
    o.truncate(ROUNDS);
    o
}

/// Seeds of the two opened players, the input share of the third player when it is opened, the products of the second
/// opened player, the commitment of the closed one.
type Round = ((Hash, Hash), Vec<Fr>, Vec<Fr>, Hash);

fn commit(salt: &Hash, round: usize, seed: &Hash, w: &[Fr], m: &[Fr]) -> Hash {
    let v = Zeroizing::new((w.to_vec(), m.to_vec()));
    hash(&[
        b"commit",
        salt,
        &(round as u32).to_be_bytes(),
        seed,
        &enc(&*v),
    ])
}

fn absorb(t: &mut Vec<u8>, y: &[Vec<Fr>; 3], c: &[Hash; 3]) {
    y.iter().for_each(|y| t.extend_from_slice(&enc(y)));
    c.iter().for_each(|c| t.extend_from_slice(c));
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
wire!(Fr u32);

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

fn setup(params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    circuit(params)?;
    let _ = rng;
    Ok(params.to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let c = circuit(setup)?;
    let z = assignment(&c, statement, witness)?;
    let x = public(&c, statement)?;
    let w = &z[c.0 as usize + 1..];
    let salt = *seed(rng)?;
    let mut t = Vec::new();
    let mut all = Vec::new();
    for k in 0..ROUNDS {
        let seeds = [seed(rng)?, seed(rng)?, seed(rng)?];
        let (a, b) = (
            tape(&salt, &seeds[0], b"input", w.len()),
            tape(&salt, &seeds[1], b"input", w.len()),
        );
        let last = w
            .iter()
            .zip(a.iter().zip(b.iter()))
            .map(|(w, (a, b))| *w - a - b)
            .collect();
        let shares = [a, b, Zeroizing::new(last)];
        let z = [0, 1, 2].map(|i| view(&c, &x, i, &shares[i]));
        let r = [0, 1, 2].map(|i| tape(&salt, &seeds[i], b"product", c.2.len()));
        let next = [1, 2, 0];
        let m = [0, 1, 2].map(|i| products(&c, [&z[i], &z[next[i]]], [&r[i], &r[next[i]]]));
        let y = [0, 1, 2].map(|i| output(&c, &z[i], &m[i]));
        let com = [0, 1, 2].map(|i| commit(&salt, k, &seeds[i], &shares[i], &m[i]));
        absorb(&mut t, &y, &com);
        all.push((seeds, shares, m, com));
    }
    let h = hash(&[b"transcript", setup, statement, &salt, &t]);
    let mut rounds: Vec<Round> = Vec::new();
    for (e, (seeds, shares, m, com)) in trits(&h).into_iter().zip(all) {
        let f = (e + 1) % 3;
        let third = if e == 0 {
            Vec::new()
        } else {
            shares[2].to_vec()
        };
        rounds.push((
            (*seeds[e], *seeds[f]),
            third,
            m[f].clone(),
            com[(e + 2) % 3],
        ));
    }
    Ok(enc(&(salt, h, rounds)).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuit(setup)?;
    let x = public(&c, statement)?;
    let (private, m) = ((c.1 - c.0 - 1) as usize, c.2.len());
    let (salt, h, rounds): (Hash, Hash, Vec<Round>) = all(proof)?;
    if rounds.len() != ROUNDS {
        return Ok(false);
    }
    let mut t = Vec::new();
    for (k, (e, (seeds, third, mf, closed))) in trits(&h).into_iter().zip(&rounds).enumerate() {
        let (f, g) = ((e + 1) % 3, (e + 2) % 3);
        if mf.len() != m || third.len() != if e == 0 { 0 } else { private } {
            return Ok(false);
        }
        let seeds = [seeds.0, seeds.1];
        let part = |i: usize, s: &Hash| {
            if i == 2 {
                Zeroizing::new(third.clone())
            } else {
                tape(&salt, s, b"input", private)
            }
        };
        let w = [part(e, &seeds[0]), part(f, &seeds[1])];
        let z = [view(&c, &x, e, &w[0]), view(&c, &x, f, &w[1])];
        let r = [0, 1].map(|i| tape(&salt, &seeds[i], b"product", m));
        let me = products(&c, [&z[0], &z[1]], [&r[0], &r[1]]);
        let (mut y, mut com) = ([const { Vec::new() }; 3], [[0u8; 32]; 3]);
        (y[e], y[f]) = (output(&c, &z[0], &me), output(&c, &z[1], mf));
        y[g] = y[e].iter().zip(&y[f]).map(|(a, b)| -(*a + b)).collect();
        com[e] = commit(&salt, k, &seeds[0], &w[0], &me);
        com[f] = commit(&salt, k, &seeds[1], &w[1], mf);
        com[g] = *closed;
        absorb(&mut t, &y, &com);
    }
    Ok(h == hash(&[b"transcript", setup, statement, &salt, &t]))
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        setup(params, rng)
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        prove(setup, statement, witness, rng)
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        verify(setup, statement, proof)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Zk>> {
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
            let [p, st, w, proof] =
                ["setup_hex", "statement_hex", "witness_hex", "proof_hex"].map(|k| unhex(&v[k]));
            assert!(verify(&p, &st, &proof).unwrap(), "{}", v["id"]);
            let mut mine = prove(&p, &st, &w, &mut Stream(3)).unwrap();
            assert!(verify(&p, &st, &mine).unwrap(), "{}", v["id"]);
            for i in [0, mine.len() / 2, mine.len() - 1] {
                mine[i] ^= 1;
                assert!(
                    !verify(&p, &st, &mine).unwrap_or(false),
                    "{} byte {i}",
                    v["id"]
                );
                mine[i] ^= 1;
            }
            assert!(!verify(&p, &st, &mine[1..]).unwrap_or(false));
            let mut other = st.clone();
            if let Some(b) = other.last_mut() {
                *b ^= 1;
                assert!(!verify(&p, &other, &mine).unwrap_or(false));
            }
        }
    }

    #[test]
    fn setup_works() {
        assert!(setup(&[], &mut Stream(8)).is_ok());
        assert!(!verify(&setup(&[], &mut Stream(8)).unwrap(), &[7; 40], &[9; 77]).unwrap_or(false));
    }

    #[test]
    fn default_circuit() {
        // 3^3 + 3 + 5 = 35
        let [st, w] = [&[35][..], &[3, 9, 27]]
            .map(|v| enc(&v.iter().map(|x| Fr::from(*x as u64)).collect::<Vec<_>>()));
        let mut proof = prove(&[], &st, &w, &mut Stream(4)).unwrap();
        assert!(verify(&[], &st, &proof).unwrap());
        for i in (0..proof.len()).step_by(proof.len() / 40) {
            proof[i] ^= 1;
            assert!(!verify(&[], &st, &proof).unwrap_or(false), "byte {i}");
            proof[i] ^= 1;
        }
        let bad = enc(&[3u64, 9, 28].map(Fr::from).to_vec());
        assert!(prove(&[], &st, &bad, &mut Stream(4)).is_err());
    }
}

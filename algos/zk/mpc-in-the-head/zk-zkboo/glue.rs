//! ZKBoo proof of a circuit with the (2, 3)-decomposition. The scheme steps follow Sobuno/ZKBoo commit beecb45fa376,
//! MPC_SHA1/MPC_SHA1.c, MPC_SHA1_VERIFIER.c and shared.h, with an arithmetic circuit in place of SHA-1; the big-number
//! or group arithmetic is the crate named in algo.toml. Parameters: a rank-1 constraint system over the scalar field of
//! BLS12-381 (public inputs, variables, rows of linear combinations), or nothing for x^3 + x + 5 = y; the setup is the
//! same bytes, there is no secret in it. Statement: the public inputs. Witness: the private values. The three players
//! share the private values and compute a * b - c of every row, which must be zero. 219 rounds.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-zkboo-v1";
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

/// Shares of the private values and of the products.
type View = (Vec<Fr>, Vec<Fr>);
/// Output shares and commitments of the three players; seeds and views of the two opened ones.
type Round = (Vec<Vec<Fr>>, (Hash, Hash, Hash), (Hash, Hash), (View, View));
/// Output shares, commitments, seeds and views of all three players.
type Played = (Vec<Vec<Fr>>, [Hash; 3], [Hash; 3], [View; 3]);

fn commit(salt: &Hash, round: usize, seed: &Hash, v: &View) -> Hash {
    hash(&[
        b"commit",
        salt,
        &(round as u32).to_be_bytes(),
        seed,
        &enc(v),
    ])
}

fn absorb(t: &mut Vec<u8>, y: &[Vec<Fr>], c: &[Hash; 3]) {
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

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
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
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for _ in w {
            a.push(draw(rng)?);
            b.push(draw(rng)?);
        }
        let last = w
            .iter()
            .zip(a.iter().zip(&b))
            .map(|(w, (a, b))| *w - a - b)
            .collect();
        let shares = Zeroizing::new([a, b, last]);
        let z = [0, 1, 2].map(|i| view(&c, &x, i, &shares[i]));
        let r = [0, 1, 2].map(|i| tape(&salt, &seeds[i], b"product", c.2.len()));
        let next = [1, 2, 0];
        let views = [0, 1, 2].map(|i| {
            (
                shares[i].clone(),
                products(&c, [&z[i], &z[next[i]]], [&r[i], &r[next[i]]]),
            )
        });
        let y = [0, 1, 2].map(|i| output(&c, &z[i], &views[i].1)).to_vec();
        let com = [0, 1, 2].map(|i| commit(&salt, k, &seeds[i], &views[i]));
        absorb(&mut t, &y, &com);
        all.push((y, com, seeds.map(|s| *s), views));
    }
    let h = hash(&[b"transcript", setup, statement, &salt, &t]);
    let reveal = |(e, (y, com, s, v)): (usize, Played)| {
        let f = (e + 1) % 3;
        let round: Round = (y, com.into(), (s[e], s[f]), (v[e].clone(), v[f].clone()));
        round
    };
    let rounds: Vec<Round> = trits(&h).into_iter().zip(all).map(reveal).collect();
    Ok(enc(&(salt, rounds)).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuit(setup)?;
    let x = public(&c, statement)?;
    let (private, m) = ((c.1 - c.0 - 1) as usize, c.2.len());
    let (salt, rounds): (Hash, Vec<Round>) = all(proof)?;
    if rounds.len() != ROUNDS {
        return Ok(false);
    }
    let mut t = Vec::new();
    rounds
        .iter()
        .for_each(|r| absorb(&mut t, &r.0, &r.1.into()));
    let h = hash(&[b"transcript", setup, statement, &salt, &t]);
    for (k, (e, (y, com, seeds, v))) in trits(&h).into_iter().zip(&rounds).enumerate() {
        let f = (e + 1) % 3;
        let (com, seeds, v): ([Hash; 3], [Hash; 2], [&View; 2]) =
            ((*com).into(), (*seeds).into(), [&v.0, &v.1]);
        if y.len() != 3
            || y.iter().any(|y| y.len() != m)
            || v.iter().any(|v| v.0.len() != private || v.1.len() != m)
        {
            return Ok(false);
        }
        let zero = (0..m).all(|i| y[0][i] + y[1][i] + y[2][i] == Fr::ZERO);
        let bound = com[e] == commit(&salt, k, &seeds[0], v[0])
            && com[f] == commit(&salt, k, &seeds[1], v[1]);
        let (a, b) = (view(&c, &x, e, &v[0].0), view(&c, &x, f, &v[1].0));
        let r = [0, 1].map(|i| tape(&salt, &seeds[i], b"product", m));
        let honest = v[0].1 == products(&c, [&a, &b], [&r[0], &r[1]]);
        if !zero
            || !bound
            || !honest
            || y[e] != output(&c, &a, &v[0].1)
            || y[f] != output(&c, &b, &v[1].1)
        {
            return Ok(false);
        }
    }
    Ok(true)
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

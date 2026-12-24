//! Limbo proof of a circuit: MPC in the head with a compressed check of the products. The scheme steps follow
//! KULeuven-COSIC/Limbo commit 29eb7ae6746a, limbo.cpp, with compression factor 2, over the scalar field of BLS12-381
//! with an arithmetic circuit in place of the binary one and plain lists of seeds in place of the seed tree; the
//! big-number or group arithmetic is the crate named in algo.toml. Parameters: a rank-1 constraint system over the
//! scalar field of BLS12-381 (public inputs, variables, rows of linear combinations), or nothing for x^3 + x + 5 = y;
//! the setup is the same bytes, there is no secret in it. Statement: the public inputs. Witness: the private values.
//! The three players share the private values and compute a * b - c of every row, which must be zero. 16 players, 32
//! repetitions.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-limbo-v1";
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

/// Repetitions and players: a cheating prover passes one repetition with probability 1/16.
const RUNS: usize = 32;
const PLAYERS: usize = 16;

/// Seeds of the open players, commitment of the closed one, correction of the private values, corrections of every round
/// and the opened values.
type Run = (Vec<Hash>, Hash, Vec<Fr>, Vec<Vec<Fr>>, Vec<Fr>);
/// Salt, first and last hash, repetitions.
type Proof = (Hash, Hash, Hash, Vec<Run>);

/// What one player holds: assignment, masks, points of the product polynomials. Everything done with it is linear.
struct Player {
    z: Zeroizing<Vec<Fr>>,
    masks: Zeroizing<Vec<Fr>>,
    points: Vec<Vec<Fr>>,
}

fn number(n: usize) -> [u8; 4] {
    (n as u32).to_be_bytes()
}

fn commit(salt: &Hash, run: usize, i: usize, seed: &Hash) -> Hash {
    hash(&[b"commit", salt, &number(run), &number(i), seed])
}

/// The random shares of a player.
fn player(c: &Circuit, x: &[Fr], salt: &Hash, i: usize, seed: &Hash) -> Player {
    let mut z = if i == 0 {
        known(c, x)
    } else {
        vec![Fr::ZERO; c.1 as usize]
    };
    let at = c.0 as usize + 1;
    z[at..].copy_from_slice(&tape(salt, seed, b"input", c.1 as usize - at));
    let all = tape(salt, seed, b"points", shape(c).iter().sum());
    let mut rest = &all[..];
    let mut points = Vec::new();
    for n in shape(c) {
        let (a, b) = rest.split_at(n);
        points.push(a.to_vec());
        rest = b;
    }
    Player {
        z: Zeroizing::new(z),
        masks: tape(salt, seed, b"mask", masks(c)),
        points,
    }
}

fn add(a: &mut [Fr], b: &[Fr]) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
}

/// Values at `r` of the Lagrange polynomials for the points 0, ..., n - 1.
fn weights(n: usize, r: Fr) -> Vec<Fr> {
    let point = |i: usize| Fr::from(i as u64);
    let one = |i: usize| {
        let others = (0..n).filter(|j| *j != i);
        let (a, b) = others.fold((Fr::ONE, Fr::ONE), |(a, b), j| {
            (a * (r - point(j)), b * (point(i) - point(j)))
        });
        // the points are distinct
        a * b.inverse().unwrap_or(Fr::ZERO)
    };
    (0..n).map(one).collect()
}

fn dots(a: &[Fr], b: &[Fr]) -> Fr {
    a.iter().zip(b).map(|(a, b)| *a * b).sum()
}

/// Challenges of repetition `run` for combining the rows.
fn begin(c: &Circuit, h: &Hash, run: usize) -> Vec<Fr> {
    (0..starts(c))
        .map(|i| scalar(&[b"start", h, &number(run), &number(i)]))
        .collect()
}

/// The hash after a round and the challenge of every repetition.
fn advance<'a>(h: &Hash, points: impl Iterator<Item = &'a Vec<Fr>>) -> (Hash, Vec<Fr>) {
    let all: Vec<u8> = points.flat_map(|p| enc(p).to_vec()).collect();
    let h = hash(&[b"round", h, &all]);
    (
        h,
        (0..RUNS)
            .map(|run| scalar(&[b"point", &h, &number(run)]))
            .collect(),
    )
}

fn first(setup: &[u8], statement: &[u8], salt: &Hash, runs: &[(Vec<Hash>, Vec<Fr>)]) -> Hash {
    let mut all = Vec::new();
    for (c, w) in runs {
        c.iter().for_each(|c| all.extend_from_slice(c));
        all.extend_from_slice(&enc(w));
    }
    hash(&[b"first", setup, statement, salt, &all])
}

/// The last hash: over the shares of the opened values of all players.
fn last(h: &Hash, views: &[Vec<Vec<Fr>>]) -> Hash {
    let all: Vec<u8> = views
        .iter()
        .flatten()
        .flat_map(|v| enc(v).to_vec())
        .collect();
    hash(&[b"last", h, &all])
}

/// The first opened value must be the sum of the products of the others.
fn product(v: &[Fr]) -> Fr {
    let (a, b) = v.split_at(v.len() / 2);
    dots(a, b)
}

/// Number of compressions.
fn depth(c: &Circuit) -> usize {
    c.2.len().next_power_of_two().ilog2().max(1) as usize
}

/// Every compression needs the inner product polynomial at 0 and 2, the last one, which has a random point in each
/// factor, at 0, 2, 3 and 4. The value at 1 follows from the claim.
fn shape(c: &Circuit) -> Vec<usize> {
    let mut v = vec![2; depth(c)];
    v[depth(c) - 1] = 4;
    v
}

fn masks(_: &Circuit) -> usize {
    2
}

fn starts(_: &Circuit) -> usize {
    1
}

/// Both halves of a vector as lines (with the random point: parabolas), evaluated.
fn halve(v: &[Fr], weights: &[Fr], mask: Fr) -> Vec<Fr> {
    let (a, b) = v.split_at(v.len() / 2);
    let extra = weights.get(2).map_or(Fr::ZERO, |w| *w * mask);
    a.iter()
        .zip(b)
        .map(|(a, b)| *a * weights[0] + *b * weights[1] + extra)
        .collect()
}

/// The two vectors and the claimed inner product after the compressions with the given challenges.
fn compress(c: &Circuit, p: &Player, start: &[Fr], challenges: &[Fr]) -> (Vec<Fr>, Vec<Fr>, Fr) {
    let n = 1usize << depth(c);
    let (mut x, mut y, mut claim, mut w) = (Vec::new(), Vec::new(), Fr::ZERO, Fr::ONE);
    for (a, b, o) in &c.2 {
        x.push(w * dot(a, &p.z));
        y.push(dot(b, &p.z));
        claim += w * dot(o, &p.z);
        w *= start[0];
    }
    x.resize(n, Fr::ZERO);
    y.resize(n, Fr::ZERO);
    for (h, r) in p.points.iter().zip(challenges) {
        let end = h.len() == 4;
        let l = weights(if end { 3 } else { 2 }, *r);
        let values = [&[h[0], claim - h[0]], &h[1..]].concat();
        claim = dots(&weights(values.len(), *r), &values);
        x = halve(&x, &l, p.masks[0]);
        y = halve(&y, &l, p.masks[1]);
    }
    (x, y, claim)
}

fn open_at(c: &Circuit, p: &Player, start: &[Fr], challenges: &[Fr]) -> Vec<Fr> {
    let (x, y, claim) = compress(c, p, start, challenges);
    vec![claim, x[0], y[0]]
}

fn next(c: &Circuit, total: &Player, start: &[Fr], challenges: &[Fr]) -> Vec<Fr> {
    let (x, y, _) = compress(c, total, start, challenges);
    let end = challenges.len() + 1 == depth(c);
    let at = |r: u64| {
        let l = weights(if end { 3 } else { 2 }, Fr::from(r));
        dots(
            &halve(&x, &l, total.masks[0]),
            &halve(&y, &l, total.masks[1]),
        )
    };
    if end {
        vec![at(0), at(2), at(3), at(4)]
    } else {
        vec![at(0), at(2)]
    }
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
    let at = c.0 as usize + 1;
    let salt = *seed(rng)?;
    let (mut runs, mut totals, mut start) = (Vec::new(), Vec::new(), Vec::new());
    for run in 0..RUNS {
        let seeds = (0..PLAYERS)
            .map(|_| seed(rng))
            .collect::<Result<Vec<_>>>()?;
        let mut players: Vec<Player> = seeds
            .iter()
            .enumerate()
            .map(|(i, s)| player(&c, &x, &salt, i, s))
            .collect();
        let sum = |n: usize, f: &dyn Fn(&Player) -> &[Fr]| {
            let mut t = vec![Fr::ZERO; n];
            players.iter().for_each(|p| add(&mut t, f(p)));
            t
        };
        let mut w = sum(z.len(), &|p| &p.z);
        w.iter_mut().zip(z.iter()).for_each(|(w, z)| *w = *z - *w);
        let w = w[at..].to_vec();
        let masks = Zeroizing::new(sum(masks(&c), &|p| &p.masks));
        let points: Vec<Vec<Fr>> = shape(&c)
            .iter()
            .enumerate()
            .map(|(k, n)| sum(*n, &|p| &p.points[k]))
            .collect();
        add(&mut players[0].z[at..], &w);
        start.push((
            seeds
                .iter()
                .enumerate()
                .map(|(i, s)| commit(&salt, run, i, s))
                .collect(),
            w,
        ));
        totals.push((
            Player {
                z: z.clone(),
                masks,
                points: Vec::new(),
            },
            points,
        ));
        runs.push((seeds, players));
    }
    let h1 = first(setup, statement, &salt, &start);
    let mut h = h1;
    let begins: Vec<Vec<Fr>> = (0..RUNS).map(|run| begin(&c, &h1, run)).collect();
    let mut challenges = vec![Vec::new(); RUNS];
    let mut fixes = vec![Vec::new(); RUNS];
    for k in 0..shape(&c).len() {
        for (run, (total, shares)) in totals.iter_mut().enumerate() {
            let values = next(&c, total, &begins[run], &challenges[run]);
            let fix: Vec<Fr> = values.iter().zip(&shares[k]).map(|(v, s)| *v - s).collect();
            add(&mut runs[run].1[0].points[k], &fix);
            total.points.push(values);
            fixes[run].push(fix);
        }
        let (now, r) = advance(&h, fixes.iter().map(|f| &f[k]));
        h = now;
        challenges.iter_mut().zip(r).for_each(|(c, r)| c.push(r));
    }
    let mut views = Vec::new();
    for (run, (_, players)) in runs.iter().enumerate() {
        views.push(
            players
                .iter()
                .map(|p| open_at(&c, p, &begins[run], &challenges[run]))
                .collect::<Vec<_>>(),
        );
    }
    let h3 = last(&h, &views);
    let mut out = Vec::new();
    for (run, (((seeds, _), (com, w)), fix)) in runs.into_iter().zip(start).zip(fixes).enumerate() {
        let closed = usize::from(h3[run] % PLAYERS as u8);
        let mut open: Vec<Hash> = seeds.iter().map(|s| **s).collect();
        open.remove(closed);
        let v = open_at(&c, &totals[run].0, &begins[run], &challenges[run]);
        out.push((open, com[closed], w, fix, v[1..].to_vec()));
    }
    let proof: Proof = (salt, h1, h3, out);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuit(setup)?;
    let x = public(&c, statement)?;
    let at = c.0 as usize + 1;
    let (salt, h1, h3, runs): Proof = all(proof)?;
    let sizes = shape(&c);
    let well = |r: &Run| {
        let lists = r.3.iter().map(Vec::len).eq(sizes.iter().copied());
        r.0.len() == PLAYERS - 1
            && r.2.len() == c.1 as usize - at
            && lists
            && r.4.len() == masks(&c)
    };
    if runs.len() != RUNS || !runs.iter().all(well) {
        return Ok(false);
    }
    let mut h = h1;
    let mut challenges = vec![Vec::new(); RUNS];
    for k in 0..sizes.len() {
        let (now, r) = advance(&h, runs.iter().map(|f| &f.3[k]));
        h = now;
        challenges.iter_mut().zip(r).for_each(|(c, r)| c.push(r));
    }
    let (mut start, mut views) = (Vec::new(), Vec::new());
    for (run, (seeds, com, w, fix, opened)) in runs.into_iter().enumerate() {
        let closed = usize::from(h3[run] % PLAYERS as u8);
        let begin = begin(&c, &h1, run);
        let (mut coms, mut view) = (Vec::new(), Vec::new());
        // what the closed player must have sent
        let mut rest = vec![product(&opened)];
        rest.extend(opened);
        let mut seeds = seeds.iter();
        for i in 0..PLAYERS {
            let Some(seed) = (if i == closed { None } else { seeds.next() }) else {
                coms.push(com);
                view.push(Vec::new());
                continue;
            };
            let mut p = player(&c, &x, &salt, i, seed);
            if i == 0 {
                add(&mut p.z[at..], &w);
                p.points.iter_mut().zip(&fix).for_each(|(p, f)| add(p, f));
            }
            let v = open_at(&c, &p, &begin, &challenges[run]);
            rest.iter_mut().zip(&v).for_each(|(r, v)| *r -= v);
            coms.push(commit(&salt, run, i, seed));
            view.push(v);
        }
        view[closed] = rest;
        start.push((coms, w));
        views.push(view);
    }
    Ok(h1 == first(setup, statement, &salt, &start) && h3 == last(&h, &views))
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

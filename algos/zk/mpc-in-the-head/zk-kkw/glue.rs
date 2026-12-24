//! KKW proof of a circuit: MPC in the head with preprocessing. The scheme steps follow microsoft/Picnic commit
//! 192cc046744a, picnic3_impl.c (computeAuxTape, simulateOnline, sign_picnic3, verify_picnic3), with an arithmetic
//! circuit in place of LowMC and plain lists of seeds in place of the seed tree; the big-number or group arithmetic is
//! the crate named in algo.toml. Parameters: a rank-1 constraint system over the scalar field of BLS12-381 (public
//! inputs, variables, rows of linear combinations), or nothing for x^3 + x + 5 = y; the setup is the same bytes, there
//! is no secret in it. Statement: the public inputs. Witness: the private values. The three players share the private
//! values and compute a * b - c of every row, which must be zero. 16 players, 252 runs, 36 of them opened in the online
//! phase.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-kkw-v1";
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

/// Executions, executions opened in the online phase, players (the parameters of Picnic3-L1).
const RUNS: usize = 252;
const OPEN: usize = 36;
const PLAYERS: usize = 16;

/// Seeds of the open players, correction of the last player when it is open, commitment of the closed player, masked
/// private values, messages of the closed player.
type Opened = (Vec<Hash>, Vec<Fr>, Hash, Vec<Fr>, Vec<Fr>);
/// Salt, challenge, root seed and online hash of the runs that are only checked, the opened runs.
type Proof = (Hash, Hash, Vec<(Hash, Hash)>, Vec<Opened>);

fn number(n: usize) -> [u8; 4] {
    (n as u32).to_be_bytes()
}

/// The masks as an assignment: zero for the constant and the public inputs.
fn padded(c: &Circuit, w: &[Fr]) -> Zeroizing<Vec<Fr>> {
    let mut z = vec![Fr::ZERO; c.0 as usize + 1];
    z.extend_from_slice(w);
    Zeroizing::new(z)
}

fn seeds(salt: &Hash, run: usize, root: &Hash) -> Vec<Hash> {
    (0..PLAYERS)
        .map(|i| hash(&[b"seed", salt, &number(run), root, &number(i)]))
        .collect()
}

fn commit(salt: &Hash, run: usize, i: usize, seed: &Hash, aux: &[Fr]) -> Hash {
    let aux = if i == PLAYERS - 1 {
        aux.to_vec()
    } else {
        Vec::new()
    };
    hash(&[b"commit", salt, &number(run), &number(i), seed, &enc(&aux)])
}

/// Shares of the masks and of the products of masks, and the correction that makes the latter add up.
struct Offline {
    masks: Vec<Zeroizing<Vec<Fr>>>,
    products: Vec<Zeroizing<Vec<Fr>>>,
    total: Zeroizing<Vec<Fr>>,
    aux: Vec<Fr>,
    commitments: Vec<Hash>,
}

fn offline(c: &Circuit, salt: &Hash, run: usize, seeds: &[Hash]) -> Offline {
    let private = (c.1 - c.0 - 1) as usize;
    let masks: Vec<_> = seeds
        .iter()
        .map(|s| padded(c, &tape(salt, s, b"mask", private)))
        .collect();
    let mut products: Vec<_> = seeds
        .iter()
        .map(|s| tape(salt, s, b"product", c.2.len()))
        .collect();
    let total: Zeroizing<Vec<Fr>> = Zeroizing::new(
        (0..c.1 as usize)
            .map(|j| masks.iter().map(|m| m[j]).sum())
            .collect(),
    );
    let mut aux = Vec::new();
    for (j, r) in c.2.iter().enumerate() {
        let others: Fr = products[..PLAYERS - 1].iter().map(|p| p[j]).sum();
        aux.push(dot(&r.0, &total) * dot(&r.1, &total) - others);
    }
    products[PLAYERS - 1] = Zeroizing::new(aux.clone());
    let commitments = seeds
        .iter()
        .enumerate()
        .map(|(i, s)| commit(salt, run, i, s, &aux))
        .collect();
    Offline {
        masks,
        products,
        total,
        aux,
        commitments,
    }
}

/// What one player sends: its share of a * b - c for every row, without the public part.
fn message(c: &Circuit, z: &[Fr], mask: &[Fr], products: &[Fr]) -> Vec<Fr> {
    let row = |(r, p): (&(Lc, Lc, Lc), &Fr)| {
        *p + dot(&r.2, mask) - dot(&r.0, z) * dot(&r.1, mask) - dot(&r.1, z) * dot(&r.0, mask)
    };
    c.2.iter().zip(products).map(row).collect()
}

fn online(masked: &Vec<Fr>, messages: &[Vec<Fr>]) -> Hash {
    let mut parts = vec![b"online".to_vec(), enc(masked).to_vec()];
    parts.extend(messages.iter().map(|m| enc(m).to_vec()));
    hash(&parts.iter().map(|p| &p[..]).collect::<Vec<_>>())
}

fn together(what: &[u8], parts: &[Hash]) -> Hash {
    let mut all = vec![what];
    all.extend(parts.iter().map(|p| &p[..]));
    hash(&all)
}

fn transcript(
    setup: &[u8],
    statement: &[u8],
    salt: &Hash,
    offline: &[Hash],
    online: &[Hash],
) -> Hash {
    let mut all = vec![&b"transcript"[..], setup, statement, salt];
    all.extend(offline.iter().chain(online).map(|p| &p[..]));
    hash(&all)
}

/// For every run the player that stays closed, or None when only the preprocessing is checked.
fn select(h: &Hash) -> Vec<Option<usize>> {
    let mut o = vec![None; RUNS];
    let (mut left, mut n) = (OPEN, 0);
    while left > 0 {
        for p in hash(&[b"challenge", h, &number(n)]).chunks(2) {
            let run = usize::from(p[0]);
            if left > 0 && run < RUNS && o[run].is_none() {
                o[run] = Some(usize::from(p[1]) % PLAYERS);
                left -= 1;
            }
        }
        n += 1;
    }
    o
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
    let mut runs = Vec::new();
    let (mut first, mut second) = (Vec::new(), Vec::new());
    for run in 0..RUNS {
        let root = seed(rng)?;
        let s = Zeroizing::new(seeds(&salt, run, &root));
        let off = offline(&c, &salt, run, &s);
        let masked: Vec<Fr> = z[at..]
            .iter()
            .zip(&off.total[at..])
            .map(|(z, m)| *z + m)
            .collect();
        let mut open = known(&c, &x);
        open[at..].copy_from_slice(&masked);
        let send = |(m, p): (&Zeroizing<Vec<Fr>>, &Zeroizing<Vec<Fr>>)| message(&c, &open, m, p);
        let messages: Vec<Vec<Fr>> = off.masks.iter().zip(&off.products).map(send).collect();
        first.push(together(b"offline", &off.commitments));
        second.push(online(&masked, &messages));
        runs.push((root, s, off, masked, messages));
    }
    let h = transcript(setup, statement, &salt, &first, &second);
    let (mut checked, mut opened) = (Vec::new(), Vec::new());
    for ((closed, (root, s, off, masked, messages)), online) in
        select(&h).into_iter().zip(runs).zip(second)
    {
        let Some(p) = closed else {
            checked.push((*root, online));
            continue;
        };
        let mut s = s.to_vec();
        s.remove(p);
        let aux = if p == PLAYERS - 1 {
            Vec::new()
        } else {
            off.aux
        };
        opened.push((s, aux, off.commitments[p], masked, messages[p].clone()));
    }
    let proof: Proof = (salt, h, checked, opened);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuit(setup)?;
    let x = public(&c, statement)?;
    let (private, m) = ((c.1 - c.0 - 1) as usize, c.2.len());
    let (salt, h, checked, opened): Proof = all(proof)?;
    if checked.len() != RUNS - OPEN || opened.len() != OPEN {
        return Ok(false);
    }
    let (mut checked, mut opened) = (checked.into_iter(), opened.into_iter());
    let (mut first, mut second) = (Vec::new(), Vec::new());
    for (run, closed) in select(&h).into_iter().enumerate() {
        let Some(p) = closed else {
            let Some((root, online)) = checked.next() else {
                return Ok(false);
            };
            first.push(together(
                b"offline",
                &offline(&c, &salt, run, &seeds(&salt, run, &root)).commitments,
            ));
            second.push(online);
            continue;
        };
        let Some((mut s, aux, com, masked, sent)) = opened.next() else {
            return Ok(false);
        };
        let last = p == PLAYERS - 1;
        if s.len() != PLAYERS - 1
            || aux.len() != if last { 0 } else { m }
            || masked.len() != private
            || sent.len() != m
        {
            return Ok(false);
        }
        s.insert(p, [0; 32]);
        let mut z = known(&c, &x);
        z[c.0 as usize + 1..].copy_from_slice(&masked);
        let (mut commitments, mut messages) = (Vec::new(), Vec::new());
        for (i, s) in s.iter().enumerate() {
            if i == p {
                commitments.push(com);
                messages.push(sent.clone());
                continue;
            }
            let mask = padded(&c, &tape(&salt, s, b"mask", private));
            let products = if i == PLAYERS - 1 {
                Zeroizing::new(aux.clone())
            } else {
                tape(&salt, s, b"product", m)
            };
            commitments.push(commit(&salt, run, i, s, &aux));
            messages.push(message(&c, &z, &mask, &products));
        }
        let zero = |(j, r): (usize, &(Lc, Lc, Lc))| {
            let sent: Fr = messages.iter().map(|m| m[j]).sum();
            dot(&r.0, &z) * dot(&r.1, &z) - dot(&r.2, &z) + sent == Fr::ZERO
        };
        if !c.2.iter().enumerate().all(zero) {
            return Ok(false);
        }
        first.push(together(b"offline", &commitments));
        second.push(online(&masked, &messages));
    }
    Ok(h == transcript(setup, statement, &salt, &first, &second))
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

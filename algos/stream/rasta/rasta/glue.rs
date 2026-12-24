//! Adapter: Rasta, instance Agrasta (n = 129 bits, 4 rounds, 128-bit security) (Rust glue over existing primitives) -> nextssl `StreamCipher`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(17);
const NONCE: Len = Len::fixed(8);
const DATA: Len = Len::range(0, 65536);

/// State size in bits and number of rounds.
const N: usize = 129;
const ROUNDS: usize = 4;
/// Bit i of a state is bit i % 64 of word i / 64.
type Row = [u64; 3];

/// The SHAKE-like bit generator of the source, rate 1088.
struct Bits {
    state: [u64; 25],
    used: usize,
    keccak: keccak::Keccak,
}

impl Bits {
    fn new(nonce: u64, counter: u64) -> Self {
        let mut state = [0u64; 25];
        state[0] = ROUNDS as u64 | (ROUNDS as u64) << 32;
        state[1] = N as u64 | (N as u64) << 32;
        state[3] = nonce;
        state[4] = 0x1f;
        state[5] = counter;
        state[16] ^= 1 << 63;
        let mut b = Self {
            state,
            used: 0,
            keccak: keccak::Keccak::new(),
        };
        b.permute();
        b
    }

    fn permute(&mut self) {
        let s = &mut self.state;
        self.keccak.with_f1600(|f| f(s));
        self.used = 0;
    }

    fn row(&mut self) -> Row {
        let mut r = [0u64; 3];
        for i in 0..N {
            r[i / 64] |= (self.state[self.used / 64] >> (self.used % 64) & 1) << (i % 64);
            self.used += 1;
            if self.used == 1088 {
                self.permute();
            }
        }
        r
    }
}

fn bit(r: &Row, i: usize) -> u64 {
    r[i / 64] >> (i % 64) & 1
}

fn add(a: &Row, b: &Row) -> Row {
    std::array::from_fn(|i| a[i] ^ b[i])
}

fn invertible(m: &[Row]) -> bool {
    let mut m = m.to_vec();
    for c in 0..N {
        let Some(q) = (c..N).find(|&i| bit(&m[i], N - 1 - c) == 1) else {
            return false;
        };
        m.swap(c, q);
        let p = m[c];
        for r in m[c + 1..].iter_mut().filter(|r| bit(r, N - 1 - c) == 1) {
            *r = add(r, &p);
        }
    }
    true
}

fn mul(m: &[Row], v: &Row) -> Row {
    let mut o = [0u64; 3];
    for (i, r) in m.iter().enumerate() {
        let x = r.iter().zip(v).fold(0, |a, (r, v)| a ^ (r & v));
        o[i / 64] |= u64::from(x.count_ones() & 1) << (i % 64);
    }
    o
}

/// x_i ^ x_(i+2) ^ x_(i+1) x_(i+2), indices modulo N.
fn chi(x: &Row) -> Row {
    let mut o = [0u64; 3];
    for i in 0..N {
        let (b, c) = (bit(x, (i + 1) % N), bit(x, (i + 2) % N));
        o[i / 64] |= (bit(x, i) ^ c ^ (b & c)) << (i % 64);
    }
    o
}

fn block(key: &Row, nonce: u64, counter: u64) -> Row {
    let mut g = Bits::new(nonce, counter);
    let matrices: Vec<Vec<Row>> = (0..=ROUNDS)
        .map(|_| loop {
            let m: Vec<Row> = (0..N).map(|_| g.row()).collect();
            if invertible(&m) {
                break m;
            }
        })
        .collect();
    let mut s = *key;
    for (r, m) in matrices.iter().enumerate() {
        s = add(&mul(m, &s), &g.row());
        if r < ROUNDS {
            s = chi(&s);
        }
    }
    add(&s, key)
}

/// Bits are taken most significant first; the 129-bit key fills 17 bytes, whose last 7 bits must be zero. Blocks of 129 key
/// stream bits follow each other without gaps, the counter starts at 1.
fn run(_op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    if key[16] & 0x7f != 0 {
        return Err(Error::InvalidInput(
            "the last 7 bits of the key must be zero",
        ));
    }
    let mut k = [0u64; 3];
    for i in 0..N {
        k[i / 64] |= u64::from(key[i / 8] >> (7 - i % 8) & 1) << (i % 64);
    }
    let n = nonce.iter().fold(0, |a, v| a << 8 | u64::from(*v));
    out.copy_from_slice(input);
    let mut ks = [0u64; 3];
    for i in 0..8 * out.len() {
        if i % N == 0 {
            ks = block(&k, n, 1 + (i / N) as u64);
        }
        out[i / 8] ^= (bit(&ks, i % N) as u8) << (7 - i % 8);
    }
    Ok(())
}

struct Impl;

impl StreamCipher for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        DATA.check("data", data.len())?;
        let input = Zeroizing::new(data.to_vec());
        run(0, key.as_bytes(), nonce, &[], &input, data)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::fixed(b.len())).unwrap()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 7);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let m = unhex(v["data_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = m.clone();
            c.apply_keystream(&key(&k), &n, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

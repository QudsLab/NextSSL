//! Adapter: SNOW-Vi (Ekdahl, Maximov, Johansson, Yang, WiSec 2021) (Rust glue over existing primitives) -> nextssl `StreamCipher`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const DATA: Len = Len::range(0, 268435456);

use aes::hazmat::cipher_round;

const SIGMA: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];

struct State {
    a: [u16; 16],
    b: [u16; 16],
    r1: [u8; 16],
    r2: [u8; 16],
    r3: [u8; 16],
}

/// Word-wise addition modulo 2^32, little-endian words.
fn add(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for (r, (x, y)) in r
        .chunks_exact_mut(4)
        .zip(x.chunks_exact(4).zip(y.chunks_exact(4)))
    {
        let w = |b: &[u8]| b.iter().rev().fold(0u32, |v, x| v << 8 | u32::from(*x));
        r.copy_from_slice(&w(x).wrapping_add(w(y)).to_le_bytes());
    }
    r
}

fn xor(x: &mut [u8; 16], y: &[u8]) {
    x.iter_mut().zip(y).for_each(|(a, b)| *a ^= b);
}

fn round(x: &[u8; 16]) -> [u8; 16] {
    let mut b = (*x).into();
    cipher_round(&mut b, &[0; 16].into());
    b.into()
}

fn mulx(v: u16, c: u16) -> u16 {
    (v << 1) ^ if v & 0x8000 != 0 { c } else { 0 }
}

/// The upper half of a register as bytes.
fn high(r: &[u16; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for (o, w) in o.chunks_exact_mut(2).zip(&r[8..]) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    o
}

impl State {
    /// One keystream block; the FSM and both LFSRs move on, and with `init` the block goes back into the A register.
    fn step(&mut self, init: bool) -> [u8; 16] {
        let mut z = add(&high(&self.b), &self.r1);
        xor(&mut z, &self.r2);
        let mut t = high(&self.a);
        xor(&mut t, &self.r3);
        let t = add(&t, &self.r2);
        self.r3 = round(&self.r2);
        self.r2 = round(&self.r1);
        self.r1 = SIGMA.map(|i| t[i]);
        for _ in 0..8 {
            let u = mulx(self.a[0], 0x4a6d) ^ self.a[7] ^ self.b[0];
            let v = mulx(self.b[0], 0xcc87) ^ self.b[8] ^ self.a[0];
            self.a.copy_within(1.., 0);
            self.b.copy_within(1.., 0);
            self.a[15] = u;
            self.b[15] = v;
        }
        if init {
            for (a, z) in self.a[8..].iter_mut().zip(z.chunks_exact(2)) {
                *a ^= u16::from(z[1]) << 8 | u16::from(z[0]);
            }
        }
        z
    }
}

/// Initialisation of SNOW-V (16 steps, the key goes into R1 after steps 15 and 16), then keystream.
fn run(_op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let mut s = State {
        a: [0; 16],
        b: [0; 16],
        r1: [0; 16],
        r2: [0; 16],
        r3: [0; 16],
    };
    let w = |b: &[u8]| u16::from(b[1]) << 8 | u16::from(b[0]);
    for i in 0..8 {
        s.a[i] = w(&nonce[2 * i..]);
        s.a[i + 8] = w(&key[2 * i..]);
        s.b[i + 8] = w(&key[16 + 2 * i..]);
    }
    for t in 0..16 {
        s.step(true);
        if t == 14 {
            xor(&mut s.r1, &key[..16]);
        } else if t == 15 {
            xor(&mut s.r1, &key[16..]);
        }
    }
    for (o, i) in out.chunks_mut(16).zip(input.chunks(16)) {
        let z = s.step(false);
        for ((o, i), z) in o.iter_mut().zip(i).zip(z) {
            *o = i ^ z;
        }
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
        assert!(vectors.len() >= 12);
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

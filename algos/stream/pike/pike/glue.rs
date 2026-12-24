//! Adapter: PIKE (Anderson, FSE 1994) with the key schedule of the Kelsey implementation (Rust glue over existing primitives) -> nextssl `StreamCipher`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(1, 255);
const NONCE: Len = Len::fixed(0);
const DATA: Len = Len::range(0, 16777216);

/// SHA (FIPS 180, 1993: no rotation in the message expansion), as contained in PIKE.C, over a 680-byte buffer.
fn shs(m: &[u8]) -> [u8; 20] {
    let mut d = m.to_vec();
    d.push(0x80);
    while d.len() % 64 != 56 {
        d.push(0);
    }
    d.extend((8 * m.len() as u64).to_be_bytes());
    let mut h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for b in d.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (w, c) in w.iter_mut().zip(b.chunks_exact(4)) {
            *w = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        }
        let mut s = h;
        for (i, w) in w.iter().enumerate() {
            let [a, b, c, d, e] = s;
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a82_7999),
                1 => (b ^ c ^ d, 0x6ed9_eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(*w)
                .wrapping_add(k);
            s = [t, a, b.rotate_left(30), c, d];
        }
        for (h, s) in h.iter_mut().zip(s) {
            *h = h.wrapping_add(s);
        }
    }
    let mut o = [0u8; 20];
    for (o, h) in o.chunks_exact_mut(4).zip(h) {
        o.copy_from_slice(&h.to_le_bytes());
    }
    o
}

/// One lagged Fibonacci generator with its carry bit.
struct Lfg {
    reg: Vec<u32>,
    tap: usize,
    pos: usize,
    carry: bool,
    value: u32,
}

impl Lfg {
    fn new(words: &[u32], tap: usize) -> Self {
        Self {
            reg: words.to_vec(),
            tap,
            pos: 0,
            carry: false,
            value: 0,
        }
    }

    fn step(&mut self) {
        let n = self.reg.len();
        let (v, c) = self.reg[self.pos].overflowing_add(self.reg[(self.pos + self.tap) % n]);
        // the register itself is never written, as in lfg_step() of the source
        self.pos = (self.pos + 1) % n;
        self.value = v;
        self.carry = c;
    }
}

/// Keys of 1 to 255 bytes; the generators whose carry equals the majority carry are clocked.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut x: Vec<u8> = key.iter().copied().cycle().take(680).collect();
    x[0] = key.len() as u8;
    for i in (0..680).step_by(20) {
        let h = shs(&x);
        x[i..i + 20].copy_from_slice(&h);
    }
    let w: Vec<u32> = x
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let mut g = [
        Lfg::new(&w[..55], 31),
        Lfg::new(&w[55..112], 50),
        Lfg::new(&w[112..], 39),
    ];
    for (o, d) in out.chunks_mut(4).zip(input.chunks(4)) {
        let m = g.iter().filter(|g| g.carry).count() >= 2;
        g.iter_mut().filter(|g| g.carry == m).for_each(Lfg::step);
        let k = g.iter().fold(0, |a, g| a ^ g.value).to_le_bytes();
        for ((o, d), k) in o.iter_mut().zip(d).zip(k) {
            *o = d ^ k;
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

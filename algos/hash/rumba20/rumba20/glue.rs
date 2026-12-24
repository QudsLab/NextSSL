//! Adapter: Rumba20 compression function (Bernstein): 192 bytes to 64 bytes (Rust glue over existing primitives) -> nextssl `Hash`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Hash, Len, Params, Result};

const OUT: Len = Len::fixed(64);
const DATA: Len = Len::fixed(192);

/// First constants of the four Salsa20 calls ("firstRumba20bloc", "secondRumba20blo", "thirdRumba20bloc", "fourthRumba20blo").
const C: [[u32; 4]; 4] = [
    [0x73726966, 0x6d755274, 0x30326162, 0x636f6c62],
    [0x6f636573, 0x7552646e, 0x3261626d, 0x6f6c6230],
    [0x72696874, 0x6d755264, 0x30326162, 0x636f6c62],
    [0x72756f66, 0x75526874, 0x3261626d, 0x6f6c6230],
];

/// Input: 192 bytes, 48 for each of the four calls. Output: the XOR of the four Salsa20/20 core outputs.
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut h = [0u32; 16];
    for (c, m) in C.iter().zip(input.chunks_exact(48)) {
        let mut x = [0u32; 16];
        for i in 0..4 {
            x[5 * i] = c[i];
        }
        let free = [1, 2, 3, 4, 6, 7, 8, 9, 11, 12, 13, 14];
        for (i, w) in free.iter().zip(m.chunks_exact(4)) {
            x[*i] = w.iter().rev().fold(0, |v, b| v << 8 | u32::from(*b));
        }
        let mut z = x;
        // RustCrypto salsa20 keeps its core private: the double round of the specification
        let mut qr = |a: usize, b: usize, c: usize, d: usize| {
            z[b] ^= z[a].wrapping_add(z[d]).rotate_left(7);
            z[c] ^= z[b].wrapping_add(z[a]).rotate_left(9);
            z[d] ^= z[c].wrapping_add(z[b]).rotate_left(13);
            z[a] ^= z[d].wrapping_add(z[c]).rotate_left(18);
        };
        for _ in 0..10 {
            for i in 0..4 {
                let at = |r: usize| 4 * ((i + r) % 4) + i;
                qr(at(0), at(1), at(2), at(3));
            }
            for i in 0..4 {
                let at = |c: usize| 4 * i + (i + c) % 4;
                qr(at(0), at(1), at(2), at(3));
            }
        }
        for (h, (a, b)) in h.iter_mut().zip(x.iter().zip(&z)) {
            *h ^= a.wrapping_add(*b);
        }
    }
    for (o, w) in out.chunks_exact_mut(4).zip(h) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    Ok(())
}

struct Impl;

impl Hash for Impl {
    fn output_len(&self) -> usize {
        OUT.min()
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        DATA.check("data", data.len())?;
        if out.len() != OUT.min() {
            return Err(Error::BadOutputLen {
                expected: OUT.min(),
                got: out.len(),
            });
        }
        run(0, &[], &[], &[], data, out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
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

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 12);
        for v in vectors {
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.digest(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

//! Adapter: DST80 (Texas Instruments Digital Signature Transponder), 80-bit key, 40-bit challenge to 24-bit response (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(10);
const OUT: Len = Len::fixed(3);
const DATA: Len = Len::fixed(5);

/// Function tables, entry i in bit i (G: 4 bits in; H: 2-bit entries).
const A: u32 = 0x3a35_acc5;
const B: u32 = 0xac35_742e;
const C: u32 = 0xb81d_8bd1;
const D: u32 = 0x5acc_335a;
const E: u32 = 0xe247;
const G: u32 = 0x4e72;
const H: u32 = 0x1f98_26f4;

/// Bits of x at the listed positions, the first one most significant.
fn pick(x: &[(u64, u32)]) -> u32 {
    x.iter().fold(0, |a, &(v, i)| a << 1 | (v >> i & 1) as u32)
}

fn word(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, v| a << 8 | u64::from(*v))
}

/// The output filter for round key k and state s.
fn filter(k: u64, s: u64) -> u64 {
    let f = |t: u32, i: u32| t >> i & 1;
    let mut l = [0u32; 16];
    for (j, c) in (0u32..).zip(l.chunks_exact_mut(2)) {
        c[0] = f(
            if j % 2 == 0 { D } else { B },
            pick(&[
                (s, 32 + j),
                (k, 32 + j),
                (s, 24 + j),
                (k, 24 + j),
                (s, 16 + j),
            ]),
        );
        c[1] = if j < 2 {
            f(E, pick(&[(k, 16 + j), (s, 8 + j), (k, 8 + j), (k, j)]))
        } else {
            f(
                if j % 2 == 0 { C } else { A },
                pick(&[(k, 16 + j), (s, 8 + j), (k, 8 + j), (s, j), (k, j)]),
            )
        };
    }
    l.reverse();
    let h = l
        .chunks_exact(4)
        .rev()
        .fold(0, |a, c| a << 1 | f(G, c.iter().fold(0, |a, b| a << 1 | b)));
    u64::from(H >> (2 * h) & 3)
}

/// One half of the round key: the bit permutation inside each byte, a conditional complement, the top 20 bits.
fn half(x: u64) -> u64 {
    const FROM: [u32; 8] = [0, 4, 2, 6, 1, 5, 3, 7];
    let y = (0..40u32).fold(0u64, |a, i| {
        a | (x >> (i / 8 * 8 + FROM[(i % 8) as usize]) & 1) << i
    });
    (if y >> 39 == 1 { y ^ 0x7f_ffff_ffff } else { y }) >> 20
}

fn clock(x: u64) -> u64 {
    ((x ^ x >> 2 ^ x >> 19 ^ x >> 21) & 1) << 39 | x >> 1
}

/// Key = left half || right half, all values big-endian; the response is the low 24 bits of the final state.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (mut l, mut r, mut s) = (word(&key[..5]), word(&key[5..]), word(input));
    for _ in 0..200 {
        s = (filter(half(l) << 20 | half(r), s) ^ (s & 3)) << 38 | s >> 2;
        l = clock(l);
        r = clock(r);
    }
    out.copy_from_slice(&(s as u32).to_be_bytes()[1..]);
    Ok(())
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            tag: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        KEY.check("key", key.len())?;
        DATA.check("data", data.len())?;
        OUT.check("tag", out.len())?;
        run(0, key.as_bytes(), &[], &[], data, out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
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
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.tag(&key(&k), &m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

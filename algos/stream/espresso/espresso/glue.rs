//! Adapter: Espresso (Dubrova, Hell, 2015), 128-bit key, 96-bit IV (Rust glue over existing primitives) -> nextssl `StreamCipher`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(16);
const NONCE: Len = Len::fixed(12);
const DATA: Len = Len::range(0, 16777216);

/// Feedback functions: (target, source, product, linear term); 256 marks no linear term.
const F: [(usize, usize, &[usize], usize); 14] = [
    (255, 0, &[41, 70], 256),
    (251, 252, &[42, 83], 8),
    (247, 248, &[44, 102], 40),
    (243, 244, &[43, 118], 103),
    (239, 240, &[46, 141], 117),
    (235, 236, &[67, 90, 110, 137], 256),
    (231, 232, &[50, 159], 189),
    (217, 218, &[3, 32], 256),
    (213, 214, &[4, 45], 256),
    (209, 210, &[6, 64], 256),
    (205, 206, &[5, 80], 256),
    (201, 202, &[8, 103], 256),
    (197, 198, &[29, 52, 72, 99], 256),
    (193, 194, &[12, 121], 256),
];
const LINEAR: [usize; 6] = [80, 99, 137, 227, 222, 187];
const PRODUCTS: [&[usize]; 8] = [
    &[243, 217],
    &[247, 231],
    &[213, 235],
    &[255, 251],
    &[181, 239],
    &[174, 44],
    &[164, 29],
    &[255, 247, 243, 213, 181, 174],
];

/// State bit i is s[i]; s[256] is always 0.
fn output(s: &[bool; 257]) -> bool {
    let linear = LINEAR.iter().fold(false, |a, &i| a ^ s[i]);
    PRODUCTS
        .iter()
        .fold(linear, |a, q| a ^ q.iter().all(|&i| s[i]))
}

fn clock(s: &mut [bool; 257], feed: bool) {
    let mut t = [false; 257];
    t[..255].copy_from_slice(&s[1..256]);
    for (d, c, q, l) in F {
        t[d] = s[c] ^ q.iter().all(|&i| s[i]) ^ s[l];
    }
    t[255] ^= feed;
    t[217] ^= feed;
    *s = t;
}

/// State = key (bits 0..127) || IV (128..223) || 1^31 || 0; 256 initial clocks. Bytes hold their first bit in the lowest position.
fn run(_op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let mut s = [false; 257];
    for (i, v) in s[..224].iter_mut().enumerate() {
        let b = if i < 128 {
            key[i / 8]
        } else {
            nonce[i / 8 - 16]
        };
        *v = b >> (i % 8) & 1 == 1;
    }
    s[224..255].fill(true);
    for _ in 0..256 {
        let z = output(&s);
        clock(&mut s, z);
    }
    for (o, d) in out.iter_mut().zip(input) {
        *o = *d;
        for i in 0..8 {
            *o ^= u8::from(output(&s)) << i;
            clock(&mut s, false);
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

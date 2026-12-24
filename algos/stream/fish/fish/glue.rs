//! Adapter: FISH, Fibonacci shrinking generator (Bloecher, Dichtl, FSE 1993) (Rust glue over existing primitives) -> nextssl `StreamCipher`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(428);
const NONCE: Len = Len::fixed(0);
const DATA: Len = Len::range(0, 16777216);

/// Key = the initial words A_0..A_54, S_0..S_51 of the two lagged Fibonacci generators, little-endian (the paper defines no key
/// expansion).
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let w: Vec<u32> = key
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let (mut a, mut s) = (w[..55].to_vec(), w[55..].to_vec());
    if s.iter().all(|v| v % 2 == 0) {
        return Err(Error::InvalidInput(
            "all S words are even: the shrinking generator would never produce output",
        ));
    }
    let (mut i, mut j) = (0, 0);
    // The next pair (C, D) of the shrunk sequences: pairs whose S word is even are dropped.
    let mut next = || loop {
        let x = a[i].wrapping_add(a[(i + 31) % 55]);
        let y = s[j].wrapping_add(s[(j + 33) % 52]);
        a[i] = x;
        s[j] = y;
        i = (i + 1) % 55;
        j = (j + 1) % 52;
        if y & 1 == 1 {
            return (x, y);
        }
    };
    for (o, d) in out.chunks_mut(8).zip(input.chunks(8)) {
        let ((c0, d0), (c1, d1)) = (next(), next());
        let e = c0 ^ (d0 & d1);
        let f = d1 & (e & c1);
        let k = u64::from(e ^ f) | u64::from(c1 ^ f) << 32;
        for ((o, d), k) in o.iter_mut().zip(d).zip(k.to_le_bytes()) {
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

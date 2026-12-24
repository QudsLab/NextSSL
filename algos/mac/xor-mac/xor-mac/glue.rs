//! Adapter: XMACC: counter-based XOR MAC (Bellare, Guerin, Rogaway) over the MD5 compression function, Crypto++ format (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(16);
const OUT: Len = Len::fixed(20);
const DATA: Len = Len::range(0, 16777216);

/// MD5 compression keyed through the chaining value: (key || i) as the state, one block of data.
fn f(key: &[u8], i: u32, block: &[u8; 64], acc: &mut [u32; 4]) {
    let mut iv = [0u8; 16];
    iv[..12].copy_from_slice(key);
    iv[12..].copy_from_slice(&i.to_be_bytes());
    let mut h = [0u32; 4];
    for (h, b) in h.iter_mut().zip(iv.chunks_exact(4)) {
        *h = b.iter().rev().fold(0, |v, x| v << 8 | u32::from(*x));
    }
    md5::block_api::compress(&mut h, &[*block]);
    acc.iter_mut().zip(h).for_each(|(a, b)| *a ^= b);
}

/// Key: 12 key bytes || the last used counter (4 bytes, big-endian). Every message needs a new counter.
/// Tag: counter + 1 (4 bytes) || 16 bytes.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (k, c) = key.split_at(12);
    let c = c.iter().fold(0u32, |v, x| v << 8 | u32::from(*x));
    let c = c
        .checked_add(1)
        .ok_or(Error::InvalidInput("the counter is used up"))?;
    let mut acc = [0u32; 4];
    let mut b = [0u8; 64];
    b[60..].copy_from_slice(&c.to_be_bytes());
    f(k, 0, &b, &mut acc);
    // MD5-style padding with a big-endian length, block i under index 2^31 + i
    let mut m = input.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((input.len() as u64) << 3).to_be_bytes());
    for (i, p) in (0x8000_0001u32..).zip(m.chunks_exact(64)) {
        b.copy_from_slice(p);
        f(k, i, &b, &mut acc);
    }
    out[..4].copy_from_slice(&c.to_be_bytes());
    for (o, w) in out[4..].chunks_exact_mut(4).zip(acc) {
        o.copy_from_slice(&w.to_le_bytes());
    }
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
        assert!(vectors.len() >= 26);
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

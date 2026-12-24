//! Adapter: NMAC (Bellare, Canetti, Krawczyk 1996) with SHA-256 (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(64);
const OUT: Len = Len::fixed(32);
const DATA: Len = Len::range(0, 16777216);

use sha2::block_api::compress256;

fn block(h: &mut [u32; 8], b: &[u8]) {
    let mut x = [0u8; 64];
    x.copy_from_slice(b);
    compress256(h, &[x]);
}

/// SHA-256 with the start value replaced by `iv`, including the SHA-256 padding.
fn keyed(iv: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = [0u32; 8];
    for (x, b) in h.iter_mut().zip(iv.chunks(4)) {
        *x = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    }
    let c = data.chunks_exact(64);
    let rest = c.remainder();
    for b in c {
        block(&mut h, b);
    }
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let n = if rest.len() < 56 { 64 } else { 128 };
    tail[n - 8..n].copy_from_slice(&(8 * data.len() as u64).to_be_bytes());
    for b in tail[..n].chunks_exact(64) {
        block(&mut h, b);
    }
    let mut out = [0u8; 32];
    for (o, x) in out.chunks_mut(4).zip(h) {
        o.copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// Key: outer key (32) || inner key (32). NMAC = h_outer(h_inner(data)).
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (outer, inner) = key.split_at(32);
    out.copy_from_slice(&keyed(outer, &keyed(inner, input)));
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

//! Adapter: Davies-Meyer hash with AES-128 (as in fleaTLS), 128-bit digest (Rust glue over existing primitives) -> nextssl `Hash`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Hash, Len, Params, Result};

const OUT: Len = Len::fixed(16);
const DATA: Len = Len::range(0, 16777216);

use aes::cipher::{BlockCipherEncrypt, KeyInit};

/// AES-128 of one block.
fn aes128(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let mut b = (*block).into();
    aes::Aes128::new(&(*key).into()).encrypt_block(&mut b);
    b.into()
}

/// H = AES(key = message block, H) ^ H, start value 0; padding 0x80, zeros, 64-bit big-endian bit length.
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut h = [0u8; 16];
    let mut step = |b: &[u8; 16]| {
        let e = aes128(b, &h);
        h.iter_mut().zip(e).for_each(|(x, y)| *x ^= y);
    };
    let mut chunks = input.chunks_exact(16);
    for c in chunks.by_ref() {
        let mut b = [0u8; 16];
        b.copy_from_slice(c);
        step(&b);
    }
    let rest = chunks.remainder();
    let mut b = [0u8; 16];
    b[..rest.len()].copy_from_slice(rest);
    b[rest.len()] = 0x80;
    if rest.len() >= 8 {
        step(&b);
        b = [0u8; 16];
    }
    b[8..].copy_from_slice(&(input.len() as u64 * 8).to_be_bytes());
    step(&b);
    out.copy_from_slice(&h);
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
        assert!(vectors.len() >= 14);
        for v in vectors {
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.digest(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

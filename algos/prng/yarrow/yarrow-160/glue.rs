//! Adapter: Yarrow as built by LibTomCrypt (one entropy pool; SHA-256 pool hash and AES-256-CTR output) (Rust glue over existing primitives) -> nextssl `Prng`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Params, Prng, Result, Sizes};

const OUT: Len = Len::range(1, 1048576);
const DATA: Len = Len::range(1, 65536);

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use sha2::{Digest, Sha256};

/// yarrow_start, yarrow_add_entropy(seed), yarrow_ready, yarrow_read: pool = SHA-256(0^32 || seed), then AES-256-CTR
/// with key = pool, first counter = pool[..16], little-endian counting.
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut pool = [0u8; 32];
    pool = Sha256::new()
        .chain_update(pool)
        .chain_update(input)
        .finalize()
        .into();
    let c = aes::Aes256::new_from_slice(&pool).map_err(|_| Error::Backend("AES key"))?;
    let mut ctr = [0u8; 16];
    ctr.copy_from_slice(&pool[..16]);
    let mut n = u128::from_le_bytes(ctr);
    for o in out.chunks_mut(16) {
        let mut b = n.to_le_bytes().into();
        c.encrypt_block(&mut b);
        o.copy_from_slice(&b[..o.len()]);
        n = n.wrapping_add(1);
    }
    pool.fill(0);
    Ok(())
}

struct Impl;

impl Prng for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(DATA),
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn generate(&self, seed: &[u8], out: &mut [u8]) -> Result<()> {
        DATA.check("seed", seed.len())?;
        OUT.check("out", out.len())?;
        run(0, &[], &[], &[], seed, out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Prng>> {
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
            let m = unhex(v["seed_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.generate(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

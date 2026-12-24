//! Adapter: KeccakPRG: sponge-based pseudo-random generator over Keccak-f[1600], capacity 256 bits, rho = 167 bytes (Rust glue over existing primitives) -> nextssl `Prng`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Params, Prng, Result, Sizes};

const OUT: Len = Len::range(1, 1048576);
const DATA: Len = Len::range(0, 1048576);

const RHO: usize = 167;

/// One duplex call: at most RHO bytes, then the padding 1 0* 1 at the end of the 1344-bit rate.
fn duplex(s: &mut [u64; 25], d: &[u8]) {
    let mut b = [0u8; 168];
    b[..d.len()].copy_from_slice(d);
    b[RHO] = 0x81;
    for (l, c) in s.iter_mut().zip(b.chunks_exact(8)) {
        *l ^= c.iter().rev().fold(0, |v, x| v << 8 | u64::from(*x));
    }
    keccak::Keccak::new().with_f1600(|f| f(s));
}

/// SpongePRG_Initialize(capacity = 256), SpongePRG_Feed(seed), SpongePRG_Fetch(out).
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut s = [0u64; 25];
    let blocks = input.chunks_exact(RHO);
    let mut rest = blocks.remainder();
    for b in blocks {
        duplex(&mut s, b);
    }
    for o in out.chunks_mut(RHO) {
        duplex(&mut s, rest);
        rest = &[];
        for (o, l) in o.chunks_mut(8).zip(s) {
            o.copy_from_slice(&l.to_le_bytes()[..o.len()]);
        }
    }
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

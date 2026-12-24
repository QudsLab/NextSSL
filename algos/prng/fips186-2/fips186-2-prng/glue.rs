//! Adapter: FIPS 186-2 Appendix 3.1 generator (general purpose form of change notice 1: no reduction modulo q), SHA-1 G function, b = 160 (Rust glue over existing primitives) -> nextssl `Prng`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Params, Prng, Result, Sizes};

const OUT: Len = Len::range(1, 1048576);
const DATA: Len = Len::fixed(20);

/// XVAL = XKEY; w = G(t, XVAL) (one SHA-1 compression of XVAL || 0^44); XKEY = (1 + XKEY + w) mod 2^160.
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut x = [0u8; 20];
    x.copy_from_slice(input);
    for o in out.chunks_mut(20) {
        let mut h = [
            0x6745_2301,
            0xefcd_ab89,
            0x98ba_dcfe,
            0x1032_5476,
            0xc3d2_e1f0,
        ];
        let mut b = [0u8; 64];
        b[..20].copy_from_slice(&x);
        sha1::block_api::compress(&mut h, &[b]);
        let mut w = [0u8; 20];
        for (p, v) in w.chunks_exact_mut(4).zip(h) {
            p.copy_from_slice(&v.to_be_bytes());
        }
        o.copy_from_slice(&w[..o.len()]);
        let mut carry = 1u16;
        for (a, c) in x.iter_mut().zip(&w).rev() {
            carry += u16::from(*a) + u16::from(*c);
            *a = carry as u8;
            carry >>= 8;
        }
    }
    x.fill(0);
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
        assert!(vectors.len() >= 13);
        for v in vectors {
            let m = unhex(v["seed_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.generate(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

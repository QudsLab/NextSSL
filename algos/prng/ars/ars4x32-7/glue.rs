//! Adapter: ARS-4x32-7 counter-based generator (simplified AES, Weyl key schedule, 7 rounds) (Rust glue over existing primitives) -> nextssl `Prng`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Params, Prng, Result, Sizes};

const OUT: Len = Len::range(1, 1048576);
const DATA: Len = Len::fixed(32);

use aes::hazmat;

/// Seed: counter (16) || key (16), little-endian words as in memory. Block j = ars1xm128i_R(7, counter + j, key).
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let half = |i: usize| {
        input[i..i + 8]
            .iter()
            .rev()
            .fold(0u64, |v, x| v << 8 | u64::from(*x))
    };
    let (lo, hi) = (half(16), half(24));
    let rk = |i: u64| {
        let mut k = [0u8; 16];
        k[..8].copy_from_slice(
            &lo.wrapping_add(i.wrapping_mul(0x9E37_79B9_7F4A_7C15))
                .to_le_bytes(),
        );
        k[8..].copy_from_slice(
            &hi.wrapping_add(i.wrapping_mul(0xBB67_AE85_84CA_A73B))
                .to_le_bytes(),
        );
        aes::Block::from(k)
    };
    let mut ctr = u128::from(half(8)) << 64 | u128::from(half(0));
    for o in out.chunks_mut(16) {
        let mut v = aes::Block::from(ctr.to_le_bytes());
        v.iter_mut().zip(rk(0)).for_each(|(a, b)| *a ^= b);
        for i in 1..7 {
            hazmat::cipher_round(&mut v, &rk(i));
        }
        // the last round has no MixColumns
        hazmat::cipher_round(&mut v, &[0; 16].into());
        hazmat::inv_mix_columns(&mut v);
        v.iter_mut().zip(rk(7)).for_each(|(a, b)| *a ^= b);
        o.copy_from_slice(&v[..o.len()]);
        ctr = ctr.wrapping_add(1);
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

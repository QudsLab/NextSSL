//! Adapter: Blum Blum Shub generator as in Crypto++ (PublicBlumBlumShub: floor(log2(bits of n)) low bits per squaring) (Rust glue over existing primitives) -> nextssl `Prng`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Params, Prng, Result, Sizes};

const OUT: Len = Len::range(1, 65536);
const DATA: Len = Len::range(4, 1024);

use num_bigint::BigUint;

/// Seed: the modulus n and the start value x as two equal big-endian halves. The state starts at x^4 mod n and every
/// squaring gives floor(log2(bit length of n)) low bits, the highest first.
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (n, x) = input.split_at(input.len() / 2);
    let (n, x) = (BigUint::from_bytes_be(n), BigUint::from_bytes_be(x));
    if input.len() % 2 != 0 || n.bits() < 16 || !n.bit(0) || x >= n || x.bits() == 0 {
        return Err(Error::InvalidInput(
            "seed = n || x, two equal halves, n odd and at least 16 bits, 0 < x < n",
        ));
    }
    let bits = u64::from(n.bits().ilog2());
    let mut s = &x * &x % &n;
    s = &s * &s % &n;
    let mut left = bits;
    for o in out.iter_mut() {
        *o = 0;
        for _ in 0..8 {
            if left == 0 {
                s = &s * &s % &n;
                left = bits;
            }
            left -= 1;
            *o = *o << 1 | u8::from(s.bit(left));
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
        assert!(vectors.len() >= 5);
        for v in vectors {
            let m = unhex(v["seed_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.generate(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

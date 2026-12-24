//! Adapter: DST40 (Texas Instruments Digital Signature Transponder), 40-bit challenge to 24-bit response (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(5);
const OUT: Len = Len::fixed(3);
const DATA: Len = Len::fixed(5);

/// Function tables of block192(), entry i in bit i.
const FA: u32 = 0xb58c13da;
const FB: u32 = 0x606ff606;
const FC: u32 = 0xaa3c1d74;
const FD: u32 = 0x3a5c5c3a;
const FE: u32 = 0x000053ca;
const FG: u32 = 0x0000724e;
const FH: [u8; 16] = [0, 0, 2, 3, 3, 1, 2, 1, 1, 2, 1, 3, 3, 2, 0, 0];

/// Bits of x at the listed positions, the first one most significant.
fn pick(x: &[(u64, u32)]) -> u32 {
    x.iter().fold(0, |a, &(v, i)| a << 1 | (v >> i & 1) as u32)
}

fn word(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, v| a << 8 | u64::from(*v))
}

/// Key and challenge big-endian (bit 39 first); the response is bits 39..16 of the final state.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (mut k, mut h) = (word(key), word(input));
    let f = |t: u32, i: u32| t >> i & 1;
    for r in 0..192 {
        let mut z = 0;
        for q in 0..4u32 {
            let s = 39 - 2 * q;
            let a = f(
                FA,
                pick(&[(k, s), (k, s - 8), (h, s), (h, s - 8), (h, s - 16)]),
            );
            let b = f(
                FB,
                pick(&[(k, s - 1), (k, s - 9), (h, s - 1), (h, s - 9), (h, s - 17)]),
            );
            let (c, d) = if q < 3 {
                (
                    f(
                        FC,
                        pick(&[
                            (k, s - 16),
                            (k, s - 24),
                            (k, s - 32),
                            (h, s - 24),
                            (h, s - 32),
                        ]),
                    ),
                    f(
                        FD,
                        pick(&[
                            (k, s - 17),
                            (k, s - 25),
                            (k, s - 33),
                            (h, s - 25),
                            (h, s - 33),
                        ]),
                    ),
                )
            } else {
                (
                    f(FE, pick(&[(k, 17), (k, 9), (k, 1), (h, 9)])),
                    f(FE, pick(&[(k, 16), (k, 8), (k, 0), (h, 8)])),
                )
            };
            z = z << 1 | f(FG, a << 3 | b << 2 | c << 1 | d);
        }
        h = (u64::from(FH[z as usize]) ^ (h & 3)) << 38 | h >> 2;
        if r % 3 == 1 {
            k = ((k ^ k >> 2 ^ k >> 19 ^ k >> 21) & 1) << 39 | k >> 1;
        }
    }
    out.copy_from_slice(&((h >> 16) as u32).to_be_bytes()[1..]);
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

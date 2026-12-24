//! Adapter: Message Authenticator Algorithm (ISO 8731-2, 1987; withdrawn 2002) (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(8);
const OUT: Len = Len::fixed(4);
const DATA: Len = Len::range(4, 4000000);

/// 32 x 32 multiplication modulo 2^32 - 1.
fn mul1(x: u32, y: u32) -> u32 {
    let p = u64::from(x) * u64::from(y);
    let (s, c) = ((p >> 32) as u32).overflowing_add(p as u32);
    s.wrapping_add(c.into())
}

/// The same modulo 2^32 - 2.
fn mul2(x: u32, y: u32) -> u32 {
    let p = u64::from(x) * u64::from(y);
    let u = (p >> 32) as u32;
    let f = u.wrapping_mul(2).wrapping_add(2 * (u >> 31));
    let (s, c) = f.overflowing_add(p as u32);
    s.wrapping_add(2 * u32::from(c))
}

/// MUL2 without the first carry, as the main loop uses it.
fn mul2a(x: u32, y: u32) -> u32 {
    let p = u64::from(x) * u64::from(y);
    let (s, c) = ((p >> 32) as u32).wrapping_mul(2).overflowing_add(p as u32);
    s.wrapping_add(2 * u32::from(c))
}

/// BYT and PAT: bytes 0x00 and 0xff are changed; the pattern records which.
fn byt(x: u32, y: u32) -> (u32, u32, u32) {
    let (mut p, mut r) = (0u8, 0u64);
    for v in (u64::from(x) << 32 | u64::from(y)).to_be_bytes() {
        let adjust = v == 0 || v == 0xff;
        p = p << 1 | u8::from(adjust);
        r = r << 8 | u64::from(if adjust { v ^ p } else { v });
    }
    ((r >> 32) as u32, r as u32, p.into())
}

/// Powers 4, 6, 8 (even) or 5, 7, 9 (odd) of b.
fn powers(f: fn(u32, u32) -> u32, b: u32, odd: bool) -> [u32; 3] {
    let b2 = f(b, b);
    let b4 = f(b2, b2);
    let first = if odd { f(b, b4) } else { b4 };
    let second = f(b2, first);
    [first, second, f(b2, second)]
}

struct State {
    x: u32,
    y: u32,
    v: u32,
}

fn step(s: &mut State, w: u32, b: u32) {
    s.v = s.v.rotate_left(1);
    let e = s.v ^ w;
    let (x, y) = (s.x ^ b, s.y ^ b);
    s.x = mul1(x, (y.wrapping_add(e) | 0x0204_0801) & 0xbfef_7fdf);
    s.y = mul2a(y, (x.wrapping_add(e) | 0x0080_4021) & 0x7dfe_fbff);
}

/// Key J || K; the message is a sequence of 32-bit big-endian words, in segments of 256 words (mode of operation).
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    if input.len() % 4 != 0 {
        return Err(Error::InvalidInput(
            "the message must be whole 32-bit words",
        ));
    }
    let word = |b: &[u8]| b.iter().fold(0u32, |a, v| a << 8 | u32::from(*v));
    let (j, k, p) = byt(word(&key[..4]), word(&key[4..]));
    let (j1, j2) = (powers(mul1, j, false), powers(mul2, j, false));
    let (k1, k2) = (powers(mul1, k, true), powers(mul2, k, true));
    let h5 = mul2(k1[0] ^ k2[0], (p + 1).wrapping_mul(p + 1));
    let (x0, y0, _) = byt(j1[0] ^ j2[0], h5);
    let (v0, w, _) = byt(j1[1] ^ j2[1], k1[1] ^ k2[1]);
    let (s, t, _) = byt(j1[2] ^ j2[2], k1[2] ^ k2[2]);
    let mut z = None;
    for seg in input.chunks(1024) {
        let mut st = State {
            x: x0,
            y: y0,
            v: v0,
        };
        for b in z
            .into_iter()
            .chain(seg.chunks_exact(4).map(word))
            .chain([s, t])
        {
            step(&mut st, w, b);
        }
        z = Some(st.x ^ st.y);
    }
    out.copy_from_slice(&z.unwrap_or(0).to_be_bytes());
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
        assert!(vectors.len() >= 15);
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

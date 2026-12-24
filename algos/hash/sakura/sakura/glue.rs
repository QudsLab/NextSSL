//! Adapter: Sakura tree hash over SHA3-256: 8192-byte chunks, two levels, kangaroo hopping (Rust glue over existing primitives) -> nextssl `Hash`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Hash, Len, Params, Result};

const OUT: Len = Len::fixed(32);
const DATA: Len = Len::range(0, 16777216);

/// SHA3-256 of a bit string: whole bytes, then the given suffix bits (which already include 01 of SHA-3 and the first padding bit).
struct Sponge {
    state: [u64; 25],
    pos: usize,
    keccak: keccak::Keccak,
}

const RATE: usize = 136;
const CHUNK: usize = 8192;

impl Sponge {
    fn new() -> Self {
        Self {
            state: [0; 25],
            pos: 0,
            keccak: keccak::Keccak::new(),
        }
    }

    fn byte(&mut self, v: u8) {
        self.state[self.pos / 8] ^= u64::from(v) << (8 * (self.pos % 8));
    }

    fn permute(&mut self) {
        let s = &mut self.state;
        self.keccak.with_f1600(|f| f(s));
        self.pos = 0;
    }

    fn update(&mut self, m: &[u8]) {
        for v in m {
            self.byte(*v);
            self.pos += 1;
            if self.pos == RATE {
                self.permute();
            }
        }
    }

    fn finish(mut self, suffix: u8) -> [u8; 32] {
        self.byte(suffix);
        self.pos = RATE - 1;
        self.byte(0x80);
        self.permute();
        let mut o = [0u8; 32];
        for (o, s) in o.chunks_exact_mut(8).zip(self.state) {
            o.copy_from_slice(&s.to_le_bytes());
        }
        o
    }
}

/// One chunk: message hop 1, final node 1. More: the first chunk is a message hop (1) with simple padding (1 0*) in the final
/// node; every other chunk is an inner node (1, padding 1, 0). The chaining hop ends with the coded number of chaining values, the
/// block size 0xff 0xff (no interleaving) and 0, the final node with 1.
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut s = Sponge::new();
    if input.len() <= CHUNK {
        s.update(input);
        out.copy_from_slice(&s.finish(0b1_1011));
        return Ok(());
    }
    let (first, rest) = input.split_at(CHUNK);
    s.update(first);
    s.update(&[3, 0, 0, 0, 0, 0, 0, 0]);
    for c in rest.chunks(CHUNK) {
        let mut l = Sponge::new();
        l.update(c);
        s.update(&l.finish(0b11_0011));
    }
    let n = (rest.len().div_ceil(CHUNK) as u64).to_be_bytes();
    let n = &n[n.iter().position(|v| *v != 0).unwrap_or(7)..];
    s.update(n);
    s.update(&[n.len() as u8, 0xff, 0xff]);
    out.copy_from_slice(&s.finish(0b1_1010));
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
        assert!(vectors.len() >= 12);
        for v in vectors {
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.digest(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

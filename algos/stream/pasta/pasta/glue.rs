//! Adapter: PASTA-3 (Dobraunig et al.) keystream over GF(65537): 256-element key, 128-element blocks (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(1024);
const NONCE: Len = Len::fixed(8);
const BLOCK: usize = 4;
const DATA: Len = Len::range(0, 1048576);

use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128,
};

const P: u64 = 65537;
const T: usize = 128;
const ROUNDS: usize = 3;
type Half = [u64; T];

/// Field elements from SHAKE128(nonce || block counter): 17-bit masks of big-endian words, by rejection.
fn element(x: &mut impl XofReader, zero: bool) -> u64 {
    loop {
        let mut b = [0u8; 8];
        x.read(&mut b);
        let v = u64::from_be_bytes(b) & 0x1ffff;
        if v < P && (zero || v != 0) {
            return v;
        }
    }
}

/// Multiplication by the sequential matrix whose first row is random; each next row follows from the previous one.
fn matmul(x: &mut impl XofReader, s: &Half) -> Half {
    let first: Half = std::array::from_fn(|_| element(x, false));
    let mut row = first;
    std::array::from_fn(|_| {
        let v = row.iter().zip(s).fold(0, |a, (r, s)| (a + r * s) % P);
        let last = row[T - 1];
        row = std::array::from_fn(|j| (first[j] * last + if j > 0 { row[j - 1] } else { 0 }) % P);
        v
    })
}

fn affine(x: &mut impl XofReader, s: &mut [Half; 2]) {
    for h in s.iter_mut() {
        *h = matmul(x, h);
    }
    for v in s.iter_mut().flatten() {
        *v = (*v + element(x, true)) % P;
    }
    let (a, b) = (s[0], s[1]);
    for i in 0..T {
        s[0][i] = (2 * a[i] + b[i]) % P;
        s[1][i] = (a[i] + 2 * b[i]) % P;
    }
}

fn block(key: &[u64], nonce: &[u8], counter: u64) -> Half {
    let mut h = Shake128::default();
    h.update(nonce);
    h.update(&counter.to_be_bytes());
    let mut x = h.finalize_xof();
    let mut s = [[0u64; T]; 2];
    s[0].copy_from_slice(&key[..T]);
    s[1].copy_from_slice(&key[T..]);
    for r in 0..ROUNDS {
        affine(&mut x, &mut s);
        for h in &mut s {
            if r == ROUNDS - 1 {
                h.iter_mut().for_each(|v| *v = *v * *v % P * *v % P);
            } else {
                for i in (1..T).rev() {
                    h[i] = (h[i] + h[i - 1] * h[i - 1]) % P;
                }
            }
        }
    }
    affine(&mut x, &mut s);
    s[0]
}

/// Key, plaintext and ciphertext are field elements as 4-byte big-endian words; a word of 65537 or more is refused.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let words = |b: &[u8]| -> Result<Vec<u64>> {
        b.chunks_exact(4)
            .map(|c| c.iter().fold(0, |a, v| a << 8 | u64::from(*v)))
            .map(|v| {
                if v < P {
                    Ok(v)
                } else {
                    Err(Error::InvalidInput("a word is not below 65537"))
                }
            })
            .collect()
    };
    let (key, data) = (Zeroizing::new(words(key)?), Zeroizing::new(words(input)?));
    for ((c, d), o) in (0u64..).zip(data.chunks(T)).zip(out.chunks_mut(4 * T)) {
        let ks = block(&key, nonce, c);
        for ((d, k), o) in d.iter().zip(ks).zip(o.chunks_exact_mut(4)) {
            let v = if op == 0 { d + k } else { d + P - k } % P;
            o.copy_from_slice(&(v as u32).to_be_bytes());
        }
    }
    Ok(())
}

fn check(key: &SymmetricKey, nonce: &[u8], len: usize) -> Result<()> {
    KEY.check("key", key.len())?;
    NONCE.check("nonce", nonce.len())?;
    DATA.check("data", len)?;
    if len % BLOCK != 0 {
        return Err(Error::InvalidInput(
            "the data length must be a multiple of the block size",
        ));
    }
    Ok(())
}

struct Impl;

impl BlockMode for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            block: Some(Len::fixed(BLOCK)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        check(key, nonce, pt.len())?;
        let mut out = vec![0u8; pt.len()];
        run(0, key.as_bytes(), nonce, &[], pt, &mut out)?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check(key, nonce, ct.len())?;
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        run(1, key.as_bytes(), nonce, &[], ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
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
        assert!(vectors.len() >= 6);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let m = unhex(v["pt_hex"].as_str().unwrap());
            let want = unhex(v["ct_hex"].as_str().unwrap());
            let g = c.encrypt(&key(&k), &n, &m).unwrap();
            assert_eq!(
                &c.decrypt(&key(&k), &n, &want).unwrap()[..],
                &m[..],
                "{} decrypt",
                v["id"]
            );
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

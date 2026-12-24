//! Adapter: BitLocker AES-128-CBC with the Elephant diffuser (Windows Vista/7 sector encryption) (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const BLOCK: usize = 16;
const DATA: Len = Len::range(32, 8192);

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

type Block = [u8; 16];

fn cipher(key: &[u8]) -> Result<aes::Aes128> {
    aes::Aes128::new_from_slice(key).map_err(|_| Error::Backend("AES key"))
}

fn enc(c: &aes::Aes128, b: &Block) -> Block {
    let mut x = (*b).into();
    c.encrypt_block(&mut x);
    x.into()
}

fn xor(a: &mut Block, b: &Block) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn dec(c: &aes::Aes128, b: &Block) -> Block {
    let mut x = (*b).into();
    c.decrypt_block(&mut x);
    x.into()
}

fn block(d: &[u8], i: usize) -> Block {
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[16 * i..16 * i + 16]);
    b
}

/// One diffuser pass over the sector words: W[i] +-= W[i + d1] ^ (W[i + d2] <<< rot[i % 4]), indices modulo the sector.
/// Forward index order adds (decryption), backward order subtracts (encryption), as in libbde_diffuser.c.
fn diffuse(w: &mut [u32], enc: bool, rounds: usize, d1: usize, d2: usize, rot: [u32; 4]) {
    let n = w.len();
    for _ in 0..rounds {
        for j in 0..n {
            let i = if enc { n - 1 - j } else { j };
            let v = w[(i + d1) % n] ^ w[(i + d2) % n].rotate_left(rot[i % 4]);
            w[i] = if enc {
                w[i].wrapping_sub(v)
            } else {
                w[i].wrapping_add(v)
            };
        }
    }
}

/// Diffuser A (5 cycles) and B (3 cycles).
fn elephant(d: &mut [u8], enc: bool) {
    let mut w: Vec<u32> = d
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect();
    let n = w.len();
    let a = |w: &mut [u32]| diffuse(w, enc, 5, n - 2, n - 5, [9, 0, 13, 0]);
    let b = |w: &mut [u32]| diffuse(w, enc, 3, 2, 5, [0, 10, 0, 25]);
    if enc {
        a(&mut w);
        b(&mut w);
    } else {
        b(&mut w);
        a(&mut w);
    }
    for (o, x) in d.chunks_exact_mut(4).zip(w) {
        o.copy_from_slice(&x.to_le_bytes());
    }
}

/// Key: FVEK (16) || TWEAK key (16). Nonce: byte offset of the sector, 8 bytes little-endian, then 8 zero bytes.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let (fvek, tweak) = (cipher(&key[..16])?, cipher(&key[16..])?);
    let mut e = block(nonce, 0);
    if e[8..] != [0; 8] {
        return Err(Error::InvalidInput(
            "the nonce is the 64-bit sector offset followed by 8 zero bytes",
        ));
    }
    if input.len() % 32 != 0 {
        return Err(Error::InvalidInput(
            "the sector length must be a multiple of 32 bytes",
        ));
    }
    let mut iv = enc(&fvek, &e);
    let mut sector = [0u8; 32];
    sector[..16].copy_from_slice(&enc(&tweak, &e));
    e[15] = 0x80;
    sector[16..].copy_from_slice(&enc(&tweak, &e));
    let mask = |d: &mut [u8]| {
        d.iter_mut()
            .zip(sector.iter().cycle())
            .for_each(|(x, y)| *x ^= y)
    };
    if op == 0 {
        out.copy_from_slice(input);
        mask(out);
        elephant(out, true);
        for o in out.chunks_exact_mut(16) {
            let mut b = block(o, 0);
            xor(&mut b, &iv);
            iv = enc(&fvek, &b);
            o.copy_from_slice(&iv);
        }
    } else {
        for (j, o) in out.chunks_exact_mut(16).enumerate() {
            let c = block(input, j);
            let mut b = dec(&fvek, &c);
            xor(&mut b, &iv);
            iv = c;
            o.copy_from_slice(&b);
        }
        elephant(out, false);
        mask(out);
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
        assert!(vectors.len() >= 12);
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

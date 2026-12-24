//! Adapter: XCB-AES-128 (McGrew, Fluhrer; IEEE 1619.2) with a 16-byte tweak and whole blocks (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(16);
const NONCE: Len = Len::fixed(16);
const BLOCK: usize = 16;
const DATA: Len = Len::range(32, 16777216);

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

use ghash::universal_hash::UniversalHash;

/// GHASH of whole blocks.
fn ghash(h: &Block, parts: &[&[u8]]) -> Block {
    let mut g = ghash::GHash::new(&(*h).into());
    for p in parts {
        g.update_padded(p);
    }
    g.finalize().into()
}

fn lens(a: usize, b: usize) -> Block {
    let mut l = [0u8; 16];
    l[..8].copy_from_slice(&(8 * a as u64).to_be_bytes());
    l[8..].copy_from_slice(&(8 * b as u64).to_be_bytes());
    l
}

/// Key: 16 bytes; H, Ke, Kd and Kc are derived from it. The last block takes the role of A, the others of B.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let k = cipher(key)?;
    let sub = |i: u8| {
        let mut b = [0u8; 16];
        b[15] = i;
        enc(&k, &b)
    };
    let h = sub(0);
    let (ke, kd, kc) = (cipher(&sub(1))?, cipher(&sub(3))?, cipher(&sub(5))?);
    let n = input.len();
    let (p, _) = input.split_at(n - 16);
    let (zero, whole, short) = ([0u8; 16], lens(32, n), lens(32, n - 16));
    let first = |b: &[u8]| ghash(&h, &[nonce, b, &zero, &whole]);
    let second = |b: &[u8]| ghash(&h, &[nonce, &zero, b, &short, &whole]);
    let last = block(input, n / 16 - 1);
    let (mut d, tail) = if op == 0 {
        (enc(&ke, &last), first(p))
    } else {
        (enc(&kd, &last), second(p))
    };
    xor(&mut d, &tail);
    let ctr = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
    let (c, o_last) = out.split_at_mut(n - 16);
    for (j, (o, i)) in c.chunks_exact_mut(16).zip(p.chunks_exact(16)).enumerate() {
        let mut b = d;
        b[8..].copy_from_slice(&ctr.wrapping_add(j as u64).to_be_bytes());
        b = enc(&kc, &b);
        xor(&mut b, &block(i, 0));
        o.copy_from_slice(&b);
    }
    xor(&mut d, &if op == 0 { second(c) } else { first(c) });
    o_last.copy_from_slice(&if op == 0 { dec(&kd, &d) } else { dec(&ke, &d) });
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

//! Adapter: AES-CBC-ESSIV:SHA-256 (dm-crypt sector encryption, Linux essiv(cbc(aes),sha256)) (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(16);
const BLOCK: usize = 16;
const DATA: Len = Len::range(16, 16777216);

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use sha2::Digest;

type Block = [u8; 16];

fn cbc<C>(key: &[u8], mut iv: Block, op: u8, input: &[u8], out: &mut [u8]) -> Result<()>
where
    C: KeyInit + BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16> + BlockCipherDecrypt,
{
    let c = C::new_from_slice(key).map_err(|_| Error::InvalidLength {
        what: "key",
        got: key.len(),
        min: 16,
        max: 32,
    })?;
    for (i, o) in input.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        let mut b = [0u8; 16];
        b.copy_from_slice(i);
        let from = b;
        if op == 0 {
            b.iter_mut().zip(&iv).for_each(|(x, y)| *x ^= y);
            let mut x = b.into();
            c.encrypt_block(&mut x);
            iv = x.into();
            o.copy_from_slice(&iv);
        } else {
            let mut x = b.into();
            c.decrypt_block(&mut x);
            o.iter_mut()
                .zip(x.iter().zip(&iv))
                .for_each(|(o, (x, y))| *o = x ^ y);
            iv = from;
        }
    }
    Ok(())
}

/// Nonce: the 16-byte sector IV (sector number little-endian, zero filled). IV = AES-256_{SHA-256(key)}(nonce).
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let salt = sha2::Sha256::digest(key);
    let c = aes::Aes256::new(&salt);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(nonce);
    let mut x = iv.into();
    c.encrypt_block(&mut x);
    match key.len() {
        16 => cbc::<aes::Aes128>(key, x.into(), op, input, out),
        24 => cbc::<aes::Aes192>(key, x.into(), op, input, out),
        _ => cbc::<aes::Aes256>(key, x.into(), op, input, out),
    }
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
        assert!(vectors.len() >= 17);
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

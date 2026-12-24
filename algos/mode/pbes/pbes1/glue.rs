//! Adapter: PBES1 of PKCS #5 with MD5 and DES-CBC (pbeWithMD5AndDES-CBC) -> nextssl `BlockMode`. Composition of existing primitives; format in algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(1, 1024);
const NONCE: Len = Len::fixed(8);
const DATA: Len = Len::range(0, 16777216);

use des::cipher::{consts::U8, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use md5::{Digest, Md5};

/// CBC with PKCS#7 padding (RFC 8018 section 6).
fn cbc(
    enc: bool,
    c: &(impl BlockCipherEncrypt<BlockSize = U8> + BlockCipherDecrypt<BlockSize = U8>),
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut prev = [0u8; 8];
    prev.copy_from_slice(iv);
    let mut d = data.to_vec();
    if enc {
        let p = 8 - d.len() % 8;
        d.resize(d.len() + p, p as u8);
    } else if d.is_empty() || d.len() % 8 != 0 {
        return Err(Error::InvalidInput(
            "the ciphertext length must be a positive multiple of 8",
        ));
    }
    for p in d.chunks_exact_mut(8) {
        let mut b = [0u8; 8];
        b.copy_from_slice(p);
        let from = b;
        if enc {
            b.iter_mut().zip(prev).for_each(|(x, y)| *x ^= y);
            let mut x = b.into();
            c.encrypt_block(&mut x);
            prev = x.into();
            p.copy_from_slice(&prev);
        } else {
            let mut x = b.into();
            c.decrypt_block(&mut x);
            p.iter_mut()
                .zip(x.iter().zip(prev))
                .for_each(|(o, (x, y))| *o = x ^ y);
            prev = from;
        }
    }
    if !enc {
        let p = usize::from(d[d.len() - 1]);
        if p == 0 || p > 8 || d[d.len() - p..].iter().any(|b| usize::from(*b) != p) {
            d.fill(0);
            return Err(Error::InvalidInput(
                "bad padding (wrong password or damaged data)",
            ));
        }
        d.truncate(d.len() - p);
    }
    Ok(d)
}

/// Key = password, nonce = the 8-byte salt. DK = PBKDF1(MD5): 8 key bytes and 8 IV bytes.
fn crypt(enc: bool, iterations: u64, password: &[u8], salt: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut t = Zeroizing::new([0u8; 16]);
    *t = Md5::new()
        .chain_update(password)
        .chain_update(salt)
        .finalize()
        .into();
    for _ in 1..iterations {
        *t = Md5::digest(&t[..]).into();
    }
    let c = des::Des::new_from_slice(&t[..8]).map_err(|_| Error::Backend("DES key"))?;
    cbc(enc, &c, &t[8..], data)
}

struct Impl {
    p: u64,
}

impl Impl {
    fn go(&self, enc: bool, key: &SymmetricKey, nonce: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        DATA.check("data", data.len())?;
        crypt(enc, self.p, key.as_bytes(), nonce, data)
    }
}

impl BlockMode for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            block: Some(Len::fixed(1)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.go(true, key, nonce, pt)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.go(false, key, nonce, ct).map(Zeroizing::new)
    }
}

/// Registry constructor. Parameter `iterations` (1..=10000000, default 2048).
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let p = params.opt_u64("iterations")?.unwrap_or(2048);
    if !(1..=10000000).contains(&p) {
        return Err(Error::ParamOutOfRange("iterations"));
    }
    Ok(Box::new(Impl { p }))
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
        for v in doc["vectors"].as_array().unwrap() {
            let c = Impl {
                p: v["params"]["iterations"].as_u64().unwrap(),
            };
            let f = |n: &str| unhex(v[n].as_str().unwrap());
            let k = SymmetricKey::from_bytes(&f("key_hex"), KEY).unwrap();
            assert_eq!(
                c.encrypt(&k, &f("nonce_hex"), &f("pt_hex")).unwrap(),
                f("ct_hex"),
                "{}",
                v["id"]
            );
            assert_eq!(
                *c.decrypt(&k, &f("nonce_hex"), &f("ct_hex")).unwrap(),
                f("pt_hex"),
                "{}",
                v["id"]
            );
        }
    }
}

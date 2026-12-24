//! Adapter: PBES2 of PKCS #5 with PBKDF2-HMAC-SHA-256 and AES-256-CBC-Pad -> nextssl `BlockMode`. Composition of existing primitives; format in algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(1, 1024);
const NONCE: Len = Len::fixed(32);
const DATA: Len = Len::range(0, 16777216);

use aes::cipher::{consts::U16, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

/// CBC with PKCS#7 padding (RFC 8018 section 6).
fn cbc(
    enc: bool,
    c: &(impl BlockCipherEncrypt<BlockSize = U16> + BlockCipherDecrypt<BlockSize = U16>),
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut d = data.to_vec();
    if enc {
        let p = 16 - d.len() % 16;
        d.resize(d.len() + p, p as u8);
    } else if d.is_empty() || d.len() % 16 != 0 {
        return Err(Error::InvalidInput(
            "the ciphertext length must be a positive multiple of 16",
        ));
    }
    for p in d.chunks_exact_mut(16) {
        let mut b = [0u8; 16];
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
        if p == 0 || p > 16 || d[d.len() - p..].iter().any(|b| usize::from(*b) != p) {
            d.fill(0);
            return Err(Error::InvalidInput(
                "bad padding (wrong password or damaged data)",
            ));
        }
        d.truncate(d.len() - p);
    }
    Ok(d)
}

/// Key = password, nonce = salt (16) || IV (16).
fn crypt(
    enc: bool,
    iterations: u64,
    password: &[u8],
    nonce: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    let (salt, iv) = nonce.split_at(16);
    let n = u32::try_from(iterations).map_err(|_| Error::ParamOutOfRange("iterations"))?;
    let mut dk = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, n, &mut dk[..]);
    let c = aes::Aes256::new_from_slice(&dk[..]).map_err(|_| Error::Backend("AES key"))?;
    cbc(enc, &c, iv, data)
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

/// Registry constructor. Parameter `iterations` (1..=100000000, default 600000).
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let p = params.opt_u64("iterations")?.unwrap_or(600000);
    if !(1..=100000000).contains(&p) {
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

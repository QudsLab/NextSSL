//! Adapter: Kerberos 5 key derivation DR/DK (RFC 3961) with AES-128 or AES-256 (Rust glue over existing primitives) -> nextssl `Kdf`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(0);
const AAD: Len = Len::range(1, 64);
const OUT: Len = Len::range(1, 32);

use aes::cipher::{BlockCipherEncrypt, KeyInit};

/// n-fold (RFC 3961 section 5.1) to 16 bytes.
fn nfold(s: &[u8]) -> [u8; 16] {
    let bits = 8 * s.len();
    let total = {
        let (mut a, mut b) = (s.len(), 16);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        s.len() / a * 16
    };
    let bit = |i: usize| (s[i / 8] >> (7 - i % 8)) & 1;
    let mut sum = [0u32; 16];
    for i in 0..total {
        // byte i of the copies, each rotated 13 bits further to the right
        let rot = 13 * (i / s.len()) % bits;
        let v = (0..8).fold(0u32, |v, j| {
            v << 1 | u32::from(bit((8 * (i % s.len()) + j + bits - rot) % bits))
        });
        sum[i % 16] += v;
    }
    // ones' complement carries
    let mut carry = 0;
    loop {
        for x in sum.iter_mut().rev() {
            *x += carry;
            carry = *x >> 8;
            *x &= 255;
        }
        if carry == 0 {
            return sum.map(|x| x as u8);
        }
    }
}

fn stream<C: BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16>>(
    c: &C,
    info: &[u8],
    out: &mut [u8],
) {
    let mut b = <[u8; 16]>::try_from(info).unwrap_or_else(|_| nfold(info));
    for o in out.chunks_mut(16) {
        let mut x = b.into();
        c.encrypt_block(&mut x);
        b = x.into();
        o.copy_from_slice(&b[..o.len()]);
    }
}

/// Key: the protocol key (16 or 32 bytes). Info: the constant (well-known usage constant). No salt.
fn run(_op: u8, key: &[u8], nonce: &[u8], aad: &[u8], _input: &[u8], out: &mut [u8]) -> Result<()> {
    if !nonce.is_empty() {
        return Err(Error::InvalidInput(
            "the Kerberos key derivation has no salt",
        ));
    }
    let bad = |_| Error::InvalidLength {
        what: "key",
        got: key.len(),
        min: 16,
        max: 32,
    };
    if key.len() == 16 {
        stream(&aes::Aes128::new_from_slice(key).map_err(bad)?, aad, out);
    } else {
        stream(&aes::Aes256::new_from_slice(key).map_err(bad)?, aad, out);
    }
    Ok(())
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            salt: Some(NONCE),
            info: Some(AAD),
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        KEY.check("key", ikm.len())?;
        NONCE.check("salt", salt.len())?;
        AAD.check("info", info.len())?;
        OUT.check("out", out.len())?;
        run(0, ikm.as_bytes(), salt, info, &[], out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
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
        assert!(vectors.len() >= 18);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["salt_hex"].as_str().unwrap());
            let a = unhex(v["info_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.derive(&key(&k), &n, &a, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}

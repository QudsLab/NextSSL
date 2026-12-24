//! Adapter: AES-GCM-SST with a 96-bit tag (draft-mattsson-cfrg-aes-gcm-sst-19) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(12);
const AAD: Len = Len::range(0, 16777216);
const TAG: usize = 12;
const DATA: Len = Len::range(0, 16777216);

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use polyval::{universal_hash::UniversalHash, Polyval};
use subtle::ConstantTimeEq;

/// Z(nonce, i) = AES_K(nonce || i).
type Stream = Box<dyn Fn(&[u8], u32) -> [u8; 16]>;

fn aes(key: &[u8]) -> Result<Stream> {
    fn z<C: BlockCipherEncrypt>(c: &C, nonce: &[u8], i: u32) -> [u8; 16] {
        let mut b = cipher_block(nonce, i).into_iter();
        let mut x = aes::cipher::Block::<C>::default();
        x.iter_mut().for_each(|v| *v = b.next().unwrap_or(0));
        c.encrypt_block(&mut x);
        std::array::from_fn(|i| x[i])
    }
    let bad = |_| Error::Backend("AES key");
    Ok(match key.len() {
        16 => {
            let c = aes::Aes128::new_from_slice(key).map_err(bad)?;
            Box::new(move |n, i| z(&c, n, i))
        }
        32 => {
            let c = aes::Aes256::new_from_slice(key).map_err(bad)?;
            Box::new(move |n, i| z(&c, n, i))
        }
        _ => return Err(Error::InvalidInput("the key is 16 or 32 bytes")),
    })
}

/// N || i, i as a 32-bit big-endian counter from 0.
fn cipher_block(nonce: &[u8], i: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..12].copy_from_slice(nonce);
    b[12..].copy_from_slice(&i.to_be_bytes());
    b
}

fn polyval(h: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let mut p = Polyval::new(&(*h).into());
    for x in parts {
        p.update_padded(x);
    }
    p.finalize().into()
}

/// Steps 1 to 10 of section 3.1 (3.2 for opening): H = Z[0], H_2 = Z[1], M = Z[2], key stream from Z[3].
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let z = aes(key)?;
    let n = if op == 0 { input.len() } else { out.len() };
    let (h, h2, m) = (z(nonce, 0), z(nonce, 1), z(nonce, 2));
    let mut data = input[..n].to_vec();
    let tag = |ct: &[u8]| {
        let mut x = polyval(&h, &[aad, ct]);
        let l = (8 * ct.len() as u128) | (8 * aad.len() as u128) << 64;
        x.iter_mut().zip(l.to_le_bytes()).for_each(|(a, b)| *a ^= b);
        let mut t = polyval(&h2, &[&x]);
        t.iter_mut().zip(m).for_each(|(a, b)| *a ^= b);
        t
    };
    if op == 1 && !bool::from(tag(&data)[..TAG].ct_eq(&input[n..])) {
        return Err(Error::AuthenticationFailed);
    }
    for (i, c) in (3u32..).zip(data.chunks_mut(16)) {
        c.iter_mut().zip(z(nonce, i)).for_each(|(a, b)| *a ^= b);
    }
    out[..n].copy_from_slice(&data);
    if op == 0 {
        out[n..].copy_from_slice(&tag(&data)[..TAG]);
    }
    Ok(())
}

struct Impl;

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        DATA.check("data", pt.len())?;
        let mut out = vec![0u8; pt.len() + TAG];
        run(0, key.as_bytes(), nonce, aad, pt, &mut out)?;
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        let n = ct
            .len()
            .checked_sub(TAG)
            .ok_or(Error::AuthenticationFailed)?;
        DATA.check("data", n)?;
        let mut out = Zeroizing::new(vec![0u8; n]);
        run(1, key.as_bytes(), nonce, aad, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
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
        assert!(vectors.len() >= 22);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let a = unhex(v["aad_hex"].as_str().unwrap());
            let m = unhex(v["pt_hex"].as_str().unwrap());
            let want = unhex(v["ct_hex"].as_str().unwrap());
            let g = c.seal(&key(&k), &n, &a, &m).unwrap();
            assert_eq!(
                &c.open(&key(&k), &n, &a, &want).unwrap()[..],
                &m[..],
                "{} open",
                v["id"]
            );
            let mut bad = want.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(c.open(&key(&k), &n, &a, &bad).is_err());
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
